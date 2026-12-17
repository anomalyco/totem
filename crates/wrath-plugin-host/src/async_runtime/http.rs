//! The script chooses a relative resource. Rust fixes the origin, credentials,
//! redirect policy, body limit and timeout before contacting it.

mod envelope;

use super::{bytes, error, text, tls_pin, V};
use crate::manifest::Transport;
use crate::{KvStore, ScriptPackage};
use psychoscript::HostResult;
use serde_json::Value;
use std::net::Ipv4Addr;
use std::sync::Arc;
use url::Url;
use wrath_adapter_vault::{
    manifest_allows_host, EgressBroker, EgressRequest, SecretKind, SecretValue, SystemDnsResolver,
};

pub(super) const MAX_BODY: usize = 512 * 1024;

pub(super) fn broker(source: &Arc<EgressBroker>) -> Arc<EgressBroker> {
    if source.config().max_redirects == 0 && source.config().max_response_bytes <= MAX_BODY {
        return source.clone();
    }
    // A redirect to another port would escape the declared origin.
    let mut config = source.config().clone();
    config.max_redirects = 0;
    config.max_response_bytes = config.max_response_bytes.min(MAX_BODY);
    Arc::new(EgressBroker::with_components(
        source.store().clone(),
        source.oauth().clone(),
        Arc::new(SystemDnsResolver),
        config,
    ))
}

fn origin(package: &ScriptPackage, req: &V) -> Result<Url, V> {
    let denied = || error("HTTP origin denied");
    let d = &package.derived;
    let host = req.get("host").map(|v| text(Some(v))).transpose()?;
    let mut url = match &d.transport {
        Transport::CloudHttp {
            base_url,
            host: default,
        } => {
            let host = host.unwrap_or(default);
            if !manifest_allows_host(&d.capabilities, host) {
                return Err(denied());
            }
            let mut url = Url::parse(base_url).map_err(|_| denied())?;
            url.set_host(Some(host)).map_err(|_| denied())?;
            url
        }
        Transport::LanHttp { port } if !d.is_tcp() => {
            let ip = host
                .ok_or_else(denied)?
                .parse::<Ipv4Addr>()
                .map_err(|_| denied())?;
            if !wrath_core::ipv4_in_cidrs(ip, &d.lan_cidrs) {
                return Err(denied());
            }
            let scheme = if package.tls.is_some() {
                "https"
            } else {
                "http"
            };
            Url::parse(&format!("{scheme}://{ip}:{port}")).map_err(|_| denied())?
        }
        _ => return Err(denied()),
    };
    if req
        .get("port")
        .is_some_and(|v| v.as_f64() != url.port_or_known_default().map(f64::from))
        || req.get("url").is_some()
        || req.get("scheme").is_some()
    {
        return Err(denied());
    }
    let path = text(req.get("path"))?;
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['\\', '#'])
        || path.chars().any(char::is_control)
    {
        return Err(denied());
    }
    let (path, query) = path
        .split_once('?')
        .map_or((path, None), |(p, q)| (p, Some(q)));
    url.set_path(&format!("{}{path}", url.path().trim_end_matches('/')));
    url.set_query(query);
    if url.query_pairs().any(|(k, v)| {
        k.contains("secret://") || v.contains("secret://") || d.http.query.contains_key(k.as_ref())
    }) {
        return Err(denied());
    }
    if let Some(query) = req.get("query") {
        let V::Object(pairs) = query else {
            return Err(denied());
        };
        for (k, v) in pairs {
            let key = k.as_str().ok_or_else(denied)?;
            let value = text(Some(v))?;
            if key.contains("secret://")
                || value.contains("secret://")
                || d.http.query.contains_key(key)
            {
                return Err(denied());
            }
            url.query_pairs_mut().append_pair(key, value);
        }
    }
    if !d.http.query.is_empty() {
        url.query_pairs_mut().extend_pairs(&d.http.query);
    }
    Ok(url)
}

pub(crate) fn reserved_header(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "upgrade"
            | "connection"
            | "proxy-authorization"
            | "te"
            | "trailer"
    )
}

fn request(script: &ScriptPackage, req: &V) -> Result<EgressRequest, V> {
    let url = origin(script, req)?;
    let method = req
        .get("method")
        .map(|m| text(Some(m)))
        .transpose()?
        .unwrap_or("GET");
    if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return Err(error("method denied"));
    }
    let d = &script.derived;
    let mut headers = Vec::new();
    let supplied = match req.get("headers") {
        None => &[][..],
        Some(V::Object(headers)) => headers.as_slice(),
        _ => return Err(error("invalid headers")),
    };
    for (k, v) in &d.http.headers {
        headers.push((k.clone(), v.clone()));
    }
    for (k, v) in supplied {
        let key = k
            .as_str()
            .ok_or_else(|| error("invalid header"))?
            .to_ascii_lowercase();
        let value = text(Some(v))?;
        if reserved_header(&key)
            || (key == "authorization" && d.http.auth.is_some())
            || value.contains("secret://")
            || headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(&key))
        {
            return Err(error("header denied"));
        }
        headers.push((key, value.into()));
    }
    let body = match req.get("body") {
        None | Some(V::Undefined | V::Null) => None,
        Some(v @ (V::Object(_) | V::Array(_))) => {
            if !headers
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("content-type".into(), "application/json".into()));
            }
            Some(
                serde_json::to_vec(&v.to_json().unwrap_or(Value::Null))
                    .map_err(|_| error("invalid JSON"))?,
            )
        }
        other => Some(bytes(other)?),
    };
    if body.as_ref().is_some_and(|b| b.len() > MAX_BODY)
        || headers.len() > 64
        || url.as_str().len() > 8192
    {
        return Err(error("request too large"));
    }
    Ok(EgressRequest {
        method: method.into(),
        url: url.into(),
        headers,
        body,
        timeout_ms: Some(d.request_timeout.as_millis() as u64),
    })
}

// The manifest binds each field to a vault handle. Check the stored credential
// again for the exact address before using it for a body or pinned header.
pub(super) fn static_token(
    script: &ScriptPackage,
    broker: &EgressBroker,
    host: &str,
    field: &str,
) -> Result<Option<SecretValue>, V> {
    let denied = || error("HTTP credential denied");
    if !script.derived.secret_fields.iter().any(|key| key == field) {
        return Err(denied());
    }
    let Some(entry) = broker
        .store()
        .get(&script.manifest.principal, field)
        .map_err(|_| denied())?
    else {
        return Ok(None);
    };
    if entry.metadata.kind != SecretKind::StaticToken
        || entry
            .metadata
            .expires_at
            .is_some_and(|t| t <= chrono::Utc::now())
        || !entry.metadata.allows_host(host)
        || entry.value.is_empty()
    {
        return Err(denied());
    }
    Ok(Some(entry.value))
}

pub(super) async fn fetch(
    script: &ScriptPackage,
    settings: &Value,
    broker: &EgressBroker,
    kv: &mut KvStore,
    args: &[V],
) -> HostResult {
    let mut req = request(
        script,
        args.first().ok_or_else(|| error("expected request"))?,
    )?;
    let auth = envelope::seal(script, broker, &mut req).await?;
    let mut response = if let Some(tls) = tls_pin::policy(script, settings, &req.url)? {
        tokio::time::timeout(
            script.derived.request_timeout.min(broker.config().max_timeout),
            tls_pin::fetch(script, broker, tls, kv, req),
        )
        .await
        .map_err(|_| error("HTTPS timeout"))??
    } else {
        broker
            .execute_with(&script.manifest, req, &script.derived.egress_options())
            .await
            .map_err(|_| error("HTTP request failed"))?
    };
    if let Some(auth) = auth {
        response.body = auth.open(&response.body)?;
    }
    Ok(V::object([
        ("status", V::Number(response.status.into())),
        (
            "headers",
            V::object(response.headers.into_iter().map(|(k, v)| (k, V::from(v)))),
        ),
        (
            "text",
            String::from_utf8_lossy(&response.body).into_owned().into(),
        ),
        ("bytes", V::Bytes(response.body)),
    ]))
}
