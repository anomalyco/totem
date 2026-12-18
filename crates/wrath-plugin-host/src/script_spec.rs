//! Inspect only the initializer of a top-level `const spec`. No host bindings, imports,
//! application statements or kit code run during inspection. The live program receives
//! the checked value as data, so it never evaluates that initializer a second time.

use crate::manifest::{Derived, FieldKind, PluginManifest, Transport};
use crate::package::{PluginProblem, MAX_CODEC_BYTES, MAX_MANIFEST_BYTES};
use oxc_allocator::Allocator;
use oxc_ast::ast::{Declaration, Statement, VariableDeclarationKind};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use psychoscript::{Clock, Compiled, Diagnostic, FixedClock, Limits, ProgramOptions, Runtime};
use serde::Deserialize;
use serde_json::{Map, Value};
use wrath_core::{AdapterManifest, EgressRule, SandboxCapability};

pub(crate) const KIT: &str = include_str!("kit.js");

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Tls {
    #[serde(default)]
    pub tofu: bool,
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub pin_by_host: bool,
}

/// Compiled code and its immutable authority. Only `compile` can create this pair.
#[derive(Debug, Clone)]
pub struct ScriptPackage {
    pub(crate) program: Compiled,
    pub(crate) spec: Value,
    pub(crate) derived: Derived,
    pub(crate) manifest: AdapterManifest,
    pub(crate) tls: Option<Tls>,
}

pub(crate) fn diagnostic(d: Diagnostic) -> PluginProblem {
    PluginProblem(format!(
        "index.js: {}: {}",
        d.kind.name(),
        d.message_lossy()
    ))
}

fn invalid(reason: impl std::fmt::Display) -> PluginProblem {
    PluginProblem(format!("index.js spec: {reason}"))
}

fn split(source: &str) -> Result<(&str, String), PluginProblem> {
    if source.len() > MAX_CODEC_BYTES as usize {
        return Err(invalid("source too large"));
    }
    let arena = Allocator::default();
    let parsed = Parser::new(&arena, source, SourceType::mjs()).parse();
    if let Some(error) = parsed.diagnostics.first() {
        return Err(invalid(error));
    }
    if parsed.fatal_error {
        return Err(invalid("invalid JavaScript"));
    }
    let mut initializer = None;
    let mut has_run = false;
    let mut code = String::from(KIT);
    code.push('\n');
    for statement in &parsed.program.body {
        let declaration = match statement {
            Statement::ExportDeclaration(export) => Some(&export.declaration),
            other if other.is_module_declaration() => {
                return Err(invalid("only declaration exports are supported"));
            }
            other => other.as_declaration(),
        };
        if let Some(Declaration::VariableDeclaration(vars)) = declaration {
            let mut is_spec = false;
            for var in &vars.declarations {
                let Some(id) = var.id.get_binding_identifier() else {
                    continue;
                };
                match id.name.as_str() {
                    "run" => has_run = true,
                    "spec" => {
                        if initializer.is_some()
                            || vars.kind != VariableDeclarationKind::Const
                            || vars.declarations.len() != 1
                        {
                            return Err(invalid("declare spec once, in its own const"));
                        }
                        initializer = var.init.as_ref().map(|v| v.span().source_text(source));
                        is_spec = true;
                    }
                    _ => {}
                }
            }
            if is_spec {
                continue;
            }
        }
        if let Some(Declaration::FunctionDeclaration(function)) = declaration {
            has_run |= function.id.as_ref().is_some_and(|id| id.name == "run");
        }
        let span = declaration.map_or_else(|| statement.span(), GetSpan::span);
        code.push_str(span.source_text(source));
        code.push_str("\n;\n");
    }
    let init = initializer.ok_or_else(|| invalid("missing const spec"))?;
    if !has_run {
        return Err(invalid("missing run(ctx)"));
    }

    Ok((init, code))
}

fn rename(map: &mut Map<String, Value>, key: &str, dest: &str) -> Result<(), PluginProblem> {
    if let Some(v) = map.remove(key) {
        if map.insert(dest.into(), v).is_some() {
            return Err(invalid(format!("duplicate {key}")));
        }
    }
    Ok(())
}

/// Validate a single HTTPS destination before including it in a bundled manifest.
pub fn check_host(host: &str) -> Result<(), PluginProblem> {
    if host.len() > 253
        || !host.contains('.')
        || host.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        || !matches!(url::Host::parse(host), Ok(url::Host::Domain(ref domain)) if domain == host)
    {
        return Err(invalid("expected an exact cloud DNS host"));
    }
    Ok(())
}

impl ScriptPackage {
    /// `lan_ranges` is a trusted test rig override, just as for `load_plugin`.
    pub fn compile(source: &str, lan_ranges: Option<&[&str]>) -> Result<Self, PluginProblem> {
        let (init, code) = split(source)?;
        let expression =
            crate::psychoscript::guard_script(&format!("(\n{init}\n)"), 1024 * 1024, true)
                .map_err(invalid)?;
        let inspect = Runtime::make().clock(FixedClock(0)).limits(Limits {
            clock: Clock::ThreadCpu,
            timeout_ms: Some(10),
            max_heap_bytes: Some(1024 * 1024),
            max_output_bytes: Some(MAX_MANIFEST_BYTES as usize),
            max_source_bytes: Some(MAX_CODEC_BYTES as usize * 4),
            ..Limits::default()
        });
        let result = inspect.execute_with(&expression, &ProgramOptions::new().random_seed(0));
        let spec = result.json().map_err(diagnostic)?;
        if result.truncated
            || serde_json::to_vec(&spec).map_err(invalid)?.len() > MAX_MANIFEST_BYTES as usize
        {
            return Err(invalid("spec too large"));
        }
        let mut value = spec.clone();
        let object = value
            .as_object_mut()
            .ok_or_else(|| invalid("expected an object"))?;
        let Some(Value::Object(mut caps)) = object.remove("capabilities") else {
            return Err(invalid("expected capabilities"));
        };
        if object.keys().any(|k| {
            !matches!(
                k.as_str(),
                "id" | "name"
                    | "summary"
                    | "category"
                    | "profiles"
                    | "fields"
                    | "discovery"
                    | "ranges"
            )
        }) {
            return Err(invalid("unknown spec property"));
        }
        if let Some(Value::Object(d)) = object.get_mut("discovery") {
            rename(d, "targetsField", "targets")?;
            rename(d, "ssdpSt", "ssdp_st")?;
            if let Some(Value::Array(types)) = d.get_mut("mdns") {
                if types.len() != 1 {
                    return Err(invalid("expected one mDNS service type"));
                }
                let service = types.remove(0);
                d.insert("mdns".into(), service);
            }
        }
        let hosts: Vec<String> = match caps.remove("egressHosts") {
            Some(raw) => {
                let hosts: Vec<String> = serde_json::from_value(raw).map_err(invalid)?;
                if hosts.is_empty() || hosts.len() > 32 {
                    return Err(invalid("expected 1 to 32 cloud hosts"));
                }
                for host in &hosts {
                    check_host(host)?;
                }
                hosts
            }
            None => Vec::new(),
        };
        if caps.is_empty() && !hosts.is_empty() {
            caps.insert("cloudHttp".into(), serde_json::json!({}));
        }
        if caps.len() != 1 {
            return Err(invalid(
                "declare one transport; local and internet access cannot mix",
            ));
        }
        let (kind, mut transport) = caps.into_iter().next().expect("one capability");
        let options = transport
            .as_object_mut()
            .ok_or_else(|| invalid("expected transport settings"))?;
        if !hosts.is_empty() && kind != "cloudHttp" {
            return Err(invalid("local and internet access cannot mix"));
        }
        let mut tls = None;
        let key = match kind.as_str() {
            "udp" | "tcp" => kind.as_str(),
            "cloudHttp" => {
                rename(options, "baseUrl", "base_url")?;
                if !options.contains_key("base_url") {
                    let host = hosts
                        .first()
                        .ok_or_else(|| invalid("missing cloud baseUrl"))?;
                    options.insert("base_url".into(), Value::String(format!("https://{host}")));
                }
                "http"
            }
            "lanHttp" => {
                if options.contains_key("base_url") {
                    return Err(invalid("a LAN capability has no base_url"));
                }
                if let Some(raw) = options.remove("tls") {
                    let policy: Tls = if raw == Value::Bool(true) {
                        Tls::default()
                    } else {
                        serde_json::from_value(raw).map_err(invalid)?
                    };
                    if policy.pin_by_host && (policy.tofu || policy.spki_sha256.is_some()) {
                        return Err(invalid("pinByHost cannot be combined with another TLS pin"));
                    }
                    if policy.spki_sha256.as_ref().is_some_and(|s| {
                        policy.tofu || !wrath_adapter_sdk::tls_pin::is_certificate_fingerprint(s)
                    }) {
                        return Err(invalid("choose tofu or a SHA-256 SPKI fingerprint"));
                    }
                    options.entry("port").or_insert(Value::from(443));
                    tls = Some(policy);
                }
                "http"
            }
            _ => return Err(invalid("unknown transport")),
        };
        if let Some(Value::Object(auth)) = options.get_mut("auth") {
            for (key, dest) in [
                ("tokenUrl", "token_url"),
                ("tokenAuth", "token_auth"),
                ("clientId", "client_id"),
                ("clientSecret", "client_secret"),
                ("authCodeUrl", "auth_code_url"),
                ("redirectUri", "redirect_uri"),
                ("accessSecret", "access_secret"),
                ("rawHeader", "raw_header"),
            ] {
                rename(auth, key, dest)?;
            }
        }
        if options.contains_key("stream") {
            return Err(invalid("streams are not available to run(ctx)"));
        }
        object.insert(key.into(), transport);
        let input: PluginManifest = serde_json::from_value(value).map_err(invalid)?;
        let mut derived = input
            .derive_script(lan_ranges, tls.is_some())
            .map_err(invalid)?;
        for (name, value) in &derived.http.headers {
            if crate::async_runtime::reserved_header(name)
                || value.contains(['\r', '\n'])
                || (name.eq_ignore_ascii_case("authorization") && derived.http.auth.is_some())
            {
                return Err(invalid("invalid static HTTP header"));
            }
            for (_, _, key) in
                wrath_adapter_vault::find_secret_placeholders(value).map_err(invalid)?
            {
                if !derived.secret_fields.contains(&key) {
                    return Err(invalid("unbound header secret"));
                }
            }
        }
        if tls.is_some() && derived.http.cleartext {
            return Err(invalid("TLS excludes cleartext"));
        }
        if tls
            .as_ref()
            .is_some_and(|t| t.tofu || t.spki_sha256.is_some())
            && !derived.secret_fields.is_empty()
        {
            return Err(invalid(
                "vault credentials require public roots or a host-supplied pin",
            ));
        }
        if tls.as_ref().is_some_and(|t| t.pin_by_host) {
            let targets = derived.discovery.targets.as_ref();
            let has_pin = derived.fields.iter().any(|group| {
                Some(&group.key) == targets
                    && group.items.iter().any(|item| {
                        item.key == "tls_spki_pin" && item.kind == FieldKind::Text
                    })
            });
            if !has_pin {
                return Err(invalid("pinByHost needs a tls_spki_pin text field per target"));
            }
            let http = &derived.http;
            if http.auth.is_some()
                || http.body_auth.is_some()
                || http.query.values().any(|value| value.contains("secret://"))
            {
                return Err(invalid("pinByHost supports static header secrets only"));
            }
        }
        if kind == "cloudHttp" {
            let Transport::CloudHttp { host, .. } = &derived.transport else {
                return Err(invalid("cloudHttp needs HTTPS"));
            };
            check_host(host)?;
            if !hosts.is_empty() {
                if !hosts.contains(host) {
                    return Err(invalid("baseUrl is outside egressHosts"));
                }
                for cap in &mut derived.capabilities {
                    if let SandboxCapability::Egress(EgressRule::HostPattern { hosts: allow }) = cap
                    {
                        allow.clone_from(&hosts);
                    }
                }
            }
        }

        let mut manifest = derived.adapter_manifest(env!("CARGO_PKG_VERSION"));
        crate::async_runtime::grant_discovery(&derived, &mut manifest);
        manifest.validate().map_err(invalid)?;
        let code =
            crate::psychoscript::guard_script(&code, crate::async_runtime::HEAP_BYTES, false)
                .map_err(invalid)?;
        let program = Runtime::make()
            .limits(crate::async_runtime::limits())
            .compile(&code)
            .map_err(diagnostic)?;
        Ok(Self {
            program,
            spec,
            derived,
            manifest,
            tls,
        })
    }

    pub fn derived(&self) -> &Derived {
        &self.derived
    }
}
