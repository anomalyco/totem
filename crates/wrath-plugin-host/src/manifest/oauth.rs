//! OAuth fields are inputs to the vault. Only the resulting bearer handle is injectable.

use super::{problem, FieldKind, FieldSpec, ManifestProblem};
use serde::Deserialize;
use wrath_adapter_vault::TokenAuthMethod;

pub const OAUTH_ACCESS: &str = "__oauth_access";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthDecl {
    token_url: String,
    #[serde(default)]
    token_auth: TokenAuthMethod,
    secret: Option<String>,
    access_secret: Option<String>,
    #[serde(default)]
    raw_header: bool,
    client_id: Option<String>,
    client_secret: Option<String>,
    auth_code_url: Option<String>,
    redirect_uri: Option<String>,
    username: Option<String>,
    password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientId {
    Literal(String),
    Field(String),
}

/// The checked endpoint and setup keys. No credential values are stored in a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthPlan {
    pub token_url: String,
    pub token_auth: TokenAuthMethod,
    pub refresh_token: Option<String>,
    pub access_token: Option<String>,
    pub raw_header: bool,
    pub client_id: Option<ClientId>,
    pub client_secret: Option<String>,
    pub bootstrap: Option<BootstrapPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapPlan {
    pub auth_code_url: String,
    pub redirect_uri: String,
    pub username: String,
    pub password: String,
}

impl OAuthPlan {
    pub fn requires(&self, key: &str) -> bool {
        matches!(&self.client_id, Some(ClientId::Field(field)) if field == key)
            || self.client_secret.as_deref() == Some(key)
            || self
                .bootstrap
                .as_ref()
                .is_some_and(|p| p.username == key || p.password == key)
            || (self.bootstrap.is_none() && self.refresh_token.as_deref() == Some(key))
    }

    pub fn uses_secret(&self, key: &str) -> bool {
        self.refresh_token.as_deref() == Some(key)
            || self.access_token.as_deref() == Some(key)
            || self.client_secret.as_deref() == Some(key)
            || self.bootstrap.as_ref().is_some_and(|p| p.password == key)
    }
}

impl OAuthDecl {
    pub(super) fn derive(
        &self,
        fields: &[FieldSpec],
        loopback: bool,
    ) -> Result<OAuthPlan, ManifestProblem> {
        let field = |value: &str, kind| {
            let prefix = if kind == FieldKind::Secret {
                "secret://"
            } else {
                "field://"
            };
            value
                .strip_prefix(prefix)
                .filter(|key| fields.iter().any(|f| f.key == *key && f.kind == kind))
                .map(str::to_string)
                .ok_or_else(|| {
                    ManifestProblem(format!(
                        "oauth2 needs a declared {prefix}<field> of the matching kind"
                    ))
                })
        };
        let secret = |value: &str| field(value, FieldKind::Secret);
        let text = |value: &str| field(value, FieldKind::Text);
        let client_id = match self.client_id.as_deref() {
            Some(raw) if raw.starts_with("field://") => Some(ClientId::Field(text(raw)?)),
            Some(raw) if raw.trim().is_empty() || raw.contains("://") => {
                return problem("oauth2 client_id must be a literal or field://<field>")
            }
            Some(raw) => Some(ClientId::Literal(raw.into())),
            None if self.token_auth == TokenAuthMethod::Basic => {
                return problem("oauth2 basic needs client_id")
            }
            None => None,
        };
        let endpoint =
            |name, raw: &str| super::cloud_url(name, raw, loopback).map(|_| raw.to_owned());
        let bootstrap = match (&self.auth_code_url, &self.redirect_uri, &self.username, &self.password) {
            (Some(url), Some(uri), Some(user), Some(pass)) => Some(BootstrapPlan {
                auth_code_url: endpoint("auth_code_url", url)?,
                redirect_uri: endpoint("redirect_uri", uri)?,
                username: text(user)?,
                password: secret(pass)?,
            }),
            (None, None, None, None) if self.secret.is_some() => None,
            _ => return problem("oauth2 needs a refresh secret or all of auth_code_url, redirect_uri, username and password"),
        };
        Ok(OAuthPlan {
            token_url: endpoint("token_url", &self.token_url)?,
            token_auth: self.token_auth,
            refresh_token: self.secret.as_deref().map(secret).transpose()?,
            access_token: self.access_secret.as_deref().map(secret).transpose()?,
            raw_header: self.raw_header,
            client_id,
            client_secret: self.client_secret.as_deref().map(secret).transpose()?,
            bootstrap,
        })
    }
}
