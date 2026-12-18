//! `wrath sunrun login`: interactive one-time SMS/email OTP sign-in for mySunrun.
//!
//! Exchanges a 6-digit verification code directly with `https://gateway.sunrun.com`
//! and seals the returned `access_token` and `refresh_token` onto the connected hub's
//! encrypted vault via the integration admin API. Tokens are never printed to stdout.

use std::io::{BufRead, Write};
use std::time::Duration;

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_protocol::{AddIntegrationRequest, ChangeIntegrationRequest};

use crate::everyday::Hub;
use crate::problem::{Exit, Problem};

const SUNRUN_BASE_URL: &str = "https://gateway.sunrun.com";

#[derive(Debug, Args)]
pub struct SunrunArgs {
    #[command(subcommand)]
    pub command: SunrunCommand,
}

#[derive(Debug, Subcommand)]
pub enum SunrunCommand {
    /// Sign in to mySunrun with a one-time SMS or email code and seal tokens in the hub vault
    Login {
        /// Mobile phone number on your Sunrun account (e.g. +15551234567)
        #[arg(long, conflicts_with = "email")]
        phone: Option<String>,

        /// Email address on your Sunrun account
        #[arg(long, conflicts_with = "phone")]
        email: Option<String>,

        /// Optional 6-digit verification code (omit to be prompted after the code is sent)
        #[arg(long)]
        code: Option<String>,

        /// Optional Sunrun prospect ID (defaults to the first site on the account)
        #[arg(long)]
        prospect_id: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Contact {
    Phone(String),
    Email(String),
}

pub(crate) fn parse_contact(raw: &str, force_email: bool) -> Result<Contact, Problem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Problem::usage("missing_contact", "Enter a phone number or email address."));
    }
    if force_email || trimmed.contains('@') {
        if trimmed.contains(char::is_whitespace) || !trimmed.contains('@') {
            return Err(Problem::usage("invalid_email", "That does not look like an email address."));
        }
        return Ok(Contact::Email(trimmed.to_string()));
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    let normalized = if digits.len() == 10 {
        format!("+1{digits}")
    } else if (digits.len() == 11 && digits.starts_with('1'))
        || (trimmed.starts_with('+') && (8..=15).contains(&digits.len()))
    {
        format!("+{digits}")
    } else {
        return Err(Problem::usage(
            "invalid_phone",
            "Enter a 10-digit US number or an international number starting with +.",
        ));
    };
    Ok(Contact::Phone(normalized))
}

#[derive(Serialize)]
struct RequestPasswordless<'a> {
    email: Option<&'a str>,
    phone: Option<&'a str>,
    #[serde(rename = "prospectId")]
    prospect_id: Option<&'a str>,
}

#[derive(Deserialize)]
struct RequestPasswordlessReply {
    #[serde(default)]
    token: String,
}

#[derive(Serialize)]
struct RespondPasswordless<'a> {
    email: Option<&'a str>,
    phone: Option<&'a str>,
    code: &'a str,
}

#[derive(Deserialize)]
struct RespondPasswordlessReply {
    #[serde(default)]
    data: Option<TokenData>,
    #[serde(rename = "opportunitiesWithContracts", default)]
    opportunities: Vec<Opportunity>,
}

#[derive(Deserialize)]
struct TokenData {
    #[serde(rename = "accessToken", default)]
    access_token: String,
    #[serde(rename = "refreshToken", default)]
    refresh_token: String,
}

#[derive(Deserialize)]
struct Opportunity {
    #[serde(default)]
    prospect_id: Option<Value>,
}

struct SunrunSession {
    access_token: String,
    refresh_token: String,
    first_prospect_id: Option<String>,
}

fn http_client() -> Result<reqwest::Client, Problem> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("wrath/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| Problem::failed("http_client", format!("Could not create HTTP client: {e}")))
}

async fn request_code(
    client: &reqwest::Client,
    base_url: &str,
    contact: &Contact,
) -> Result<String, Problem> {
    let (email, phone) = match contact {
        Contact::Email(e) => (Some(e.as_str()), None),
        Contact::Phone(p) => (None, Some(p.as_str())),
    };
    let resp = client
        .post(format!("{base_url}/portal-auth/request-passwordless"))
        .header("Accept", "application/json")
        .json(&RequestPasswordless {
            email,
            phone,
            prospect_id: None,
        })
        .send()
        .await
        .map_err(|e| Problem::failed("sunrun_network", format!("Could not reach Sunrun: {e}")))?;
    if !resp.status().is_success() {
        return Err(Problem::failed(
            "sunrun_auth",
            format!("Sunrun refused the login request (HTTP {}).", resp.status().as_u16()),
        ));
    }
    let body: RequestPasswordlessReply = resp
        .json()
        .await
        .map_err(|_| Problem::failed("sunrun_auth", "Sunrun returned an unexpected login reply."))?;
    let token = body.token.trim().to_string();
    if token.is_empty() {
        return Err(Problem::failed("sunrun_auth", "Sunrun did not return a verification token."));
    }
    Ok(token)
}

async fn verify_code(
    client: &reqwest::Client,
    base_url: &str,
    contact: &Contact,
    request_token: &str,
    code: &str,
) -> Result<SunrunSession, Problem> {
    let (email, phone) = match contact {
        Contact::Email(e) => (Some(e.as_str()), None),
        Contact::Phone(p) => (None, Some(p.as_str())),
    };
    let resp = client
        .post(format!("{base_url}/portal-auth/respond-passwordless"))
        .header("Accept", "application/json")
        .header("Authorization", request_token)
        .json(&RespondPasswordless { email, phone, code })
        .send()
        .await
        .map_err(|e| Problem::failed("sunrun_network", format!("Could not reach Sunrun: {e}")))?;
    if !resp.status().is_success() {
        return Err(Problem::failed(
            "sunrun_auth",
            format!("Sunrun rejected the verification code (HTTP {}).", resp.status().as_u16()),
        ));
    }
    let body: RespondPasswordlessReply = resp
        .json()
        .await
        .map_err(|_| Problem::failed("sunrun_auth", "Sunrun returned an unexpected token reply."))?;
    let data = body
        .data
        .ok_or_else(|| Problem::failed("sunrun_auth", "Sunrun reply did not include tokens."))?;
    let access_token = data.access_token.trim().to_string();
    let refresh_token = data.refresh_token.trim().to_string();
    if access_token.is_empty() || refresh_token.is_empty() {
        return Err(Problem::failed(
            "sunrun_auth",
            "Sunrun reply was missing accessToken or refreshToken.",
        ));
    }
    let first_prospect_id = body.opportunities.into_iter().find_map(|o| {
        match o.prospect_id? {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }
    });
    Ok(SunrunSession {
        access_token,
        refresh_token,
        first_prospect_id,
    })
}

fn read_line_prompt(
    prompt: &str,
    input: &mut dyn BufRead,
    err: &mut dyn Write,
    interactive: bool,
) -> Result<String, Problem> {
    if !interactive {
        return Err(Problem::usage(
            "non_interactive",
            "Pass --phone (or --email) and --code when running non-interactively.",
        ));
    }
    let _ = write!(err, "{prompt}");
    let _ = err.flush();
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| Problem::failed("stdin", format!("Could not read input: {e}")))?;
    Ok(line.trim().to_string())
}

pub async fn run(
    hub: &Hub,
    command: &SunrunCommand,
    input: &mut dyn BufRead,
    interactive: bool,
    json_out: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), Problem> {
    let SunrunCommand::Login {
        phone,
        email,
        code,
        prospect_id,
    } = command;

    let contact = if let Some(p) = phone {
        parse_contact(p, false)?
    } else if let Some(e) = email {
        parse_contact(e, true)?
    } else {
        let entered = read_line_prompt(
            "Sunrun phone number or email: ",
            input,
            err,
            interactive,
        )?;
        parse_contact(&entered, false)?
    };

    let client = http_client()?;
    let request_token = request_code(&client, SUNRUN_BASE_URL, &contact).await?;
    if interactive && code.is_none() {
        let _ = writeln!(err, "Verification code requested from Sunrun.");
    }

    let entered_code = match code {
        Some(c) => c.trim().to_string(),
        None => read_line_prompt("6-digit verification code: ", input, err, interactive)?,
    };
    if entered_code.is_empty() {
        return Err(Problem::usage("missing_code", "Verification code cannot be empty."));
    }

    let session = verify_code(&client, SUNRUN_BASE_URL, &contact, &request_token, &entered_code).await?;

    let mut values = serde_json::Map::new();
    values.insert("access_token".to_string(), Value::String(session.access_token));
    values.insert("refresh_token".to_string(), Value::String(session.refresh_token));
    let chosen_site = prospect_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(session.first_prospect_id);
    if let Some(site) = &chosen_site {
        values.insert("prospect_id".to_string(), Value::String(site.clone()));
    }

    let already_installed = hub
        .client
        .list_integrations()
        .await
        .map(|resp| resp.integrations.iter().any(|i| i.id == "sunrun"))
        .unwrap_or(false);

    let result = if already_installed {
        hub.client
            .change_integration(
                "sunrun",
                &ChangeIntegrationRequest {
                    values: Some(values),
                    enabled: Some(true),
                    clear_secrets: Vec::new(),
                },
            )
            .await
    } else {
        hub.client
            .add_integration(
                "sunrun",
                &AddIntegrationRequest {
                    values,
                    found_id: None,
                },
            )
            .await
    };

    let response = result.map_err(|e| {
        Problem::new(
            Exit::Failed,
            "hub_save_failed",
            format!("Signed in to Sunrun, but could not save tokens to the hub: {e}"),
        )
    })?;

    if json_out {
        let _ = writeln!(
            out,
            "{}",
            json!({
                "integration": "sunrun",
                "action": if already_installed { "updated" } else { "added" },
                "prospect_id": chosen_site,
                "state": format!("{:?}", response.integration.state).to_lowercase(),
            })
        );
    } else {
        let verb = if already_installed { "Updated" } else { "Added" };
        match chosen_site {
            Some(site) => {
                let _ = writeln!(out, "{verb} Sunrun (site {site}). Tokens are sealed in the hub vault.");
            }
            None => {
                let _ = writeln!(out, "{verb} Sunrun. Tokens are sealed in the hub vault.");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_phone_and_email_contacts() {
        assert_eq!(
            parse_contact("(555) 123-4567", false).unwrap(),
            Contact::Phone("+15551234567".to_string())
        );
        assert_eq!(
            parse_contact("1-555-123-4567", false).unwrap(),
            Contact::Phone("+15551234567".to_string())
        );
        assert_eq!(
            parse_contact("+447700900123", false).unwrap(),
            Contact::Phone("+447700900123".to_string())
        );
        assert_eq!(
            parse_contact("owner@example.com", false).unwrap(),
            Contact::Email("owner@example.com".to_string())
        );
        assert!(parse_contact("123", false).is_err());
        assert!(parse_contact("not an email", true).is_err());
    }
}
