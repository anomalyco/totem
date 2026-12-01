//! Auto-discovery fingerprint matching engine.
//!
//! Enables community adapters (not just first-party built-ins) to declare mDNS, SSDP,
//! USB VID:PID, and BLE discovery fingerprints in their signed package manifest so
//! Totem can recommend them automatically when new hardware or services appear.

use std::collections::BTreeMap;

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::error::RegistryError;
use crate::manifest::{
    AdapterPackageManifest, DiscoveryFingerprint, RegistryIndex, RevocationList, RuntimeKind,
    TrustTier,
};

/// Ranked adapter recommendation returned by [`match_discovery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterSuggestion {
    pub adapter_id: String,
    pub version: Version,
    pub trust_tier: TrustTier,
    pub runtime: RuntimeKind,
    pub description: String,
    pub matched_fingerprint: DiscoveryFingerprint,
    /// Higher score indicates a more specific fingerprint match.
    pub confidence_score: u32,
    pub match_reasons: Vec<String>,
}

/// Matches an observed `discovery_fingerprint` against all non-revoked adapters in `index`.
///
/// Deduplicates multiple versions of the same adapter (picking the highest non-revoked
/// version) and ranks suggestions by `(confidence_score DESC, trust_tier DESC, adapter_id ASC)`.
pub fn match_discovery(
    index: &RegistryIndex,
    discovery_fingerprint: &DiscoveryFingerprint,
) -> Vec<AdapterSuggestion> {
    match_discovery_in_packages(
        &index.packages,
        index.revocations.as_ref(),
        discovery_fingerprint,
    )
}

/// Matches an observed `discovery_fingerprint` against an explicit slice of packages and
/// optional revocation list.
pub fn match_discovery_in_packages(
    packages: &[AdapterPackageManifest],
    revocations: Option<&RevocationList>,
    observed: &DiscoveryFingerprint,
) -> Vec<AdapterSuggestion> {
    let mut best_per_adapter: BTreeMap<String, AdapterSuggestion> = BTreeMap::new();

    for pkg in packages {
        if let Some(rev) = revocations {
            if rev.check_package(pkg, None).is_some() {
                continue;
            }
        }

        // Find the highest-scoring matching fingerprint declared by this package version.
        let mut best_match: Option<(u32, Vec<String>, &DiscoveryFingerprint)> = None;
        for declared in &pkg.discovery_fingerprints {
            if let Some((score, reasons)) = score_fingerprint_match(declared, observed) {
                let replace = best_match
                    .as_ref()
                    .is_none_or(|(prev_score, _, _)| score > *prev_score);
                if replace {
                    best_match = Some((score, reasons, declared));
                }
            }
        }

        let Some((score, reasons, matched_fp)) = best_match else {
            continue;
        };

        let candidate = AdapterSuggestion {
            adapter_id: pkg.id.clone(),
            version: pkg.version.clone(),
            trust_tier: pkg.trust_tier,
            runtime: pkg.runtime,
            description: pkg.description.clone(),
            matched_fingerprint: matched_fp.clone(),
            confidence_score: score,
            match_reasons: reasons,
        };

        match best_per_adapter.get(&pkg.id) {
            Some(existing) if existing.version >= candidate.version => {}
            _ => {
                best_per_adapter.insert(pkg.id.clone(), candidate);
            }
        }
    }

    let mut suggestions: Vec<AdapterSuggestion> = best_per_adapter.into_values().collect();
    suggestions.sort_by(|a, b| {
        b.confidence_score
            .cmp(&a.confidence_score)
            .then_with(|| b.trust_tier.cmp(&a.trust_tier))
            .then_with(|| a.adapter_id.cmp(&b.adapter_id))
    });
    suggestions
}

/// Parses compact CLI discovery shorthand strings:
/// - `mdns:<service_type>` (e.g. `mdns:_hap._tcp.local.`)
/// - `usb:<vid_hex>[:<pid_hex>]` (e.g. `usb:10c4:ea60` or `usb:10c4`)
/// - `ssdp:<st>` (e.g. `ssdp:urn:schemas-upnp-org:service:AVTransport:1`)
/// - `ble:<service_uuid>` (e.g. `ble:0000fff6-0000-1000-8000-00805f9b34fb`)
pub fn parse_discovery_shorthand(raw: &str) -> Result<DiscoveryFingerprint, RegistryError> {
    let (scheme, rest) = raw.split_once(':').ok_or_else(|| {
        RegistryError::InvalidDiscoveryFingerprint(format!(
            "expected '<transport>:<spec>' shorthand, got '{raw}'"
        ))
    })?;
    match scheme.to_ascii_lowercase().as_str() {
        "mdns" => {
            let fp = DiscoveryFingerprint::Mdns {
                service_type: rest.trim().to_string(),
                instance_name: None,
                txt_records: BTreeMap::new(),
            };
            fp.validate()?;
            Ok(fp)
        }
        "ssdp" => {
            let fp = DiscoveryFingerprint::Ssdp {
                st: Some(rest.trim().to_string()),
                usn: None,
                manufacturer: None,
                model_name: None,
                server: None,
            };
            fp.validate()?;
            Ok(fp)
        }
        "usb" => {
            let mut parts = rest.split(':');
            let vid_str = parts.next().unwrap_or_default().trim();
            let vid = u16::from_str_radix(vid_str.trim_start_matches("0x"), 16).map_err(|_| {
                RegistryError::InvalidDiscoveryFingerprint(format!(
                    "invalid USB VID hex '{vid_str}'"
                ))
            })?;
            let pid = match parts.next() {
                Some(pid_str) if !pid_str.trim().is_empty() => {
                    let parsed = u16::from_str_radix(pid_str.trim().trim_start_matches("0x"), 16)
                        .map_err(|_| {
                            RegistryError::InvalidDiscoveryFingerprint(format!(
                                "invalid USB PID hex '{pid_str}'"
                            ))
                        })?;
                    Some(parsed)
                }
                _ => None,
            };
            let fp = DiscoveryFingerprint::Usb {
                vid,
                pid,
                manufacturer: None,
                product: None,
                description: None,
            };
            fp.validate()?;
            Ok(fp)
        }
        "ble" => {
            let fp = DiscoveryFingerprint::Ble {
                service_uuid: Some(rest.trim().to_string()),
                manufacturer_id: None,
                local_name: None,
            };
            fp.validate()?;
            Ok(fp)
        }
        other => Err(RegistryError::InvalidDiscoveryFingerprint(format!(
            "unsupported discovery transport '{other}' (expected mdns, ssdp, usb, or ble)"
        ))),
    }
}

fn score_fingerprint_match(
    declared: &DiscoveryFingerprint,
    observed: &DiscoveryFingerprint,
) -> Option<(u32, Vec<String>)> {
    match (declared, observed) {
        (
            DiscoveryFingerprint::Mdns {
                service_type: d_svc,
                instance_name: d_inst,
                txt_records: d_txt,
            },
            DiscoveryFingerprint::Mdns {
                service_type: o_svc,
                instance_name: o_inst,
                txt_records: o_txt,
            },
        ) => {
            if normalize_mdns_service(d_svc) != normalize_mdns_service(o_svc) {
                return None;
            }
            let mut score = 40u32;
            let mut reasons = vec![format!("mDNS service_type '{}'", normalize_mdns_service(d_svc))];

            if let Some(pat) = d_inst {
                let obs = o_inst.as_deref()?;
                if !glob_match_ci(pat, obs) {
                    return None;
                }
                score += 20;
                reasons.push(format!("instance_name matched '{pat}'"));
            }

            for (key, pat) in d_txt {
                let obs_val = o_txt
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v.as_str())?;
                if !glob_match_ci(pat, obs_val) {
                    return None;
                }
                score += 15;
                reasons.push(format!("TXT {key} matched '{pat}'"));
            }

            Some((score, reasons))
        }
        (
            DiscoveryFingerprint::Ssdp {
                st: d_st,
                usn: d_usn,
                manufacturer: d_mfg,
                model_name: d_model,
                server: d_srv,
            },
            DiscoveryFingerprint::Ssdp {
                st: o_st,
                usn: o_usn,
                manufacturer: o_mfg,
                model_name: o_model,
                server: o_srv,
            },
        ) => {
            let mut score = 0u32;
            let mut reasons = Vec::new();
            let mut matched_any = false;

            let checks = [
                ("st", d_st, o_st, 35u32),
                ("usn", d_usn, o_usn, 25u32),
                ("manufacturer", d_mfg, o_mfg, 20u32),
                ("model_name", d_model, o_model, 20u32),
                ("server", d_srv, o_srv, 15u32),
            ];
            for (label, declared_opt, observed_opt, weight) in checks {
                if let Some(pat) = declared_opt {
                    if pat.trim().is_empty() {
                        continue;
                    }
                    let obs = observed_opt.as_deref()?;
                    if !glob_match_ci(pat, obs) {
                        return None;
                    }
                    matched_any = true;
                    score += weight;
                    reasons.push(format!("SSDP {label} matched '{pat}'"));
                }
            }

            if matched_any {
                Some((score, reasons))
            } else {
                None
            }
        }
        (
            DiscoveryFingerprint::Usb {
                vid: d_vid,
                pid: d_pid,
                manufacturer: d_mfg,
                product: d_prod,
                description: d_desc,
            },
            DiscoveryFingerprint::Usb {
                vid: o_vid,
                pid: o_pid,
                manufacturer: o_mfg,
                product: o_prod,
                description: o_desc,
            },
        ) => {
            if d_vid != o_vid {
                return None;
            }
            let mut score = 30u32;
            let mut reasons = vec![format!("USB VID {:04x}", d_vid)];

            if let Some(mpid) = d_pid {
                if *o_pid != Some(*mpid) {
                    return None;
                }
                score += 40;
                reasons.push(format!("USB PID {:04x}", mpid));
            }

            for (label, declared_opt, observed_opt, weight) in [
                ("manufacturer", d_mfg, o_mfg, 15u32),
                ("product", d_prod, o_prod, 15u32),
                ("description", d_desc, o_desc, 20u32),
            ] {
                if let Some(pat) = declared_opt {
                    let obs = observed_opt.as_deref()?;
                    if !glob_match_ci(pat, obs) {
                        return None;
                    }
                    score += weight;
                    reasons.push(format!("USB {label} matched '{pat}'"));
                }
            }

            Some((score, reasons))
        }
        (
            DiscoveryFingerprint::Ble {
                service_uuid: d_uuid,
                manufacturer_id: d_mfg,
                local_name: d_name,
            },
            DiscoveryFingerprint::Ble {
                service_uuid: o_uuid,
                manufacturer_id: o_mfg,
                local_name: o_name,
            },
        ) => {
            let mut score = 0u32;
            let mut reasons = Vec::new();
            let mut matched_any = false;

            if let Some(du) = d_uuid {
                let ou = o_uuid.as_deref()?;
                if normalize_uuid(du) != normalize_uuid(ou) {
                    return None;
                }
                matched_any = true;
                score += 45;
                reasons.push(format!("BLE service_uuid '{du}'"));
            }

            if let Some(dm) = d_mfg {
                if *o_mfg != Some(*dm) {
                    return None;
                }
                matched_any = true;
                score += 30;
                reasons.push(format!("BLE manufacturer_id 0x{dm:04x}"));
            }

            if let Some(dn) = d_name {
                let on = o_name.as_deref()?;
                if !glob_match_ci(dn, on) {
                    return None;
                }
                matched_any = true;
                score += 20;
                reasons.push(format!("BLE local_name matched '{dn}'"));
            }

            if matched_any {
                Some((score, reasons))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn normalize_mdns_service(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_uuid(raw: &str) -> String {
    raw.trim().replace('-', "").to_ascii_lowercase()
}

/// Case-insensitive iterative wildcard matcher supporting `*` and `?` without backtracking blowup.
pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}
