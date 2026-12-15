//! Forms that connect readings, people and alerts already in a home.
use super::*;
use serde_json::json;
use wrath_adapter_alarm::config as alarm;
use wrath_adapter_presence as presence;

const fn number(
    key: &'static str,
    label: &'static str,
    help: &'static str,
    default: f64,
    min: f64,
    max: f64,
) -> FieldSpec {
    FieldSpec::base(key, label, FieldKind::Number, help).number(Some(default), min, max)
}

pub(super) const ENERGY: &[FieldSpec] = &[
    FieldSpec {
        default_text: Some("USD"),
        ..text("currency", "Currency", "Three letters, like USD or EUR.")
    },
    number(
        "import_rate_per_kwh",
        "Import price per kWh",
        "What you pay for electricity.",
        0.15,
        0.0,
        f64::MAX,
    ),
    number(
        "export_rate_per_kwh",
        "Export price per kWh",
        "What you earn for electricity you send back.",
        0.05,
        0.0,
        f64::MAX,
    ),
    text(
        "price_source",
        "Live prices",
        "Optional. Enter the source of your prices, like /prices/day.",
    ),
    group(
        "bindings",
        "Meters",
        "Choose what each meter measures.",
        &[
            text(
                "glob",
                "Meter",
                "For example, /home/grid or /home/solar/**.",
            )
            .required(),
            select(
                "role",
                "Reading",
                "How to count this meter.",
                &[
                    ("grid_import", "Grid import"),
                    ("grid_export", "Grid export"),
                    ("grid_net", "Net grid use"),
                    ("solar", "Solar production"),
                    ("battery_charge", "Battery charge"),
                    ("battery_discharge", "Battery discharge"),
                    ("battery_net", "Net battery use"),
                    ("ev_charger", "EV charger"),
                ],
            ),
        ],
        MAX_DEVICES,
    ),
];

pub(super) const ALARM: &[FieldSpec] = &[
    FieldSpec {
        required: false,
        ..group(
            "users",
            "Users",
            "Give each person their own PIN.",
            &[
                text("name", "Name", "Who uses this PIN.").required(),
                secret(
                    "pin",
                    "PIN",
                    "Use 4 to 32 characters without spaces. Saved in the hub's vault.",
                )
                .required(),
                toggle(
                    "can_arm",
                    "Can arm",
                    "Allow this PIN to arm the panel.",
                    true,
                ),
                toggle(
                    "can_disarm",
                    "Can disarm",
                    "Allow this PIN to disarm or silence the panel.",
                    true,
                ),
                toggle(
                    "can_panic",
                    "Can trigger panic",
                    "Allow this PIN to trigger the panic alarm.",
                    true,
                ),
            ],
            alarm::MAX_USERS as u32,
        )
    },
    FieldSpec {
        required: false,
        ..group(
            "sensors",
            "Sensors",
            "Choose which sensors the panel watches.",
            &[
                text("name", "Name", "For example, Front door.").required(),
                text(
                    "path",
                    "Sensor",
                    "Enter the sensor address, like /home/door.",
                )
                .required(),
                select(
                    "kind",
                    "Reading",
                    "What this sensor reports.",
                    &[
                        ("contact", "Contact"),
                        ("motion", "Motion"),
                        ("occupancy", "Occupancy"),
                        ("smoke", "Smoke"),
                        ("leak", "Leak"),
                        ("co", "Carbon monoxide"),
                    ],
                ),
                select(
                    "zone",
                    "Zone",
                    "Choose 24-hour safety for smoke, leaks and carbon monoxide.",
                    &[
                        ("perimeter", "Perimeter"),
                        ("interior", "Interior"),
                        ("twenty_four_hour_safety", "24-hour safety"),
                    ],
                ),
                toggle(
                    "invert",
                    "Reverse reading",
                    "Turn on if the contact reports open when closed.",
                    false,
                ),
            ],
            alarm::MAX_SENSORS as u32,
        )
    },
    number(
        "exit_secs",
        "Exit delay",
        "Seconds to leave after arming.",
        0.0,
        0.0,
        alarm::MAX_EXIT_DELAY_SECS as f64,
    ),
    number(
        "entry_secs",
        "Entry delay",
        "Seconds to disarm after entering.",
        0.0,
        0.0,
        alarm::MAX_ENTRY_DELAY_SECS as f64,
    ),
    number(
        "max_failures",
        "Failed attempts",
        "Wrong PINs allowed before a lockout.",
        alarm::DEFAULT_LOCKOUT_FAILURES as f64,
        alarm::MIN_LOCKOUT_FAILURES as f64,
        alarm::MAX_LOCKOUT_FAILURES as f64,
    ),
    number(
        "lockout_secs",
        "Lockout time",
        "Seconds before another attempt.",
        alarm::DEFAULT_LOCKOUT_SECS as f64,
        alarm::MIN_LOCKOUT_SECS as f64,
        alarm::MAX_LOCKOUT_SECS as f64,
    ),
    toggle(
        "require_pin_to_arm",
        "Require PIN to arm",
        "Ask for a PIN when arming.",
        false,
    ),
    toggle(
        "require_pin_to_disarm",
        "Require PIN to disarm",
        "Ask for a PIN to disarm, bypass or silence.",
        false,
    ),
    toggle(
        "require_pin_to_panic",
        "Require PIN for panic",
        "Ask for a PIN to trigger the panic alarm.",
        false,
    ),
];

pub(super) const PRESENCE: &[FieldSpec] = &[
    group("people", "People", "Add the people you want to track.", &[
        text("name", "Name", "Give each person a different name.").required(),
        text("wifi_macs", "Wi-Fi address", "Optional. With UniFi, enter one phone's MAC address, like 00:11:22:33:44:55."),
        secret("webhook_secret", "Webhook key", "Optional. Use a unique signing key of at least 32 bytes. Saved in the hub's vault."),
    ], presence::MAX_TRACKED_PEOPLE as u32),
    text("webhook_bind", "Webhook address", "Optional. Enter the hub's local address and port, like 192.168.1.20:8799, to receive signed updates."),
    FieldSpec {required: false, ..group("zones", "Places", "Choose where to check for arrivals and departures.", &[
        text("name", "Name", "For example, Home.").required(),
        FieldSpec {help: "Latitude of this place, in degrees.", ..LATITUDE},
        FieldSpec {help: "Longitude of this place, in degrees.", ..LONGITUDE},
        number("radius_m", "Radius", "Distance from the centre in metres.", 100.0, f64::MIN_POSITIVE, f64::MAX),
    ], presence::MAX_ZONES as u32)},
];

pub(super) const NOTIFY: &[FieldSpec] = &[
    group("channels", "Channels", "The first channel receives alerts by default.", &[
        text("name", "Name", "For example, Door alerts.").required(),
        select("kind", "Service", "Choose how to deliver alerts.", &[("ntfy", "ntfy"), ("webhook", "Signed webhook")]),
        text("url", "Local URL", "Enter an HTTP or HTTPS address on your home network without sign-in details. HTTP is unencrypted.").required(),
        text("topic", "Topic", "Enter the ntfy topic to publish to.").required().only_when("kind", "ntfy"),
        secret("secret", "Token or signing key", "Required for a webhook. Optional for ntfy. Saved in the hub's vault."),
    ], MAX_DEVICES),
    text("allowed_cidrs", "Allowed networks", "Optional. Enter local ranges separated by commas, like 192.168.1.0/24. Leave blank to use the channel addresses."),
];

// Cross-field checks run before the admin actor touches the vault or disk.
pub(super) fn check(
    id: &str,
    values: &mut Validated,
    current: &BTreeMap<String, Value>,
    saved: &BTreeSet<String>,
    ctx: &FormContext<'_>,
) -> Result<(), FieldError> {
    match id {
        "energy" => {
            let currency = values.str("currency").unwrap_or_default();
            if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err(FieldError::invalid(
                    "currency",
                    "Enter a three-letter currency code, like USD.",
                ));
            }
            values
                .values
                .insert("currency".into(), json!(currency.to_ascii_uppercase()));
            if values
                .str("price_source")
                .is_some_and(|p| wrath_core::Path::new(p).is_err())
            {
                return Err(FieldError::invalid(
                    "price_source",
                    "Enter the source address, like /prices/day.",
                ));
            }
            for (i, item) in values.items("bindings").iter().enumerate() {
                wrath_core::PathGlob::new(item["glob"].as_str().unwrap_or_default()).map_err(
                    |_| {
                        FieldError::invalid(
                            "glob",
                            "Enter a meter address, like /home/grid or /home/solar/**.",
                        )
                        .at("bindings", i)
                    },
                )?;
            }
        }
        "alarm" => {
            let users = values.items("users");
            let sensors = values.items("sensors");
            if sensors.is_empty() && users.is_empty() {
                return Err(FieldError::invalid(
                    "sensors",
                    "An alarm needs its sensors or at least one user with a PIN.",
                ));
            }
            for key in ["exit_secs", "entry_secs", "max_failures", "lockout_secs"] {
                if values.f64(key).is_some_and(|n| n.fract() != 0.0) {
                    return Err(FieldError::invalid(key, "Enter a whole number."));
                }
            }
            for (i, item) in sensors.iter().enumerate() {
                if wrath_core::Path::new(item["path"].as_str().unwrap_or_default()).is_err() {
                    return Err(FieldError::invalid(
                        "path",
                        "Enter the sensor address, like /home/door.",
                    )
                    .at("sensors", i));
                }
                if matches!(item["kind"].as_str(), Some("smoke" | "leak" | "co"))
                    && item["zone"] != "twenty_four_hour_safety"
                {
                    return Err(FieldError::invalid(
                        "zone",
                        "Choose 24-hour safety for this sensor.",
                    )
                    .at("sensors", i));
                }
            }
            for (required, permission) in [
                ("require_pin_to_arm", "can_arm"),
                ("require_pin_to_disarm", "can_disarm"),
                ("require_pin_to_panic", "can_panic"),
            ] {
                if values.toggle(required) == Some(true)
                    && !users.iter().any(|user| user[permission] == true)
                {
                    return Err(FieldError::invalid(
                        required,
                        "Allow at least one user to do this with their PIN.",
                    ));
                }
            }
        }
        "presence" => {
            let mut macs = BTreeSet::new();
            let mut signed = false;
            for (i, person) in values.items("people").iter().enumerate() {
                let name = person["name"].as_str().unwrap_or_default();
                if !presence::is_valid_person_slug(name) {
                    return Err(FieldError::invalid(
                        "name",
                        "Use a shorter name, up to 32 letters or digits.",
                    )
                    .at("people", i));
                }
                if let Some(mac) = person.get("wifi_macs").and_then(Value::as_str) {
                    let mac = wrath_adapter_unifi::MacAddress::parse(mac).map_err(|_| {
                        FieldError::invalid(
                            "wifi_macs",
                            "Enter one Wi-Fi address, like 00:11:22:33:44:55.",
                        )
                        .at("people", i)
                    })?;
                    if !macs.insert(mac) {
                        return Err(FieldError::invalid(
                            "wifi_macs",
                            "This Wi-Fi address already belongs to another person.",
                        )
                        .at("people", i));
                    }
                }
                let key = format!("people.{name}.webhook_secret");
                signed |= saved.contains(&key) || values.secrets.contains_key(&key);
            }
            for (i, zone) in values.items("zones").iter().enumerate() {
                if !presence::is_valid_zone_token(zone["name"].as_str().unwrap_or_default()) {
                    return Err(FieldError::invalid(
                        "name",
                        "Use a shorter place name, up to 32 letters or digits.",
                    )
                    .at("zones", i));
                }
            }
            if let Some(bind) = values.str("webhook_bind") {
                if !signed {
                    return Err(FieldError::invalid(
                        "webhook_bind",
                        "Enter a webhook key for at least one person first.",
                    ));
                }
                let addr = bind.parse::<std::net::SocketAddr>().map_err(|_| {
                    FieldError::invalid(
                        "webhook_bind",
                        "Enter the hub's local address and port, like 192.168.1.20:8799.",
                    )
                })?;
                check_host(
                    &text("webhook_bind", "", ""),
                    &addr.ip().to_string(),
                    ctx.local_cidrs,
                )?;
            }
        }
        "notify" => check_channels(values, current, saved, ctx)?,
        _ => {}
    }
    Ok(())
}

// A narrower range is safe only when its containing home range also covers its prefix.
fn local_range(cidr: &str, home: &[String]) -> bool {
    let Some((ip, bits)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(bits)) = (ip.parse::<IpAddr>(), bits.parse::<u8>()) else {
        return false;
    };
    wrath_core::is_strictly_local_cidr(cidr)
        && home.iter().any(|range| {
            range
                .split_once('/')
                .and_then(|(_, n)| n.parse::<u8>().ok())
                .is_some_and(|n| n <= bits)
                && wrath_adapter_vault::network::ip_in_cidrs(ip, std::slice::from_ref(range))
        })
}

fn check_channels(
    values: &mut Validated,
    current: &BTreeMap<String, Value>,
    saved: &BTreeSet<String>,
    ctx: &FormContext<'_>,
) -> Result<(), FieldError> {
    let ranges: Vec<_> = values
        .str("allowed_cidrs")
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    if !ranges.iter().all(|r| local_range(r, ctx.local_cidrs)) {
        return Err(FieldError::invalid(
            "allowed_cidrs",
            "Use home network ranges only, like 192.168.1.0/24.",
        ));
    }
    let mut hosts = Vec::new();
    for (i, channel) in values.items("channels").iter().enumerate() {
        let invalid = |field: &str, msg: &str| FieldError::invalid(field, msg).at("channels", i);
        let name = channel["name"].as_str().unwrap_or_default();
        wrath_adapter_notify::validate_channel_name(name)
            .map_err(|_| invalid("name", "Choose a shorter channel name."))?;
        let raw = channel["url"].as_str().unwrap_or_default();
        let url = url::Url::parse(raw)
            .ok()
            .filter(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && !raw.contains(['@', '\\'])
            })
            .ok_or_else(|| {
                invalid(
                    "url",
                    "Enter an HTTP or HTTPS address without credentials, a query or a fragment.",
                )
            })?;
        let host = check_host(
            &text("url", "", ""),
            url.host_str().unwrap_or_default(),
            ctx.local_cidrs,
        )
        .map_err(|err| err.at("channels", i))?;
        if !ranges.is_empty()
            && host
                .parse()
                .is_ok_and(|ip| !wrath_adapter_vault::network::ip_in_cidrs(ip, &ranges))
        {
            return Err(invalid("url", "Use an address in the allowed networks."));
        }
        hosts.push(host);
        if let Some(topic) = channel.get("topic").and_then(Value::as_str) {
            if topic.len() > 64
                || !topic
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err(invalid(
                    "topic",
                    "Use up to 64 letters, digits, underscores or hyphens.",
                ));
            }
        }
        let key = format!("channels.{name}.secret");
        if !values.secrets.contains_key(&key) {
            if saved.contains(&key) {
                let prior = current
                    .get("channels")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .find(|old| old.get(ITEM_ID_KEY).unwrap_or(&old["name"]) == name);
                if prior.is_none_or(|old| {
                    old["kind"] != channel["kind"]
                        || old["url"] != channel["url"]
                        || old.get("topic") != channel.get("topic")
                }) {
                    return Err(invalid(
                        "secret",
                        "Replace or forget the saved key when changing the destination.",
                    ));
                }
            } else if channel["kind"] == "webhook" {
                return Err(invalid("secret", "Enter the webhook signing key."));
            }
        }
    }
    let ranges = if ranges.is_empty() {
        pinned_all(hosts.iter().map(String::as_str), ctx.local_cidrs)
    } else {
        ranges
    };
    values
        .values
        .insert("allowed_cidrs".into(), json!(ranges.join(", ")));
    Ok(())
}

// Only checked, public fields enter this table. Credentials come exclusively from handles.
pub(super) fn section(
    id: &str,
    values: &Validated,
    handles: &BTreeMap<String, String>,
    enabled: bool,
) -> Option<toml::Table> {
    let mut table = toml::Table::try_from(&values.values).ok()?;
    table.insert("enabled".into(), enabled.into());
    match id {
        "energy" => {
            for (key, setting) in [
                ("import_rate_per_kwh", "default_import_rate"),
                ("export_rate_per_kwh", "default_export_rate"),
            ] {
                table.remove(key);
                table.insert(setting.into(), values.f64(key)?.into());
            }
        }
        "alarm" => {
            for (index, user) in table
                .get_mut("users")?
                .as_array_mut()?
                .iter_mut()
                .enumerate()
            {
                let user = user.as_table_mut()?;
                let key = format!("users.{}.pin", user.get("name")?.as_str()?);
                user.insert(
                    "pin_secret_handle".into(),
                    handles.get(&key)?.clone().into(),
                );
                user.insert("slot_id".into(), (index + 1).to_string().into());
            }
            for (group, keys) in [
                ("delays", ["entry_secs", "exit_secs"]),
                ("lockout", ["max_failures", "lockout_secs"]),
            ] {
                let mut settings = toml::Table::new();
                for key in keys {
                    settings.insert(key.into(), table.remove(key)?);
                }
                table.insert(group.into(), settings.into());
            }
        }
        "presence" => {
            let mut secrets = toml::Table::new();
            let mut wifi = toml::Table::new();
            for person in table.get_mut("people")?.as_array_mut()? {
                let name = person.get("name")?.as_str()?.to_string();
                if let Some(handle) = handles.get(&format!("people.{name}.webhook_secret")) {
                    secrets.insert(name.clone(), handle.clone().into());
                }
                if let Some(mac) = person.get("wifi_macs") {
                    wifi.insert(name.clone(), mac.clone());
                }
                *person = name.into();
            }
            if !secrets.is_empty() {
                table.insert("webhook_secrets".into(), secrets.into());
            }
            if !wifi.is_empty() {
                table.insert("wifi_macs".into(), wifi.into());
            }
            for zone in table.get_mut("zones")?.as_array_mut()? {
                let zone = zone.as_table_mut()?;
                for (key, setting) in [("latitude", "lat"), ("longitude", "lon")] {
                    let coordinate = zone.remove(key)?;
                    zone.insert(setting.into(), coordinate);
                }
            }
        }
        "notify" => {
            let channels = table.get_mut("channels")?.as_array_mut()?;
            let default = channels.first()?.get("name")?.clone();
            for channel in channels {
                let channel = channel.as_table_mut()?;
                let key = format!("channels.{}.secret", channel.get("name")?.as_str()?);
                if let Some(handle) = handles.get(&key) {
                    channel.insert("secret_handle".into(), handle.clone().into());
                }
            }
            table.insert("default_channel".into(), default);
            table.insert(
                "allowed_cidrs".into(),
                strings(
                    values
                        .str("allowed_cidrs")?
                        .split(',')
                        .map(|s| s.trim().to_owned())
                        .collect(),
                ),
            );
        }
        _ => return None,
    }
    Some(table)
}

// Project only the fields that can be edited. In particular an environment value or
// inline verifier from an owner-managed file must never be returned as a form value.
pub(super) fn settings(
    id: &str,
    config: &DaemonConfig,
    values: &mut BTreeMap<String, Value>,
    secrets: &mut Vec<(String, Option<String>)>,
) -> Option<bool> {
    let (enabled, fields) = match id {
        "energy" => {
            let s = config.energy.as_ref()?;
            (
                s.enabled,
                json!({"currency":s.currency,"import_rate_per_kwh":number_value(s.default_import_rate),
                "export_rate_per_kwh":number_value(s.default_export_rate),"price_source":s.price_source,"bindings":s.bindings}),
            )
        }
        "alarm" => {
            let s = config.alarm.as_ref()?;
            let users: Vec<_> = s
                .users
                .iter()
                .map(|user| {
                    let name = user.name.as_deref().unwrap_or(&user.slot_id);
                    secrets.push((format!("users.{name}.pin"), user.pin_secret_handle.clone()));
                    json!({
                        "name": name, "can_arm": user.can_arm,
                        "can_disarm": user.can_disarm, "can_panic": user.can_panic
                    })
                })
                .collect();
            (
                s.enabled,
                json!({"users":users,"sensors":s.sensors,"entry_secs":s.delays.entry_secs,"exit_secs":s.delays.exit_secs,
                "max_failures":s.lockout.max_failures,"lockout_secs":s.lockout.lockout_secs,
                "require_pin_to_arm":s.require_pin_to_arm,"require_pin_to_disarm":s.require_pin_to_disarm,"require_pin_to_panic":s.require_pin_to_panic}),
            )
        }
        "presence" => {
            let s = config.presence.as_ref()?;
            let people: Vec<_> = s
                .people
                .iter()
                .map(|name| {
                    secrets.push((
                        format!("people.{name}.webhook_secret"),
                        s.webhook_secrets.get(name).cloned(),
                    ));
                    let mut person = json!({"name":name});
                    if let Some(mac) = s.wifi_macs.get(name) {
                        person["wifi_macs"] = json!(mac);
                    }
                    person
                })
                .collect();
            let zones: Vec<_> = s
                .zones
                .iter()
                .map(|zone| {
                    json!({
                        "name": zone.name, "latitude": number_value(zone.lat),
                        "longitude": number_value(zone.lon), "radius_m": number_value(zone.radius_m)
                    })
                })
                .collect();
            (
                s.enabled,
                json!({"people":people,"zones":zones,"webhook_bind":s.webhook_bind}),
            )
        }
        "notify" => {
            let s = config.notify.as_ref()?;
            let channels: Vec<_> = s
                .channels
                .iter()
                .map(|channel| {
                    secrets.push((
                        format!("channels.{}.secret", channel.name),
                        channel.secret_handle.clone(),
                    ));
                    let mut item =
                        json!({"name":channel.name,"kind":channel.kind,"url":channel.url});
                    if let Some(topic) = &channel.topic {
                        item["topic"] = json!(topic);
                    }
                    item
                })
                .collect();
            (
                s.enabled,
                json!({"channels":channels,"allowed_cidrs":s.allowed_cidrs.join(", ")}),
            )
        }
        _ => return None,
    };
    values.extend(
        fields
            .as_object()?
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), v.clone())),
    );
    Some(enabled)
}
