use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use serde_json::Value;

use super::error::text;
use crate::config::ServerConfig;
use crate::user::jwt::{AuthMode, auth_mode};

const LOCKED: &str = "Koma is listening on the network without authentication. Set authMode, authUsername and authPassword in server.conf, then restart.";

pub fn bind_ip(config: &ServerConfig) -> Result<IpAddr, String> {
    let raw = config.string_value("ip").unwrap_or_default();
    parse_ip(&raw)
}

pub fn parse_ip(raw: &str) -> Result<IpAddr, String> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    trimmed
        .parse()
        .map_err(|_| format!("server.ip is not an IP address: {trimmed:?}"))
}

#[must_use]
pub fn auth_configured(mode: AuthMode, username: &str, password: &str) -> bool {
    mode != AuthMode::None && !username.trim().is_empty() && !password.is_empty()
}

#[must_use]
pub fn config_auth_configured(config: &ServerConfig) -> bool {
    auth_configured(
        auth_mode(config),
        &config.string_value("authUsername").unwrap_or_default(),
        &config.string_value("authPassword").unwrap_or_default(),
    )
}

pub fn listen_ip(config: &ServerConfig) -> Result<(IpAddr, Option<String>), String> {
    let ip = bind_ip(config)?;
    if ip.is_loopback() || config_auth_configured(config) {
        return Ok((ip, None));
    }
    let warning = format!(
        "WARNING: not listening on {ip}, because without authentication anyone on the network would be admin.\n\
         Koma is only reachable from this computer. To open it to the network, set these keys in\n\
         {} and restart:\n  \
         server.authMode = BASIC_AUTH\n  server.authUsername = \"your-name\"\n  server.authPassword = \"a-long-password\"",
        config.file().display()
    );
    Ok((IpAddr::V4(Ipv4Addr::LOCALHOST), Some(warning)))
}

const ACCESS_KEYS: [&str; 4] = ["ip", "authMode", "authUsername", "authPassword"];

#[must_use]
pub fn setting_errors(config: &ServerConfig, values: &BTreeMap<String, Value>) -> Vec<String> {
    let changed = |key: &str| values.get(key).filter(|value| !value.is_null());
    let mut errors = Vec::new();
    if let Some(path) = changed("electronPath")
        && config.get_json("electronPath").as_ref() != Some(path)
    {
        errors.push("electronPath: can only be changed in server.conf".to_owned());
    }
    if ACCESS_KEYS.iter().all(|key| changed(key).is_none()) {
        return errors;
    }
    let next = |key: &str| {
        changed(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| config.string_value(key))
            .unwrap_or_default()
    };
    match parse_ip(&next("ip")) {
        Ok(ip)
            if (changed("ip")
                .is_some_and(|value| config.get_json("ip").as_ref() != Some(value))
                || config_auth_configured(config))
                && !ip.is_loopback()
                && !auth_configured(
                    AuthMode::parse(&next("authMode")),
                    &next("authUsername"),
                    &next("authPassword"),
                ) =>
        {
            errors.push(format!(
                "ip: listening on {ip} requires authMode, authUsername and authPassword"
            ));
        }
        Ok(_) => {}
        Err(message) => errors.push(message),
    }
    errors
}

pub fn reset_keeping_access(config: &ServerConfig) -> Result<(), crate::config::Error> {
    let kept: Vec<(&str, Value)> = ACCESS_KEYS
        .iter()
        .filter_map(|key| config.get_json(key).map(|value| (*key, value)))
        .collect();
    config.reset()?;
    config.set_many(kept.iter().map(|(key, value)| (*key, value)))
}

pub async fn require_auth(
    State(config): State<Arc<ServerConfig>>,
    request: Request,
    next: Next,
) -> Response {
    if config_auth_configured(&config) {
        next.run(request).await
    } else {
        text(StatusCode::FORBIDDEN, LOCKED.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::json;

    use super::*;

    fn config(props: &[(&str, &str)]) -> (tempfile::TempDir, ServerConfig) {
        let dir = tempfile::tempdir().unwrap();
        let props = props
            .iter()
            .map(|(key, value)| {
                (
                    format!("{}{key}", crate::config::PREFIX),
                    (*value).to_owned(),
                )
            })
            .collect::<HashMap<_, _>>();
        let config = ServerConfig::open(dir.path(), props).unwrap();
        (dir, config)
    }

    const AUTH: [(&str, &str); 3] = [
        ("authMode", "BASIC_AUTH"),
        ("authUsername", "me"),
        ("authPassword", "secret"),
    ];

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[test]
    fn defaults_stay_on_this_computer() {
        let (_dir, config) = config(&[]);
        assert_eq!(listen_ip(&config), Ok((LOCAL, None)));
    }

    #[test]
    fn network_addresses_require_complete_authentication() {
        for ip in ["0.0.0.0", "192.168.1.10", "\"::\""] {
            for props in [
                vec![("ip", ip)],
                vec![("ip", ip), AUTH[0], AUTH[1]],
                vec![("ip", ip), AUTH[1], AUTH[2]],
            ] {
                let (_dir, open) = config(&props);
                let (address, warning) = listen_ip(&open).unwrap();
                assert_eq!(address, LOCAL);
                assert!(warning.unwrap().contains("not listening on"));
            }
            let (_dir, full) = config(&[("ip", ip), AUTH[0], AUTH[1], AUTH[2]]);
            let (address, warning) = listen_ip(&full).unwrap();
            assert!(!address.is_loopback());
            assert_eq!(warning, None);
        }
        let (_dir, wrong) = config(&[("ip", "not-an-ip")]);
        assert!(listen_ip(&wrong).is_err());
    }

    #[test]
    fn an_old_open_configuration_can_be_secured_step_by_step() {
        let (_dir, old) = config(&[("ip", "0.0.0.0")]);
        let values = BTreeMap::from([("authUsername".to_owned(), json!("me"))]);
        assert_eq!(setting_errors(&old, &values), Vec::<String>::new());
    }

    #[test]
    fn api_cannot_weaken_network_access_or_pick_a_program() {
        let (_dir, exposed) = config(&[("ip", "0.0.0.0"), AUTH[0], AUTH[1], AUTH[2]]);
        let errors = |config: &ServerConfig, key: &str, value: Value| {
            setting_errors(config, &BTreeMap::from([(key.to_owned(), value)]))
        };
        assert_eq!(errors(&exposed, "authMode", json!("NONE")).len(), 1);
        assert_eq!(errors(&exposed, "authPassword", json!("")).len(), 1);
        assert_eq!(
            errors(&exposed, "authMode", json!("UI_LOGIN")),
            Vec::<String>::new()
        );
        let (_dir, local) = config(&[]);
        assert_eq!(errors(&local, "ip", json!("0.0.0.0")).len(), 1);
        assert_eq!(
            errors(&local, "authMode", json!("NONE")),
            Vec::<String>::new()
        );
        assert_eq!(errors(&local, "electronPath", json!("/bin/sh")).len(), 1);
        assert_eq!(
            errors(&local, "electronPath", json!("")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn reset_keeps_address_and_credentials() {
        let (_dir, config) = config(&[]);
        config.set("ip", &json!("0.0.0.0")).unwrap();
        for (key, value) in AUTH {
            config.set(key, &json!(value)).unwrap();
        }
        config.set("port", &json!(5000)).unwrap();
        reset_keeping_access(&config).unwrap();
        assert_eq!(config.i64_value("port"), Some(4567));
        assert!(!listen_ip(&config).unwrap().0.is_loopback());
    }
}
