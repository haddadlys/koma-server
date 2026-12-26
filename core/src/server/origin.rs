use std::net::IpAddr;

use axum::http::header::{HOST, ORIGIN};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, Uri};
use serde_json::Value;
use url::{Host, Url};

use crate::config::ServerConfig;

const TRUSTED_ORIGINS: &str = "trustedOrigins";

fn trusted(config: &ServerConfig) -> Vec<String> {
    match config.get_json(TRUSTED_ORIGINS) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(|item| item.trim().trim_end_matches('/').to_ascii_lowercase())
            .filter(|item| !item.is_empty() && item != "null" && item != "*")
            .collect(),
        _ => Vec::new(),
    }
}

fn request_authority(headers: &HeaderMap, uri: &Uri) -> Option<Authority> {
    if let Some(authority) = uri.authority() {
        return Some(authority.clone());
    }
    headers.get(HOST)?.to_str().ok()?.parse().ok()
}

fn is_local_name(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let name = bare.trim_end_matches('.').to_ascii_lowercase();
    bare.parse::<IpAddr>().is_ok() || name == "localhost" || name.ends_with(".localhost")
}

#[must_use]
pub(crate) fn host_allowed(config: &ServerConfig, headers: &HeaderMap, uri: &Uri) -> bool {
    if uri.authority().is_none() && !headers.contains_key(HOST) {
        return true;
    }
    let Some(authority) = request_authority(headers, uri) else {
        return false;
    };
    is_local_name(authority.host())
        || trusted(config).iter().any(|origin| {
            Url::parse(origin).is_ok_and(|url| {
                url.host_str()
                    .is_some_and(|host| host.eq_ignore_ascii_case(authority.host()))
            })
        })
}

fn same_authority(origin: &Url, authority: &Authority) -> bool {
    !authority.as_str().contains('@')
        && origin
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case(authority.host()))
        && authority.port_u16().map_or_else(
            || origin.port().is_none(),
            |port| Some(port) == origin.port_or_known_default(),
        )
}

fn is_plain_origin(origin: &Url) -> bool {
    matches!(origin.scheme(), "http" | "https")
        && matches!(
            origin.host(),
            Some(Host::Domain(_) | Host::Ipv4(_) | Host::Ipv6(_))
        )
        && origin.username().is_empty()
        && origin.password().is_none()
        && origin.path() == "/"
        && origin.query().is_none()
        && origin.fragment().is_none()
}

#[must_use]
pub(crate) fn origin_allowed(config: &ServerConfig, headers: &HeaderMap, uri: &Uri) -> bool {
    let mut origins = headers.get_all(ORIGIN).iter();
    let Some(value) = origins.next() else {
        return true;
    };
    if origins.next().is_some() {
        return false;
    }
    let Ok(raw) = value.to_str() else {
        return false;
    };
    let normalized = raw.trim_end_matches('/').to_ascii_lowercase();
    if trusted(config).contains(&normalized) {
        return true;
    }
    let Some(origin) = Url::parse(raw).ok().filter(is_plain_origin) else {
        return false;
    };
    let forwarded = headers
        .get("x-forwarded-host")
        .and_then(|value| value.to_str().ok()?.parse::<Authority>().ok());
    request_authority(headers, uri)
        .into_iter()
        .chain(forwarded)
        .any(|authority| same_authority(&origin, &authority))
}
