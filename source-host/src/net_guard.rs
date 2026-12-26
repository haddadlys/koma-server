use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::Value;
use suwayomi_config::ServerConfig;
use url::{Host, Url};

const MAX_REDIRECTS: usize = 10;
const PRIVATE_HOSTS: &str = "extensionPrivateHosts";

pub(crate) fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || matches!(ip.octets(), [100, 64..=127, _, _] | [0, _, _, _])
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.to_ipv4_mapped().is_some()
                || matches!(ip.segments(), [0x64, 0xff9b, ..])
        }
    }
}

#[derive(Clone)]
pub(crate) struct NetGuard {
    config: Option<Arc<ServerConfig>>,
    unrestricted: bool,
}

fn bare(host: &str) -> &str {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
}

fn denied(host: &str) -> String {
    format!(
        "Extensions cannot reach the private address {host}. Add it to server.{PRIVATE_HOSTS} to allow it"
    )
}

impl NetGuard {
    pub(crate) fn new(config: Option<Arc<ServerConfig>>) -> Self {
        Self {
            config,
            unrestricted: false,
        }
    }

    pub(crate) fn unrestricted(config: Option<Arc<ServerConfig>>) -> Self {
        Self {
            config,
            unrestricted: true,
        }
    }

    fn exempt(&self, host: &str) -> bool {
        if self.unrestricted {
            return true;
        }
        let Some(Value::Array(hosts)) = self
            .config
            .as_ref()
            .and_then(|config| config.get_json(PRIVATE_HOSTS))
        else {
            return false;
        };
        hosts
            .iter()
            .filter_map(Value::as_str)
            .any(|allowed| bare(allowed.trim()).eq_ignore_ascii_case(bare(host)))
    }

    pub(crate) fn check(&self, url: &Url) -> Result<(), String> {
        let private = match url.host() {
            Some(Host::Ipv4(ip)) => is_private(ip.into()),
            Some(Host::Ipv6(ip)) => is_private(ip.into()),
            Some(Host::Domain(domain)) => {
                let name = bare(domain).to_ascii_lowercase();
                name == "localhost" || name.ends_with(".localhost")
            }
            None => false,
        };
        let host = url.host_str().unwrap_or_default();
        if private && !self.exempt(host) {
            Err(denied(host))
        } else {
            Ok(())
        }
    }

    pub(crate) fn redirect_policy(&self) -> reqwest::redirect::Policy {
        let guard = self.clone();
        reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                return attempt.error("too many redirects");
            }
            match guard.check(attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(message) => attempt.error(message),
            }
        })
    }
}

impl Resolve for NetGuard {
    fn resolve(&self, name: Name) -> Resolving {
        let guard = self.clone();
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if guard.exempt(&host) {
                return Ok(Box::new(found.into_iter()) as Addrs);
            }
            let public: Vec<SocketAddr> = found
                .into_iter()
                .filter(|addr| !is_private(addr.ip()))
                .collect();
            if public.is_empty() {
                return Err(denied(&host).into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use suwayomi_source_api::{Http, Request};

    use super::*;
    use crate::HostHttp;

    fn config(hosts: &str) -> (tempfile::TempDir, Arc<ServerConfig>) {
        let dir = tempfile::tempdir().unwrap();
        let props = HashMap::from([(
            format!("{}{PRIVATE_HOSTS}", suwayomi_config::PREFIX),
            hosts.to_owned(),
        )]);
        let config = ServerConfig::open(dir.path(), props).unwrap();
        (dir, Arc::new(config))
    }

    #[test]
    fn private_literals_are_refused_unless_listed() {
        let guard = NetGuard::new(None);
        for url in [
            "http://127.0.0.1:4567/api/graphql",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://localhost./",
            "http://a.localhost/",
            "http://192.168.1.1/",
            "http://169.254.169.254/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::7f00:1]/",
        ] {
            assert!(guard.check(&Url::parse(url).unwrap()).is_err(), "{url}");
        }
        assert!(
            guard
                .check(&Url::parse("https://8.8.8.8/").unwrap())
                .is_ok()
        );
        let (_dir, config) = config("[\"192.168.1.5\", \"[::1]\"]");
        let guard = NetGuard::new(Some(config));
        assert!(
            guard
                .check(&Url::parse("http://192.168.1.5:25600/").unwrap())
                .is_ok()
        );
        assert!(guard.check(&Url::parse("http://[::1]/").unwrap()).is_ok());
        assert!(
            guard
                .check(&Url::parse("http://192.168.1.6/").unwrap())
                .is_err()
        );
    }

    #[tokio::test]
    async fn names_resolving_to_private_addresses_are_refused() {
        let guard = NetGuard::new(None);
        assert!(guard.resolve("localhost".parse().unwrap()).await.is_err());
        let (_dir, config) = config("[\"localhost\"]");
        let guard = NetGuard::new(Some(config));
        assert!(guard.resolve("localhost".parse().unwrap()).await.is_ok());
    }

    #[tokio::test]
    async fn redirects_to_unlisted_private_addresses_are_refused() {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let router = axum::Router::new()
            .route(
                "/go",
                axum::routing::get(move || async move {
                    axum::response::Redirect::temporary(&format!("http://127.0.0.2:{port}/secret"))
                }),
            )
            .route(
                "/secret",
                axum::routing::get(move || async move {
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    "secret"
                }),
            );
        tokio::spawn(async move { axum::serve(target, router).await });
        let (_dir, config) = config("[\"127.0.0.1\"]");
        let http = HostHttp::with_config("test", Some(config)).unwrap();
        let direct = http
            .send(Request::get(format!("http://127.0.0.1:{port}/secret")))
            .await
            .unwrap();
        assert_eq!(direct.code, 200);
        assert!(
            http.send(Request::get(format!("http://127.0.0.1:{port}/go")))
                .await
                .is_err()
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
