// SPDX-License-Identifier: AGPL-3.0-only
//! A single opt-in, host-pinned native client for our independent management UI.
//! No network metadata fetch, dynamic registration or browser-selected callback.
use crate::auth::oauth::client::{AppOriginPolicy, ApplicationClient};
use serde::Deserialize;
use std::{path::PathBuf, sync::OnceLock};

pub const CLIENT_PATH: &str = "/api/community/management/oauth-client.json";
pub const CALLBACK_PATH: &str = "/api/community/management/callback";
static ORIGIN: OnceLock<Option<String>> = OnceLock::new();

#[derive(Deserialize)]
struct Config {
    version: u8,
    origin: String,
}
fn parse(bytes: &[u8]) -> Option<String> {
    let config: Config = serde_json::from_slice(bytes).ok()?;
    let url = reqwest::Url::parse(&config.origin).ok()?;
    let loopback = url.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    (config.version == 1
        && url.origin().ascii_serialization() == config.origin
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(config.origin)
}
fn origin() -> Option<&'static str> {
    ORIGIN
        .get_or_init(|| {
            let path = PathBuf::from(std::env::var_os("STALWART_COMMUNITY_MANAGEMENT_FILE")?);
            parse(&utils::private_fs::private_file(&path, 64 * 1024).ok()?)
        })
        .as_deref()
}
fn recognize(
    origin: &str,
    client_id: &str,
    policy: AppOriginPolicy<'_>,
) -> Option<ApplicationClient> {
    let url = reqwest::Url::parse(origin).ok()?;
    let authority = origin.split_once("://")?.1;
    if client_id != format!("{origin}{CLIENT_PATH}")
        || !policy.accepts(url.scheme() == "https", authority)
    {
        return None;
    }
    Some(ApplicationClient {
        client_name: Some("Community mail management".into()),
        logo_uri: None,
        redirect_uris: vec![format!("{origin}{CALLBACK_PATH}")],
    })
}
pub fn client(client_id: &str, policy: AppOriginPolicy<'_>) -> Option<ApplicationClient> {
    recognize(origin()?, client_id, policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::oauth::client::RequestOrigin;
    #[test]
    fn only_exact_configured_client_origin_and_callback_are_trusted() {
        let origin = "https://mail.example.test";
        let policy = AppOriginPolicy::SameOrigin(RequestOrigin {
            is_tls: true,
            authority: "mail.example.test",
        });
        let id = format!("{origin}{CLIENT_PATH}");
        assert_eq!(
            recognize(origin, &id, policy).unwrap().redirect_uris,
            vec![format!("{origin}{CALLBACK_PATH}")]
        );
        for wrong in [
            format!("{id}?x=1"),
            format!("{id}/"),
            id.replace("mail.example.test", "mail.example.test.evil.invalid"),
            id.replace("https://", "http://"),
        ] {
            assert!(recognize(origin, &wrong, policy).is_none());
        }
        let foreign = AppOriginPolicy::SameOrigin(RequestOrigin {
            is_tls: true,
            authority: "evil.invalid",
        });
        assert!(recognize(origin, &id, foreign).is_none());
        for unsafe_origin in [
            "http://mail.example.test",
            "https://mail.example.test/",
            "https://u:p@mail.example.test",
            "https://mail.example.test?q=1",
        ] {
            assert!(
                parse(
                    &serde_json::to_vec(&serde_json::json!({"version":1,"origin":unsafe_origin}))
                        .unwrap()
                )
                .is_none()
            );
        }
        let local = "http://127.0.0.1:12345";
        assert!(
            parse(&serde_json::to_vec(&serde_json::json!({"version":1,"origin":local})).unwrap())
                .is_some()
        );
    }
}
