// SPDX-License-Identifier: AGPL-3.0-only
//! Optional attribution for generated Chargeback IDs, independent of Enterprise tracing.
//! No body/header contents are emitted; malformed candidates never prevent queueing.
use mail_parser::{HeaderName, MessageParser};
use serde::Deserialize;
use std::{path::Path, sync::OnceLock};

pub const CONFIG_ENV: &str = "STALWART_COMMUNITY_DELIVERY_FEEDBACK_FILE";
static POLICY: OnceLock<Option<Policy>> = OnceLock::new();
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    bindings: Vec<Binding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    account_id: u32,
    envelope_from: String,
    sender_identity: String,
}
pub(crate) struct Attribution {
    pub id: String,
    pub account_id: u32,
    pub identity: String,
}
impl Policy {
    fn parse(data: &[u8]) -> Result<Self, ()> {
        let policy: Self = serde_json::from_slice(data).map_err(|_| ())?;
        if policy.version != 1 || policy.bindings.is_empty() || policy.bindings.len() > 16 {
            return Err(());
        }
        let mut keys = std::collections::HashSet::new();
        for binding in &policy.bindings {
            if binding.account_id == u32::MAX
                || !mailbox(&binding.envelope_from)
                || binding.envelope_from != binding.envelope_from.to_ascii_lowercase()
                || !identity(&binding.sender_identity)
                || !keys.insert((binding.account_id, binding.envelope_from.as_str()))
            {
                return Err(());
            }
        }
        Ok(policy)
    }
    fn attribute(
        &self,
        flags: u64,
        account: Option<u32>,
        from: &str,
        raw: &[u8],
    ) -> Option<Attribution> {
        if flags & crate::queue::FROM_AUTHENTICATED == 0 {
            return None;
        }
        let account = account?;
        let binding = self
            .bindings
            .iter()
            .find(|b| b.account_id == account && b.envelope_from == from)?;
        let head = &raw[..raw.len().min(65536)];
        let end = head.windows(4).position(|v| v == b"\r\n\r\n")? + 4;
        let message = MessageParser::default().parse_headers(&head[..end])?;
        let headers = message.headers();
        let mut ids = headers.all(HeaderName::MessageId);
        let header = ids.next()?;
        if ids.next().is_some() {
            return None;
        }
        let id = std::str::from_utf8(header.raw_value()).ok()?.trim();
        if !generated_id(id, from) {
            return None;
        }
        Some(Attribution {
            id: id.into(),
            account_id: account,
            identity: binding.sender_identity.clone(),
        })
    }
}
fn identity(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn mailbox(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 254
        && value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && value
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"<>(),;:\\\"".contains(&b))
        })
}
fn generated_id(id: &str, from: &str) -> bool {
    if id.len() > 254 || !id.starts_with('<') || !id.ends_with('>') {
        return false;
    }
    let Some((local, domain)) = id[1..id.len() - 1].split_once('@') else {
        return false;
    };
    let Some((_, sender_domain)) = from.split_once('@') else {
        return false;
    };
    let Some(uuid) = local
        .strip_prefix("account-")
        .or_else(|| local.strip_prefix("outbox-"))
    else {
        return false;
    };
    domain == sender_domain
        && uuid.len() == 36
        && uuid.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
/// Call once before starting listeners. Explicit opt-in is unavailable in Enterprise builds.
pub fn initialize() -> Result<(), &'static str> {
    if POLICY.get().is_some() {
        return Ok(());
    }
    let path = match std::env::var(CONFIG_ENV) {
        Ok(path) => Some(path),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err("invalid community delivery-feedback policy"),
    };
    if cfg!(feature = "enterprise") && path.is_some() {
        return Err("community delivery feedback requires a Community build");
    }
    let policy = path
        .map(|path| private_read(Path::new(&path)).and_then(|bytes| Policy::parse(&bytes)))
        .transpose()
        .map_err(|_| "invalid private community delivery-feedback policy")?;
    POLICY
        .set(policy)
        .map_err(|_| "community delivery-feedback policy already initialized")
}
// SMTP Client origin intentionally carries no Submission metadata. Resolve its
// trusted access-token account without changing origin semantics or queue metadata.
// Conflicting native identity sources must never silently select a binding.
pub(crate) fn account(session: Option<u32>, submission: Option<u32>) -> Option<u32> {
    match (session, submission) {
        (Some(a), Some(b)) if a != b => None,
        (session, submission) => session.or(submission),
    }
}
pub(crate) fn attribute(
    flags: u64,
    account: Option<u32>,
    from: &str,
    raw: &[u8],
) -> Option<Attribution> {
    POLICY.get()?.as_ref()?.attribute(flags, account, from, raw)
}
// The shared helper anchors ancestry and checks the opened file's identity,
// owner, mode, link count and read bound. Unsupported platforms fail closed.
fn private_read(path: &Path) -> Result<Vec<u8>, ()> {
    utils::private_fs::private_file(path, 65536).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    const FROM: &str = "accounts@example.com";
    const ID: &str = "<account-12345678-1234-1234-1234-123456789abc@example.com>";
    fn policy() -> Policy {
        Policy::parse(serde_json::json!({"version":1,"bindings":[{"account_id":42,"envelope_from":FROM,"sender_identity":"a".repeat(64)}]}).to_string().as_bytes()).unwrap()
    }
    #[test]
    fn authenticated_client_account_does_not_require_submission_metadata() {
        let p = policy();
        let raw = format!("From: {FROM}\r\nMessage-ID: {ID}\r\n\r\nsynthetic body");
        let flags = crate::queue::FROM_AUTHENTICATED;
        // Real SMTP DATA uses Client origin: authenticated session, no Submission metadata.
        assert!(
            p.attribute(flags, account(Some(42), None), FROM, raw.as_bytes())
                .is_some()
        );
        // Local submission remains compatible, with matching dual sources permitted.
        assert!(
            p.attribute(flags, account(None, Some(42)), FROM, raw.as_bytes())
                .is_some()
        );
        assert_eq!(account(Some(42), Some(42)), Some(42));
        assert_eq!(account(None, None), None);
        assert_eq!(account(Some(42), Some(43)), None);
        assert!(
            p.attribute(flags, account(Some(42), Some(43)), FROM, raw.as_bytes())
                .is_none()
        );
        assert!(
            p.attribute(0, account(Some(42), None), FROM, raw.as_bytes())
                .is_none()
        );
    }
    #[test]
    fn attribution_requires_bound_authenticated_account_sender_and_generated_id() {
        let p = policy();
        let raw = format!("From: {FROM}\r\nMessage-ID: {ID}\r\n\r\nsynthetic body");
        let item = p
            .attribute(
                crate::queue::FROM_AUTHENTICATED,
                Some(42),
                FROM,
                raw.as_bytes(),
            )
            .unwrap();
        assert_eq!(item.id, ID);
        assert_eq!(item.account_id, 42);
        assert_eq!(item.identity, "a".repeat(64));
        assert!(p.attribute(0, Some(42), FROM, raw.as_bytes()).is_none());
        assert!(
            p.attribute(crate::queue::FROM_AUTHENTICATED, None, FROM, raw.as_bytes())
                .is_none()
        );
        assert!(
            p.attribute(
                crate::queue::FROM_AUTHENTICATED,
                Some(43),
                FROM,
                raw.as_bytes()
            )
            .is_none()
        );
        assert!(
            p.attribute(
                crate::queue::FROM_AUTHENTICATED,
                Some(42),
                "other@example.com",
                raw.as_bytes()
            )
            .is_none()
        );
    }
    #[test]
    fn ambiguous_malformed_long_and_body_only_headers_are_never_attributed() {
        let p = policy();
        for raw in [
            format!("Message-ID: {ID}\r\nMessage-ID: {ID}\r\n\r\n"),
            format!("Message-ID: {ID} <other@example.com>\r\n\r\n"),
            format!("Subject: test\r\n\r\nMessage-ID: {ID}"),
            "Message-ID: <custom@example.com>\r\n\r\n".to_string(),
            format!(
                "Message-ID: {ID}\r\nX-Padding: {}\r\n\r\n",
                "a".repeat(65536)
            ),
        ] {
            assert!(
                p.attribute(
                    crate::queue::FROM_AUTHENTICATED,
                    Some(42),
                    FROM,
                    raw.as_bytes()
                )
                .is_none()
            );
        }
    }
    #[test]
    fn policy_rejects_duplicates_unknown_fields_and_noncanonical_identity() {
        let base = serde_json::json!({"version":1,"bindings":[{"account_id":42,"envelope_from":FROM,"sender_identity":"a".repeat(64)}]});
        let mut duplicate = base.clone();
        let binding = duplicate["bindings"][0].clone();
        duplicate["bindings"].as_array_mut().unwrap().push(binding);
        assert!(Policy::parse(duplicate.to_string().as_bytes()).is_err());
        let mut unknown = base.clone();
        unknown["unexpected"] = true.into();
        assert!(Policy::parse(unknown.to_string().as_bytes()).is_err());
        let mut bad = base;
        bad["bindings"][0]["sender_identity"] = "A".repeat(64).into();
        assert!(Policy::parse(bad.to_string().as_bytes()).is_err());
    }
}
