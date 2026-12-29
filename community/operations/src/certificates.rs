// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded native certificate metadata inventory and explicit native ACME scheduling.
use crate::{NativeApi, Observation, OperationError, Status};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const PAGE: usize = 50;
const DAY: i64 = 86_400;
const PROPERTIES: [&str; 5] = [
    "id",
    "subjectAlternativeNames",
    "notValidBefore",
    "notValidAfter",
    "issuer",
];

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CertificatePolicy {
    pub warning_days: u16,
    pub critical_days: u16,
    pub max_certificates: usize,
    pub expected_certificate_ids: Vec<String>,
    /// Empty by default: inventory never authorizes issuance by itself.
    pub renewal_domain_ids: Vec<String>,
}

impl Default for CertificatePolicy {
    fn default() -> Self {
        Self {
            warning_days: 30,
            critical_days: 7,
            max_certificates: 250,
            expected_certificate_ids: Vec::new(),
            renewal_domain_ids: Vec::new(),
        }
    }
}

impl CertificatePolicy {
    pub fn validate(&self) -> Result<(), OperationError> {
        if !(1..=365).contains(&self.warning_days)
            || self.critical_days > self.warning_days
            || !(1..=500).contains(&self.max_certificates)
            || self.expected_certificate_ids.len() > self.max_certificates
            || self.renewal_domain_ids.len() > 100
        {
            return Err(OperationError::Invalid);
        }
        for ids in [&self.expected_certificate_ids, &self.renewal_domain_ids] {
            let unique: BTreeSet<_> = ids.iter().collect();
            if unique.len() != ids.len() || ids.iter().any(|id| !native_id(id)) {
                return Err(OperationError::Invalid);
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateInventory {
    pub observed_at: i64,
    /// Registry metadata only; this does not prove which certificate a listener serves.
    pub certificates: Vec<CertificateSummary>,
    pub observations: Vec<Observation>,
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateSummary {
    pub id: String,
    pub not_valid_before: i64,
    pub not_valid_after: i64,
    pub issuer: String,
    pub subject_alternative_names: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalReceipt {
    pub domain_id: String,
    pub task_id: String,
    pub scheduled_at: i64,
}

// A safe subset for opaque native IDs. Native parsing remains authoritative.
fn native_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 13
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b"792013".contains(&b))
}

fn timestamp(value: Option<&Value>) -> Result<i64, OperationError> {
    let s = value
        .and_then(Value::as_str)
        .ok_or(OperationError::Invalid)?;
    if s.len() > 40 {
        return Err(OperationError::Invalid);
    }
    OffsetDateTime::parse(s, &Rfc3339)
        .map(|v| v.unix_timestamp())
        .map_err(|_| OperationError::Invalid)
}

fn parse_summary(value: &Value) -> Result<CertificateSummary, OperationError> {
    let object = value.as_object().ok_or(OperationError::Invalid)?;
    if object.keys().any(|key| !PROPERTIES.contains(&key.as_str())) {
        return Err(OperationError::Invalid);
    }
    let id = value["id"]
        .as_str()
        .filter(|id| native_id(id))
        .ok_or(OperationError::Invalid)?
        .to_owned();
    let not_valid_before = timestamp(value.get("notValidBefore"))?;
    let not_valid_after = timestamp(value.get("notValidAfter"))?;
    if not_valid_after <= not_valid_before {
        return Err(OperationError::Invalid);
    }
    let issuer = value["issuer"]
        .as_str()
        .filter(|s| s.len() <= 2048 && !s.chars().any(char::is_control))
        .ok_or(OperationError::Invalid)?
        .to_owned();
    let names = value["subjectAlternativeNames"]
        .as_object()
        .filter(|names| names.len() <= 100)
        .ok_or(OperationError::Invalid)?;
    let mut subject_alternative_names = Vec::with_capacity(names.len());
    for (name, present) in names {
        if name.is_empty()
            || name.len() > 253
            || name.chars().any(char::is_control)
            || present.as_bool() != Some(true)
        {
            return Err(OperationError::Invalid);
        }
        subject_alternative_names.push(name.clone());
    }
    subject_alternative_names.sort_unstable();
    Ok(CertificateSummary {
        id,
        not_valid_before,
        not_valid_after,
        issuer,
        subject_alternative_names,
    })
}

fn certificate_observation(
    cert: &CertificateSummary,
    policy: &CertificatePolicy,
    now: i64,
) -> Result<Observation, OperationError> {
    let remaining = cert
        .not_valid_after
        .checked_sub(now)
        .ok_or(OperationError::Invalid)?;
    let warning = i64::from(policy.warning_days) * DAY;
    let critical = i64::from(policy.critical_days) * DAY;
    let (status, code, threshold) = if cert.not_valid_before > now {
        (Status::Critical, "certificate_not_yet_valid", None)
    } else if remaining <= 0 {
        (Status::Critical, "certificate_expired", Some(0))
    } else if remaining <= critical {
        (Status::Critical, "certificate_expiring", Some(critical))
    } else if remaining <= warning {
        (Status::Warning, "certificate_expiring", Some(warning))
    } else {
        (Status::Ok, "certificate_valid", Some(warning))
    };
    Ok(Observation {
        id: format!("cert.{}", cert.id),
        kind: "certificate".into(),
        status,
        code: code.into(),
        value: Some(remaining),
        threshold,
    })
}

/// Bounded, best-effort snapshot. Concurrent registry changes fail closed where detected.
/// No certificate bodies, private keys, or ACME account objects are requested.
pub async fn inventory(
    api: &impl NativeApi,
    policy: &CertificatePolicy,
    now: i64,
) -> Result<CertificateInventory, OperationError> {
    policy.validate()?;
    let mut ids = Vec::new();
    let mut unique = BTreeSet::new();
    let mut expected_total = None;
    loop {
        let result = api
            .call(
                "x:Certificate/query",
                json!({
                    "position": ids.len(), "limit": PAGE, "calculateTotal": true
                }),
            )
            .await?;
        let total = result["total"]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(OperationError::Invalid)?;
        if total > policy.max_certificates {
            return Err(OperationError::Capacity);
        }
        if expected_total.is_some_and(|previous| previous != total)
            || result["position"].as_u64() != Some(ids.len() as u64)
        {
            return Err(OperationError::Conflict);
        }
        expected_total = Some(total);
        let page = result["ids"]
            .as_array()
            .filter(|p| p.len() <= PAGE)
            .ok_or(OperationError::Invalid)?;
        if page.is_empty() && ids.len() < total {
            return Err(OperationError::Conflict);
        }
        for value in page {
            let id = value
                .as_str()
                .filter(|id| native_id(id))
                .ok_or(OperationError::Invalid)?;
            if !unique.insert(id.to_owned()) {
                return Err(OperationError::Conflict);
            }
            ids.push(id.to_owned());
        }
        if ids.len() > total {
            return Err(OperationError::Conflict);
        }
        if ids.len() == total {
            break;
        }
    }

    let mut certificates = BTreeMap::new();
    for page in ids.chunks(PAGE) {
        let result = api
            .call(
                "x:Certificate/get",
                json!({"ids":page,"properties":PROPERTIES}),
            )
            .await?;
        let not_found = result["notFound"]
            .as_array()
            .ok_or(OperationError::Invalid)?;
        if !not_found.is_empty() {
            return Err(OperationError::Conflict);
        }
        let list = result["list"]
            .as_array()
            .filter(|list| list.len() == page.len())
            .ok_or(OperationError::Conflict)?;
        for value in list {
            let certificate = parse_summary(value)?;
            if !page.contains(&certificate.id)
                || certificates
                    .insert(certificate.id.clone(), certificate)
                    .is_some()
            {
                return Err(OperationError::Conflict);
            }
        }
    }
    let mut observations = Vec::new();
    for id in &policy.expected_certificate_ids {
        if let Some(certificate) = certificates.get(id) {
            observations.push(certificate_observation(certificate, policy, now)?);
        } else {
            observations.push(Observation {
                id: format!("cert.{id}"),
                kind: "certificate".into(),
                status: Status::Critical,
                code: "certificate_missing".into(),
                value: None,
                threshold: None,
            });
        }
    }
    let (status, code) = if certificates.is_empty() {
        (Status::Unknown, "certificate_inventory_empty")
    } else if policy.expected_certificate_ids.is_empty() {
        (Status::Warning, "certificate_monitoring_unconfigured")
    } else {
        (Status::Ok, "certificate_inventory_complete")
    };
    observations.push(Observation {
        id: "certificates".into(),
        kind: "certificate".into(),
        status,
        code: code.into(),
        value: Some(certificates.len() as i64),
        threshold: None,
    });
    observations.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(CertificateInventory {
        observed_at: now,
        certificates: certificates.into_values().collect(),
        observations,
    })
}

/// Explicit operator action: schedules native work; does not promise immediate renewal.
/// An unavailable/ambiguous mutation must be reviewed, never automatically retried here.
pub async fn request_renewal(
    api: &impl NativeApi,
    policy: &CertificatePolicy,
    domain_id: &str,
    now: i64,
) -> Result<RenewalReceipt, OperationError> {
    policy.validate()?;
    if !native_id(domain_id) || !policy.renewal_domain_ids.iter().any(|id| id == domain_id) {
        return Err(OperationError::Invalid);
    }
    let due = OffsetDateTime::from_unix_timestamp(now)
        .map_err(|_| OperationError::Invalid)?
        .format(&Rfc3339)
        .map_err(|_| OperationError::Invalid)?;
    let result = api
        .call(
            "x:Domain/get",
            json!({"ids":[domain_id],
        "properties":["id","certificateManagement"]}),
        )
        .await?;
    let list = result["list"]
        .as_array()
        .filter(|list| list.len() == 1)
        .ok_or(OperationError::Conflict)?;
    if result["notFound"]
        .as_array()
        .is_none_or(|list| !list.is_empty())
        || list[0]["id"].as_str() != Some(domain_id)
        || list[0]["certificateManagement"]["@type"].as_str() != Some("Automatic")
        || !list[0]["certificateManagement"]["acmeProviderId"]
            .as_str()
            .is_some_and(native_id)
    {
        return Err(OperationError::Conflict);
    }
    let result = api
        .call(
            "x:Task/set",
            json!({"create":{"renewal":{
                "@type":"AcmeRenewal", "domainId":domain_id,
                "status":{"@type":"Pending","due":due}
            }}}),
        )
        .await?;
    if result
        .get("notCreated")
        .is_some_and(|v| !v.is_null() && v.as_object().is_none_or(|o| !o.is_empty()))
    {
        return Err(OperationError::Conflict);
    }
    let created = result["created"]
        .as_object()
        .filter(|m| m.len() == 1)
        .ok_or(OperationError::Unavailable)?;
    let task_id = created
        .get("renewal")
        .and_then(|v| v["id"].as_str())
        .filter(|id| native_id(id))
        .ok_or(OperationError::Unavailable)?
        .to_owned();
    Ok(RenewalReceipt {
        domain_id: domain_id.into(),
        task_id,
        scheduled_at: now,
    })
}

#[cfg(test)]
#[path = "certificates_tests.rs"]
mod tests;
