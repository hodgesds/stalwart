// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    Observation, OperationError as E, Result, Status, backup, certificates,
    client::{self, NativeClient},
    config::Config,
    fsutil, health,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

#[derive(Serialize)]
pub struct Report {
    pub version: u8,
    pub observed_at: i64,
    pub sequence: u64,
    pub checks: Vec<Observation>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    instance: String,
    sequence: u64,
}
fn load(state: &Path, instance: &str) -> Result<State> {
    let p = state.join("report-state.json");
    if !p.try_exists().map_err(|_| E::Unavailable)? {
        return Ok(State {
            version: 1,
            instance: instance.into(),
            sequence: 0,
        });
    }
    let s: State =
        serde_json::from_slice(&fsutil::private_file(&p, 4096)?).map_err(|_| E::Invalid)?;
    if s.version != 1 || s.instance != instance || s.sequence > i64::MAX as u64 {
        return Err(E::Conflict);
    }
    Ok(s)
}
fn save(state: &Path, s: &State) -> Result<()> {
    fsutil::atomic(
        &state.join("report-state.json"),
        &serde_json::to_vec(s).map_err(|_| E::Invalid)?,
    )
}
/// Only raises the local counter, for reviewed restore/reconciliation procedures.
pub fn sequence_floor(c: &Config, value: u64) -> Result<Value> {
    if value >= i64::MAX as u64 {
        return Err(E::Invalid);
    }
    let mut s = load(&c.state_directory, &c.instance)?;
    if value < s.sequence {
        return Err(E::Conflict);
    }
    s.sequence = value;
    save(&c.state_directory, &s)?;
    Ok(json!({"sequence_floor":value}))
}
pub async fn collect(c: &Config) -> Result<Vec<Observation>> {
    let now = crate::now()?;
    let mut checks = health::check_listeners(&c.health).await?;
    checks.extend(health::check_disks(&c.health)?);
    if let Some(p) = &c.backup {
        checks.extend(backup::observations(
            p,
            &c.state_directory,
            &c.instance,
            now,
        ));
    }
    if let Some(n) = &c.native {
        match certificates::inventory(&NativeClient::new(n, false)?, &c.certificates, now).await {
            Ok(inventory) => checks.extend(inventory.observations),
            Err(_) => {
                for (id, kind) in c
                    .expected_checks()
                    .into_iter()
                    .filter(|(_, k)| k == "certificate")
                {
                    checks.push(Observation {
                        id,
                        kind,
                        status: Status::Unknown,
                        code: "certificate_inventory_unavailable".into(),
                        value: None,
                        threshold: None,
                    });
                }
            }
        }
    }
    checks.sort_by(|a, b| a.id.cmp(&b.id));
    for o in &checks {
        o.validate()?;
    }
    let actual: BTreeSet<_> = checks
        .iter()
        .map(|c| (c.id.clone(), c.kind.clone()))
        .collect();
    let expected: BTreeSet<_> = c.expected_checks().into_iter().collect();
    if actual != expected || checks.len() != expected.len() {
        return Err(E::Conflict);
    }
    Ok(checks)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acknowledgement {
    accepted: bool,
    sequence: u64,
    received_at: i64,
    check_count: usize,
    missing_checks: usize,
}
pub async fn run(c: &Config) -> Result<Value> {
    let checks = collect(c).await?;
    let observed_at = crate::now()?;
    let Some(p) = &c.publisher else {
        return Ok(json!({"published":false,"observed_at":observed_at,"checks":checks}));
    };
    if checks.is_empty() {
        return Err(E::Invalid);
    }
    let mut state = load(&c.state_directory, &c.instance)?;
    state.sequence = state
        .sequence
        .checked_add(1)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or(E::Capacity)?;
    // Persist before the network attempt. Failed/lost responses burn a sequence;
    // reports are never replayed automatically with a previous sequence.
    save(&c.state_directory, &state)?;
    let report = Report {
        version: 1,
        observed_at,
        sequence: state.sequence,
        checks,
    };
    let body = serde_json::to_vec(&report).map_err(|_| E::Invalid)?;
    if body.len() > 32768 {
        return Err(E::Capacity);
    }
    let url = client::endpoint(&p.origin, &p.allowed_ips, p.allow_loopback_http)?
        .join("v1/operations/observations")
        .map_err(|_| E::Invalid)?;
    let response = client::http_client()?
        .post(url)
        .bearer_auth(p.token()?)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|_| E::Unavailable)?;
    let ack: Acknowledgement = serde_json::from_value(client::response(response, 4096).await?)
        .map_err(|_| E::Unavailable)?;
    let server_delta = ack
        .received_at
        .checked_sub(observed_at)
        .ok_or(E::Unavailable)?;
    if !ack.accepted
        || ack.sequence != report.sequence
        || ack.check_count != report.checks.len()
        || ack.missing_checks != 0
        || !(-60..=300).contains(&server_delta)
    {
        return Err(E::Conflict);
    }
    Ok(
        json!({"published":true,"sequence":report.sequence,"check_count":ack.check_count,"received_at":ack.received_at}),
    )
}

#[cfg(test)]
#[path = "monitor_tests.rs"]
mod tests;
