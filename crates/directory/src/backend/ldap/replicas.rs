// SPDX-License-Identifier: AGPL-3.0-only
//! Independent Community LDAP replica routing; does not use licensed URL lists.
use super::LdapDirectory;
use crate::{
    Account, Credentials, Directory, Recipient, core::verifier::PasswordVerifier,
    native_policy::LdapReplicaPolicy,
};
use ldap3::LdapError;
use parking_lot::Mutex;
use registry::schema::structs;
use std::{
    io,
    time::{Duration, Instant},
};

pub(crate) const TRANSPORT_UNAVAILABLE: &str = "community-ldap-transport-unavailable";
pub struct LdapReplicaGroup {
    endpoints: Vec<LdapDirectory>,
    health: Mutex<Vec<Option<Instant>>>,
    total_timeout: Duration,
    cooldown: Duration,
}

impl LdapReplicaGroup {
    pub async fn open(
        template: structs::LdapDirectory,
        policy: &LdapReplicaPolicy,
    ) -> Result<Directory, String> {
        policy.validate()?;
        if template.allow_invalid_certs
            || matches!(&template.tls_settings,structs::TlsClientSettings::Custom(custom) if !custom.verify_hostname)
        {
            return Err(
                "Community LDAP replicas require certificate and hostname validation".into(),
            );
        }
        if template.pool_max_connections == 0 || template.pool_max_connections > 32 {
            return Err(
                "Community LDAP replica pools require 1..32 connections per endpoint".into(),
            );
        }
        let mut endpoints = Vec::with_capacity(policy.endpoints.len());
        for endpoint in &policy.endpoints {
            if reqwest::Url::parse(endpoint)
                .map_err(|_| "Invalid LDAP endpoint URL")?
                .scheme()
                == "ldap"
                && !template.use_tls
            {
                return Err("Community LDAP replicas require LDAPS or mandatory StartTLS".into());
            }
            let mut config = template.clone();
            config.url = endpoint.clone();
            config.timeout =
                registry::types::duration::Duration::from_millis(policy.connection_timeout_ms);
            config.pool_timeout_create =
                registry::types::duration::Duration::from_millis(policy.connection_timeout_ms + 50);
            config.pool_timeout_wait = config.timeout;
            config.pool_timeout_recycle = config.timeout;
            let Directory::Ldap(directory) = LdapDirectory::open(config).await? else {
                return Err("Expected a Community LDAP endpoint".into());
            };
            // Each independent peer must remain a single endpoint. Existing
            // optional licensed configuration is neither repurposed nor enabled.
            if directory.has_failover() {
                return Err(
                    "Native LDAP replicas require independent single-endpoint directory templates"
                        .into(),
                );
            }
            endpoints.push(directory);
        }
        Ok(Directory::LdapReplicas(Self {
            health: Mutex::new(vec![None; endpoints.len()]),
            endpoints,
            total_timeout: Duration::from_millis(policy.total_timeout_ms),
            cooldown: Duration::from_millis(policy.unavailable_cooldown_ms),
        }))
    }
    pub async fn authenticate(
        &self,
        credentials: &Credentials,
        verifier: &PasswordVerifier,
    ) -> trc::Result<Account> {
        match tokio::time::timeout(
            self.total_timeout,
            self.authenticate_bounded(credentials, verifier),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(unavailable("LDAP authentication total time budget reached")),
        }
    }
    async fn authenticate_bounded(
        &self,
        credentials: &Credentials,
        verifier: &PasswordVerifier,
    ) -> trc::Result<Account> {
        for index in self.eligible() {
            match self.endpoints[index]
                .authenticate(credentials, verifier)
                .await
            {
                Ok(account) => {
                    self.healthy(index);
                    return Ok(account);
                }
                Err(error) if retryable(&error) => self.failed(index),
                Err(error) => return Err(error),
            }
        }
        Err(unavailable("No LDAP replica is transport-available"))
    }
    pub async fn recipient(&self, address: &str) -> trc::Result<Recipient> {
        match tokio::time::timeout(self.total_timeout, self.recipient_bounded(address)).await {
            Ok(result) => result,
            Err(_) => Err(unavailable("LDAP recipient total time budget reached")),
        }
    }
    async fn recipient_bounded(&self, address: &str) -> trc::Result<Recipient> {
        for index in self.eligible() {
            match self.endpoints[index].recipient(address).await {
                Ok(recipient) => {
                    self.healthy(index);
                    return Ok(recipient);
                }
                Err(error) if retryable(&error) => self.failed(index),
                Err(error) => return Err(error),
            }
        }
        Err(unavailable("No LDAP replica is transport-available"))
    }
    fn eligible(&self) -> Vec<usize> {
        let now = Instant::now();
        self.health
            .lock()
            .iter()
            .enumerate()
            .filter_map(|(i, until)| until.is_none_or(|until| until <= now).then_some(i))
            .collect()
    }
    fn failed(&self, index: usize) {
        self.health.lock()[index] = Some(Instant::now() + self.cooldown);
    }
    fn healthy(&self, index: usize) {
        self.health.lock()[index] = None;
    }
}
fn unavailable(reason: &'static str) -> trc::Error {
    trc::AuthEvent::Unavailable.into_err().reason(reason)
}
fn retryable(error: &trc::Error) -> bool {
    error.value_as_str(trc::Key::Type) == Some(TRANSPORT_UNAVAILABLE)
}
/// Classify the concrete library error before converting it to tracing context.
/// Unknown I/O, protocol, TLS/certificate, authority and parsing errors stop.
pub(crate) fn is_unavailable(error: &LdapError) -> bool {
    match error {
        LdapError::Io { source } => matches!(
            source.kind(),
            io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::NotConnected
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::TimedOut
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
        ),
        LdapError::Timeout { .. }
        | LdapError::OpSend { .. }
        | LdapError::ResultRecv { .. }
        | LdapError::EndOfStream => true,
        _ => false,
    }
}

#[cfg(test)]
#[path = "replica_tests.rs"]
mod tests;
