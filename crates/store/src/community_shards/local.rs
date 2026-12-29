// SPDX-License-Identifier: AGPL-3.0-only
//! Non-evicting, process-local lookup leaf. Capacity errors preserve live state.
use super::layout;
use crate::Deserialize;
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};

const LEAF_OVERHEAD: usize = 4096;
const ENTRY_OVERHEAD: usize = 512;

pub(super) struct LocalLeaf {
    state: Mutex<State>,
    max_entries: usize,
    max_bytes: usize,
}
struct State {
    entries: BTreeMap<Vec<u8>, Entry>,
    expiry: BTreeSet<(u64, Vec<u8>)>,
    used_bytes: usize,
}
struct Entry {
    value: Value,
    expires: Option<u64>,
    charge: usize,
}
enum Value {
    Bytes(Vec<u8>),
    Counter(i64),
    Lock,
    Lease(u64),
}
impl LocalLeaf {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(State {
                entries: BTreeMap::new(),
                expiry: BTreeSet::new(),
                used_bytes: LEAF_OVERHEAD,
            }),
            max_entries,
            max_bytes,
        }
    }
    #[cfg(test)]
    pub fn accounted_bytes(&self) -> usize {
        self.state.lock().used_bytes
    }
    pub fn key_set(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        ttl: Option<u64>,
        now: u64,
    ) -> trc::Result<()> {
        self.state.lock().insert(
            key,
            Value::Bytes(value),
            expiry(ttl, now)?,
            now,
            self.max_entries,
            self.max_bytes,
        )
    }
    pub fn key_incr(
        &self,
        key: Vec<u8>,
        delta: i64,
        ttl: Option<u64>,
        now: u64,
    ) -> trc::Result<i64> {
        let expires = expiry(ttl, now)?;
        let mut state = self.state.lock();
        state.clean(now);
        state.remove_if_expired(&key, now);
        let value = match state.entries.get(&key) {
            Some(Entry {
                value: Value::Counter(value),
                ..
            }) => value
                .checked_add(delta)
                .ok_or_else(|| layout::error("Community counter overflow; value unchanged"))?,
            Some(_) => {
                return Err(layout::error(
                    "Community key is not a counter; value unchanged",
                ));
            }
            None => delta,
        };
        // An increment without a TTL preserves an existing TTL, like Redis.
        let expires = expires.or_else(|| state.entries.get(&key).and_then(|entry| entry.expires));
        state.insert(
            key,
            Value::Counter(value),
            expires,
            now,
            self.max_entries,
            self.max_bytes,
        )?;
        Ok(value)
    }
    pub fn key_get<T: Deserialize>(&self, key: &[u8], now: u64) -> trc::Result<Option<T>> {
        let mut state = self.state.lock();
        state.remove_if_expired(key, now);
        match state.entries.get(key).map(|entry| &entry.value) {
            Some(Value::Bytes(bytes)) => T::deserialize(bytes).map(Some),
            Some(Value::Lock) => T::deserialize(&[]).map(Some),
            Some(Value::Lease(token)) => T::deserialize(&token.to_be_bytes()).map(Some),
            Some(Value::Counter(_)) | None => Ok(None),
        }
    }
    pub fn key_exists(&self, key: &[u8], now: u64) -> bool {
        let mut state = self.state.lock();
        state.remove_if_expired(key, now);
        state.entries.contains_key(key)
    }
    pub fn key_delete(&self, key: &[u8], now: u64) -> bool {
        let mut state = self.state.lock();
        state.remove_if_expired(key, now);
        state.remove(key).is_some()
    }
    pub fn key_delete_prefix(&self, prefix: &[u8]) -> trc::Result<()> {
        let mut state = self.state.lock();
        use std::ops::Bound;
        let matches = state
            .entries
            .range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded))
            .take_while(|(key, _)| key.starts_with(prefix))
            .take(4097)
            .count();
        if matches > 4096 {
            return Err(layout::error(
                "Community local prefix deletion exceeds 4096 entries; use narrower prefixes",
            ));
        }
        for _ in 0..matches {
            // Clone one bounded key at a time instead of retaining a whole batch.
            let key = state
                .entries
                .range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded))
                .next()
                .map(|(key, _)| key.clone())
                .unwrap();
            state.remove(&key);
        }
        Ok(())
    }
    pub fn try_lock(&self, key: Vec<u8>, duration: u64, now: u64) -> trc::Result<bool> {
        self.try_insert(key, Value::Lock, duration, now)
    }
    pub fn renew_lock(&self, key: Vec<u8>, duration: u64, now: u64) -> trc::Result<()> {
        self.state.lock().insert(
            key,
            Value::Lock,
            expiry(Some(duration), now)?,
            now,
            self.max_entries,
            self.max_bytes,
        )
    }
    pub fn try_lease(
        &self,
        key: Vec<u8>,
        token: u64,
        duration: u64,
        now: u64,
    ) -> trc::Result<bool> {
        self.try_insert(key, Value::Lease(token), duration, now)
    }
    fn try_insert(&self, key: Vec<u8>, value: Value, duration: u64, now: u64) -> trc::Result<bool> {
        let expires = expiry(Some(duration), now)?;
        let mut state = self.state.lock();
        state.remove_if_expired(&key, now);
        if state.entries.contains_key(&key) {
            return Ok(false);
        }
        state.insert(key, value, expires, now, self.max_entries, self.max_bytes)?;
        Ok(true)
    }
    pub fn renew_lease(
        &self,
        key: &[u8],
        token: u64,
        duration: u64,
        now: u64,
    ) -> trc::Result<bool> {
        let expires = expiry(Some(duration), now)?;
        let mut state = self.state.lock();
        state.remove_if_expired(key, now);
        if !state
            .entries
            .get(key)
            .is_some_and(|entry| matches!(entry.value, Value::Lease(current) if current == token))
        {
            return Ok(false);
        }
        state.insert(
            key.to_vec(),
            Value::Lease(token),
            expires,
            now,
            self.max_entries,
            self.max_bytes,
        )?;
        Ok(true)
    }
    pub fn release_lease(&self, key: &[u8], token: u64, now: u64) -> bool {
        let mut state = self.state.lock();
        state.remove_if_expired(key, now);
        if state
            .entries
            .get(key)
            .is_some_and(|entry| matches!(entry.value, Value::Lease(current) if current == token))
        {
            state.remove(key);
            true
        } else {
            false
        }
    }
}
fn expiry(ttl: Option<u64>, now: u64) -> trc::Result<Option<u64>> {
    ttl.map(|ttl| {
        now.checked_add(ttl)
            .ok_or_else(|| layout::error("Community expiry exceeds supported clock range"))
    })
    .transpose()
}
impl State {
    fn remove(&mut self, key: &[u8]) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.used_bytes -= entry.charge;
        if let Some(expires) = entry.expires {
            self.expiry.remove(&(expires, key.to_vec()));
        }
        Some(entry)
    }
    fn remove_if_expired(&mut self, key: &[u8], now: u64) {
        if self
            .entries
            .get(key)
            .is_some_and(|entry| entry.expires.is_some_and(|expires| expires <= now))
        {
            self.remove(key);
        }
    }
    fn clean(&mut self, now: u64) {
        for _ in 0..128 {
            let Some((expires, key)) = self.expiry.first() else {
                break;
            };
            if *expires > now {
                break;
            }
            let key = key.clone();
            self.remove(&key);
        }
    }
    fn insert(
        &mut self,
        key: Vec<u8>,
        value: Value,
        expires: Option<u64>,
        now: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> trc::Result<()> {
        self.clean(now);
        self.remove_if_expired(&key, now);
        if !self.entries.contains_key(&key) && self.entries.len() >= max_entries {
            return Err(layout::error(
                "Community local shard is at capacity; live values were preserved",
            ));
        }
        // Conservative retained-allocation budget: fixed leaf overhead plus
        // per-entry tree/enum overhead, allocated key/value capacities and the
        // extra key allocation in the expiry index. This is not an RSS limit.
        let payload = match &value {
            Value::Bytes(bytes) => bytes.capacity(),
            _ => 0,
        };
        let charge = ENTRY_OVERHEAD
            .checked_add(key.capacity())
            .and_then(|bytes| bytes.checked_add(if expires.is_some() { key.len() } else { 0 }))
            .and_then(|bytes| bytes.checked_add(payload))
            .ok_or_else(|| layout::error("Community local byte accounting overflow"))?;
        let previous = self.entries.get(&key).map_or(0, |entry| entry.charge);
        let updated = self
            .used_bytes
            .checked_sub(previous)
            .and_then(|bytes| bytes.checked_add(charge))
            .filter(|bytes| *bytes <= max_bytes)
            .ok_or_else(|| {
                layout::error(
                    "Community local shard is at byte capacity; live values were preserved",
                )
            })?;
        self.remove(&key);
        if let Some(expires) = expires {
            self.expiry.insert((expires, key.clone()));
        }
        self.used_bytes = updated;
        self.entries.insert(
            key,
            Entry {
                value,
                expires,
                charge,
            },
        );
        Ok(())
    }
}
