use std::collections::HashMap;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

use super::datagram::{OwnedUdpFragment, validate_fragment_metadata};
use super::protocol::MAX_FLOW_ID;

pub const REASSEMBLY_MAX_SLOTS: usize = 64;
pub const REASSEMBLY_MAX_BYTES: usize = 1024 * 1024;
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReassemblyConfig {
    pub max_slots: usize,
    pub max_bytes: usize,
    pub ttl: Duration,
}

impl Default for ReassemblyConfig {
    fn default() -> Self {
        Self {
            max_slots: REASSEMBLY_MAX_SLOTS,
            max_bytes: REASSEMBLY_MAX_BYTES,
            ttl: REASSEMBLY_TTL,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassemblyDropReason {
    MetadataConflict,
    DuplicateConflict,
    ByteLimit,
    InvalidLength,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReassemblyOutcome<R = ()> {
    Pending {
        evicted_partial: bool,
    },
    Complete {
        payload: Bytes,
        reservation: R,
        evicted_partial: bool,
    },
    Dropped(ReassemblyDropReason),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ReassemblyKey {
    flow_id: u32,
    packet_id: u32,
}

struct ReassemblySlot<R> {
    created_at: Instant,
    fragment_count: u8,
    total_len: u16,
    fragments: Vec<Option<Bytes>>,
    received: usize,
    retained: usize,
    reservation: R,
}

pub struct DatagramReassembler<R = ()> {
    config: ReassemblyConfig,
    slots: HashMap<ReassemblyKey, ReassemblySlot<R>>,
    reserved_bytes: usize,
    next_expiry: Option<Instant>,
}

impl<R> DatagramReassembler<R> {
    pub fn new(config: ReassemblyConfig) -> Self {
        Self {
            config,
            slots: HashMap::new(),
            reserved_bytes: 0,
            next_expiry: None,
        }
    }

    pub fn remove_flow(&mut self, flow_id: u32) {
        let removed = self
            .slots
            .iter()
            .filter(|(key, _)| key.flow_id == flow_id)
            .map(|(_, slot)| usize::from(slot.total_len))
            .sum();
        self.slots.retain(|key, _| key.flow_id != flow_id);
        self.reserved_bytes = self.reserved_bytes.saturating_sub(removed);
        if self.slots.is_empty() {
            self.next_expiry = None;
        }
    }

    pub fn clear(&mut self) {
        self.slots.clear();
        self.reserved_bytes = 0;
        self.next_expiry = None;
    }

    pub fn expire(&mut self, now: Instant) -> bool {
        let Some(next_expiry) = self.next_expiry else {
            return false;
        };
        if now <= next_expiry {
            return false;
        }
        let before = self.slots.len();
        let mut released = 0usize;
        self.slots.retain(|_, slot| {
            let keep = now.saturating_duration_since(slot.created_at) <= self.config.ttl;
            if !keep {
                released = released.saturating_add(usize::from(slot.total_len));
            }
            keep
        });
        self.reserved_bytes = self.reserved_bytes.saturating_sub(released);
        self.next_expiry = self
            .slots
            .values()
            .filter_map(|slot| slot.created_at.checked_add(self.config.ttl))
            .min();
        self.slots.len() != before
    }

    pub fn push_with<F>(
        &mut self,
        flow_id: u32,
        fragment: OwnedUdpFragment,
        now: Instant,
        reserve: F,
    ) -> ReassemblyOutcome<R>
    where
        F: FnOnce(u16) -> Option<R>,
    {
        if flow_id == 0
            || flow_id > MAX_FLOW_ID
            || fragment.packet_id == 0
            || validate_fragment_metadata(
                fragment.fragment_index,
                fragment.fragment_count,
                fragment.total_len,
            )
            .is_err()
            || fragment.payload.is_empty()
            || fragment
                .payload
                .len()
                .saturating_add(usize::from(fragment.fragment_count) - 1)
                > usize::from(fragment.total_len)
        {
            return ReassemblyOutcome::Dropped(ReassemblyDropReason::InvalidLength);
        }
        let key = ReassemblyKey {
            flow_id,
            packet_id: fragment.packet_id,
        };
        let evicted_partial = self.expire(now);
        if let Some(slot) = self.slots.get(&key) {
            if slot.fragment_count != fragment.fragment_count
                || slot.total_len != fragment.total_len
            {
                self.remove_slot(&key);
                return ReassemblyOutcome::Dropped(ReassemblyDropReason::MetadataConflict);
            }
            let index = usize::from(fragment.fragment_index);
            if let Some(existing) = slot.fragments.get(index).and_then(Option::as_ref) {
                if existing != &fragment.payload {
                    self.remove_slot(&key);
                    return ReassemblyOutcome::Dropped(ReassemblyDropReason::DuplicateConflict);
                }
                return ReassemblyOutcome::Pending { evicted_partial };
            }
        }
        if self.slots.contains_key(&key) {
            let Some(slot) = self.slots.get_mut(&key) else {
                return ReassemblyOutcome::Dropped(ReassemblyDropReason::InvalidLength);
            };
            let index = usize::from(fragment.fragment_index);
            let retained = slot.retained.saturating_add(fragment.payload.len());
            if retained > usize::from(slot.total_len) {
                self.remove_slot(&key);
                return ReassemblyOutcome::Dropped(ReassemblyDropReason::InvalidLength);
            }
            if let Some(target) = slot.fragments.get_mut(index) {
                *target = Some(fragment.payload);
            }
            slot.received += 1;
            slot.retained = retained;
            if slot.received < usize::from(slot.fragment_count) {
                return ReassemblyOutcome::Pending { evicted_partial };
            }
            let Some(slot) = self.remove_slot(&key) else {
                return ReassemblyOutcome::Dropped(ReassemblyDropReason::InvalidLength);
            };
            if slot.retained != usize::from(slot.total_len) {
                return ReassemblyOutcome::Dropped(ReassemblyDropReason::InvalidLength);
            }
            let mut payload = BytesMut::with_capacity(usize::from(slot.total_len));
            for part in slot.fragments {
                let Some(part) = part else {
                    return ReassemblyOutcome::Dropped(ReassemblyDropReason::InvalidLength);
                };
                payload.extend_from_slice(&part);
            }
            return ReassemblyOutcome::Complete {
                payload: payload.freeze(),
                reservation: slot.reservation,
                evicted_partial,
            };
        }
        self.push_new(key, fragment, now, reserve, evicted_partial)
    }

    fn push_new<F>(
        &mut self,
        key: ReassemblyKey,
        fragment: OwnedUdpFragment,
        now: Instant,
        reserve: F,
        mut evicted_partial: bool,
    ) -> ReassemblyOutcome<R>
    where
        F: FnOnce(u16) -> Option<R>,
    {
        if self.config.max_slots == 0 || usize::from(fragment.total_len) > self.config.max_bytes {
            return ReassemblyOutcome::Dropped(ReassemblyDropReason::ByteLimit);
        }
        let oldest = if self.slots.len() >= self.config.max_slots {
            self.slots
                .iter()
                .min_by_key(|(_, slot)| slot.created_at)
                .map(|(key, _)| *key)
        } else {
            None
        };
        let replaced_bytes = oldest
            .and_then(|key| self.slots.get(&key))
            .map_or(0, |slot| usize::from(slot.total_len));
        if self
            .reserved_bytes
            .saturating_sub(replaced_bytes)
            .saturating_add(usize::from(fragment.total_len))
            > self.config.max_bytes
        {
            return ReassemblyOutcome::Dropped(ReassemblyDropReason::ByteLimit);
        }
        let Some(reservation) = reserve(fragment.total_len) else {
            return ReassemblyOutcome::Dropped(ReassemblyDropReason::ByteLimit);
        };
        if let Some(oldest) = oldest {
            self.remove_slot(&oldest);
            evicted_partial = true;
        }
        self.reserved_bytes += usize::from(fragment.total_len);
        let expiry = now.checked_add(self.config.ttl).unwrap_or(now);
        self.next_expiry = Some(
            self.next_expiry
                .map_or(expiry, |current| current.min(expiry)),
        );
        let mut fragments = vec![None; usize::from(fragment.fragment_count)];
        let retained = fragment.payload.len();
        if let Some(slot) = fragments.get_mut(usize::from(fragment.fragment_index)) {
            *slot = Some(fragment.payload);
        }
        self.slots.insert(
            key,
            ReassemblySlot {
                created_at: now,
                fragment_count: fragment.fragment_count,
                total_len: fragment.total_len,
                fragments,
                received: 1,
                retained,
                reservation,
            },
        );
        ReassemblyOutcome::Pending { evicted_partial }
    }

    fn remove_slot(&mut self, key: &ReassemblyKey) -> Option<ReassemblySlot<R>> {
        let slot = self.slots.remove(key)?;
        self.reserved_bytes = self
            .reserved_bytes
            .saturating_sub(usize::from(slot.total_len));
        if self.slots.is_empty() {
            self.next_expiry = None;
        }
        Some(slot)
    }
}

impl Default for DatagramReassembler<()> {
    fn default() -> Self {
        Self::new(ReassemblyConfig::default())
    }
}
