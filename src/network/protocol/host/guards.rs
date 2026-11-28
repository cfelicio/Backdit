//! Bounded in-memory inbound abuse guards for `HostService`:
//! - `InboundSubnetGuard`: per-subnet starter-pool debt & unreciprocated capsule account caps
//! - `PeerRpcRateLimiter`: per-peer token buckets for `Audit` and `Get` RPCs

use crate::account::AccountId;
use crate::common::lru::BoundedLruMap;
use crate::network::address_hygiene::SubnetPrefix;
use libp2p::PeerId;
use std::collections::HashSet;
use std::time::Instant;

/// Maximum number of distinct subnets tracked in `InboundSubnetGuard`.
pub(crate) const INBOUND_SUBNET_LRU_CAP: usize = 4_096;
/// Maximum tracked accounts per subnet to bound per-entry memory.
const MAX_ACCOUNTS_PER_SUBNET: usize = 1_024;
/// Maximum distinct unreciprocated accounts allowed to store capsules from one public `/24` or `/48`.
pub(crate) const MAX_UNRECIPROCATED_CAPSULE_ACCOUNTS_PER_SUBNET: usize = 4;

/// Maximum number of peers tracked in `PeerRpcRateLimiter`.
pub(crate) const PEER_RPC_LIMITER_LRU_CAP: usize = 2_048;
/// Burst tokens for `RequestOperation::Audit`.
pub(crate) const AUDIT_RPC_BURST: u64 = 30;
/// Sustained refill tokens/sec for `RequestOperation::Audit` (300/min).
pub(crate) const AUDIT_RPC_REFILL_PER_SEC: u64 = 5;
/// Burst tokens for `RequestOperation::Get`.
pub(crate) const GET_RPC_BURST: u64 = 64;
/// Sustained refill tokens/sec for `RequestOperation::Get`.
pub(crate) const GET_RPC_REFILL_PER_SEC: u64 = 30;

const MICRO_TOKENS_PER_TOKEN: u64 = 1_000_000;

#[derive(Default)]
struct SubnetEntry {
    starter_accounts: HashSet<AccountId>,
    unreciprocated_capsule_accounts: HashSet<AccountId>,
}

/// LRU-bounded per-subnet tracker for unbacked starter-pool debt and unreciprocated capsule accounts.
pub(crate) struct InboundSubnetGuard {
    subnets: BoundedLruMap<SubnetPrefix, SubnetEntry>,
}

impl Default for InboundSubnetGuard {
    fn default() -> Self {
        Self::with_capacity(INBOUND_SUBNET_LRU_CAP)
    }
}

impl InboundSubnetGuard {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            subnets: BoundedLruMap::new(capacity),
        }
    }

    pub(crate) fn starter_accounts_for(&mut self, subnet: SubnetPrefix) -> Vec<AccountId> {
        self.subnets
            .get_mut(&subnet)
            .map(|entry| entry.starter_accounts.iter().copied().collect())
            .unwrap_or_default()
    }

    pub(crate) fn record_starter_account(
        &mut self,
        subnet: SubnetPrefix,
        account: AccountId,
        zero_debt_accounts: &[AccountId],
    ) {
        let entry = self
            .subnets
            .get_or_insert_with(subnet, SubnetEntry::default);
        for zero_acct in zero_debt_accounts {
            if *zero_acct != account {
                entry.starter_accounts.remove(zero_acct);
            }
        }
        if entry.starter_accounts.len() < MAX_ACCOUNTS_PER_SUBNET {
            entry.starter_accounts.insert(account);
        }
    }

    pub(crate) fn capsule_accounts_for(&mut self, subnet: SubnetPrefix) -> Vec<AccountId> {
        self.subnets
            .get_mut(&subnet)
            .map(|entry| {
                entry
                    .unreciprocated_capsule_accounts
                    .iter()
                    .copied()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn check_capsule_subnet_cap(
        &mut self,
        subnet: SubnetPrefix,
        owner: AccountId,
        reciprocating_accounts: &[AccountId],
    ) -> bool {
        let Some(entry) = self.subnets.get_mut(&subnet) else {
            return true;
        };
        for acct in reciprocating_accounts {
            entry.unreciprocated_capsule_accounts.remove(acct);
        }
        entry.unreciprocated_capsule_accounts.contains(&owner)
            || entry.unreciprocated_capsule_accounts.len()
                < MAX_UNRECIPROCATED_CAPSULE_ACCOUNTS_PER_SUBNET
    }

    pub(crate) fn record_unreciprocated_capsule_account(
        &mut self,
        subnet: SubnetPrefix,
        owner: AccountId,
    ) {
        let entry = self
            .subnets
            .get_or_insert_with(subnet, SubnetEntry::default);
        if entry.unreciprocated_capsule_accounts.contains(&owner)
            || entry.unreciprocated_capsule_accounts.len()
                < MAX_UNRECIPROCATED_CAPSULE_ACCOUNTS_PER_SUBNET
        {
            entry.unreciprocated_capsule_accounts.insert(owner);
        }
    }
}

#[derive(Clone, Debug)]
struct TokenBucket {
    micro_tokens: u64,
    capacity_micro: u64,
    refill_per_sec: u64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(burst: u64, refill_per_sec: u64, now: Instant) -> Self {
        let capacity_micro = burst.saturating_mul(MICRO_TOKENS_PER_TOKEN);
        Self {
            micro_tokens: capacity_micro,
            capacity_micro,
            refill_per_sec,
            last_refill: now,
        }
    }

    fn try_consume(&mut self, now: Instant) -> bool {
        if now > self.last_refill {
            let elapsed_us = now
                .duration_since(self.last_refill)
                .as_micros()
                .min(u64::MAX as u128) as u64;
            let added = elapsed_us.saturating_mul(self.refill_per_sec);
            self.micro_tokens = self
                .micro_tokens
                .saturating_add(added)
                .min(self.capacity_micro);
            self.last_refill = now;
        }
        if self.micro_tokens >= MICRO_TOKENS_PER_TOKEN {
            self.micro_tokens -= MICRO_TOKENS_PER_TOKEN;
            true
        } else {
            false
        }
    }
}

struct PeerRpcBuckets {
    audit: TokenBucket,
    get: TokenBucket,
}

impl PeerRpcBuckets {
    fn new(now: Instant) -> Self {
        Self {
            audit: TokenBucket::new(AUDIT_RPC_BURST, AUDIT_RPC_REFILL_PER_SEC, now),
            get: TokenBucket::new(GET_RPC_BURST, GET_RPC_REFILL_PER_SEC, now),
        }
    }
}

/// LRU-bounded per-peer token bucket rate limiter for `Audit` and `Get` RPCs.
pub(crate) struct PeerRpcRateLimiter {
    peers: BoundedLruMap<PeerId, PeerRpcBuckets>,
}

impl Default for PeerRpcRateLimiter {
    fn default() -> Self {
        Self::with_capacity(PEER_RPC_LIMITER_LRU_CAP)
    }
}

impl PeerRpcRateLimiter {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            peers: BoundedLruMap::new(capacity),
        }
    }

    pub(crate) fn check_audit(&mut self, peer: PeerId, now: Instant) -> bool {
        self.peers
            .get_or_insert_with(peer, || PeerRpcBuckets::new(now))
            .audit
            .try_consume(now)
    }

    pub(crate) fn check_get(&mut self, peer: PeerId, now: Instant) -> bool {
        self.peers
            .get_or_insert_with(peer, || PeerRpcBuckets::new(now))
            .get
            .try_consume(now)
    }
}
