//! Session-quota amortization for `libq.anon.v1` rate-limited spends (ADR 0017 §4).
//!
//! A hiding STARK spend proof (`0x2132`, ~0.64–0.83 MiB) is too large to send on every mobile or
//! chat message. A verifier that uses [`QuotaVerifier`] defines a fixed policy
//! `(scope_label, requests_per_spend, max_active_tokens)`: each accepted `SpendProof` (one spend
//! index in `0..budget_k`) mints one compact, unlinkable 84-byte [`QuotaToken`] granting
//! `requests_per_spend` follow-up requests in that epoch.
//!
//! # Budget accounting
//!
//! Under this amortized protocol, `budget_k` is the holder's **per-epoch session (spend) budget**,
//! so a holder can perform at most **`budget_k * requests_per_spend`** total requests in
//! `(scope_label, epoch)` across all distinct spend indices `0..budget_k`. Callers that require
//! `budget_k` to cap individual requests directly MUST set `requests_per_spend = 1` or call
//! [`super::tokens::accept_spend`] directly without amortization.
//!
//! # Security properties
//!
//! * **Unlinkable to the holder:** the token carries only a fresh random 24-byte `quota_id`, the
//!   public `epoch`, the verifier-fixed `limit` (`requests_per_spend`), and a 32-byte cSHAKE256
//!   MAC keyed by the verifier's secret key; it carries no identity, nullifier, or proof bytes.
//! * **Fail-closed & constant-time:** MAC verification uses constant-time comparison (`subtle`)
//!   over the exact `(scope_label, epoch, quota_id, limit)` domain; any tampered field or wrong
//!   scope/epoch is rejected before touching the quota store.
//! * **Bounded memory & failure-atomic minting:** [`QuotaVerifier`] enforces `max_active_tokens`
//!   (auto-pruning expired epochs before rejecting) and pre-draws entropy **before** recording the
//!   spend nullifier in [`accept_spend_for_quota`], so a capacity error or CSPRNG failure never
//!   consumes the holder's spend proof without returning a token.
//! * **No double-minting:** the underlying `SpendProof` goes through [`accept_spend`], so a
//!   replayed spend proof fails with [`AnonError::Replay`] and mints no quota.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use digest::{ExtendableOutput, Update, XofReader};
use lib_q_sha3::CShake256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::personhood::NullifierStore;
use super::signed_root::{Freshness, IssuerPublicKey, SignedRoot};
use super::tokens::{SpendProof, accept_spend};
use super::{AnonError, Result, Signal};

/// Domain customization string for quota-token MACs.
const QUOTA_MAC_DOMAIN: &[u8] = b"libq.anon.v1.quota-mac";
/// Wire tag for serialized [`QuotaToken`].
pub const QUOTA_WIRE_TAG: &[u8; 16] = b"libq.anon.v1.qta";
/// Size of a serialized [`QuotaToken`] in bytes:
/// `tag(16) ‖ quota_id(24) ‖ epoch(8) ‖ limit(4) ‖ mac(32)` = 84 bytes.
pub const QUOTA_TOKEN_BYTES: usize = 16 + 24 + 8 + 4 + 32;
/// Hard cap on requests granted per single amortized spend (defense against misconfiguration).
pub const MAX_QUOTA_LIMIT: u32 = 1_000_000;

/// Compact, unlinkable session quota token minted by a verifier after accepting one `SpendProof`.
#[derive(Clone, PartialEq, Eq)]
pub struct QuotaToken {
    /// Fresh random identifier chosen by the verifier (carries no holder identity).
    pub quota_id: [u8; 24],
    /// Scope epoch for which this quota is valid.
    pub epoch: u64,
    /// Maximum number of follow-up requests authorized by this token (fixed by verifier policy).
    pub limit: u32,
    /// 32-byte cSHAKE256 MAC under the verifier's quota key over `(scope_label, epoch, quota_id, limit)`.
    pub mac: [u8; 32],
}

impl fmt::Debug for QuotaToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuotaToken")
            .field("epoch", &self.epoch)
            .field("limit", &self.limit)
            .field("quota_id", &"<redacted>")
            .finish()
    }
}

impl QuotaToken {
    /// Canonical 84-byte wire representation.
    pub fn to_bytes(&self) -> [u8; QUOTA_TOKEN_BYTES] {
        let mut out = [0u8; QUOTA_TOKEN_BYTES];
        out[0..16].copy_from_slice(QUOTA_WIRE_TAG);
        out[16..40].copy_from_slice(&self.quota_id);
        out[40..48].copy_from_slice(&self.epoch.to_le_bytes());
        out[48..52].copy_from_slice(&self.limit.to_le_bytes());
        out[52..84].copy_from_slice(&self.mac);
        out
    }

    /// Decode exact 84-byte wire representation (does NOT verify MAC).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != QUOTA_TOKEN_BYTES {
            return Err(AnonError::Wire("wrong quota token length"));
        }
        if &bytes[0..16] != QUOTA_WIRE_TAG {
            return Err(AnonError::Wire("bad quota token version tag"));
        }
        let mut quota_id = [0u8; 24];
        quota_id.copy_from_slice(&bytes[16..40]);
        let epoch = u64::from_le_bytes(bytes[40..48].try_into().expect("8 bytes"));
        let limit = u32::from_le_bytes(bytes[48..52].try_into().expect("4 bytes"));
        if limit == 0 || limit > MAX_QUOTA_LIMIT {
            return Err(AnonError::Wire("quota limit out of range"));
        }
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[52..84]);
        Ok(Self {
            quota_id,
            epoch,
            limit,
            mac,
        })
    }
}

fn compute_mac(
    key: &[u8; 32],
    scope_label: &[u8],
    epoch: u64,
    quota_id: &[u8; 24],
    limit: u32,
) -> [u8; 32] {
    let mut h = CShake256::new_with_function_name(&[], QUOTA_MAC_DOMAIN);
    h.update(key);
    h.update(&(scope_label.len() as u64).to_le_bytes());
    h.update(scope_label);
    h.update(&epoch.to_le_bytes());
    h.update(quota_id);
    h.update(&limit.to_le_bytes());
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Verifier-side stateful quota issuer and consumer for one service scope.
///
/// Keeps an ephemeral 32-byte MAC key (wiped on drop), a fixed `requests_per_spend` policy, and a
/// capacity-bounded map of remaining request counts per `(epoch, quota_id)`.
pub struct QuotaVerifier {
    key: Zeroizing<[u8; 32]>,
    scope_label: Vec<u8>,
    requests_per_spend: u32,
    max_active_tokens: usize,
    remaining: BTreeMap<(u64, [u8; 24]), u32>,
}

impl fmt::Debug for QuotaVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuotaVerifier")
            .field("requests_per_spend", &self.requests_per_spend)
            .field("max_active_tokens", &self.max_active_tokens)
            .field("active_tokens", &self.remaining.len())
            .finish()
    }
}

impl QuotaVerifier {
    /// Create a verifier with a fresh OS-random 32-byte MAC key for `scope_label`, fixed
    /// `requests_per_spend` (`1..=MAX_QUOTA_LIMIT`), and hard cap `max_active_tokens` (`>= 1`).
    pub fn new(
        scope_label: &[u8],
        requests_per_spend: u32,
        max_active_tokens: usize,
    ) -> Result<Self> {
        if scope_label.is_empty() {
            return Err(AnonError::InvalidParameter("scope_label must not be empty"));
        }
        if requests_per_spend == 0 || requests_per_spend > MAX_QUOTA_LIMIT {
            return Err(AnonError::InvalidParameter(
                "requests_per_spend must be 1..=MAX_QUOTA_LIMIT",
            ));
        }
        if max_active_tokens == 0 {
            return Err(AnonError::InvalidParameter(
                "max_active_tokens must be >= 1",
            ));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        lib_q_random::fill_entropy(key.as_mut()).map_err(|_| AnonError::Entropy)?;
        Ok(Self {
            key,
            scope_label: scope_label.to_vec(),
            requests_per_spend,
            max_active_tokens,
            remaining: BTreeMap::new(),
        })
    }

    /// Pre-allocate a fresh token (drawing OS entropy and enforcing `max_active_tokens`, pruning
    /// entries strictly older than `min_live_epoch` first) without inserting it yet.
    ///
    /// Used by [`accept_spend_for_quota`] so fallible steps finish before the spend nullifier is
    /// recorded.
    fn prepare_mint(&mut self, epoch: u64, min_live_epoch: u64) -> Result<QuotaToken> {
        if self.remaining.len() >= self.max_active_tokens {
            self.prune_before(min_live_epoch);
        }
        if self.remaining.len() >= self.max_active_tokens {
            return Err(AnonError::InvalidParameter("quota store at capacity"));
        }
        let mut quota_id = [0u8; 24];
        lib_q_random::fill_entropy(&mut quota_id).map_err(|_| AnonError::Entropy)?;
        let limit = self.requests_per_spend;
        let mac = compute_mac(&self.key, &self.scope_label, epoch, &quota_id, limit);
        Ok(QuotaToken {
            quota_id,
            epoch,
            limit,
            mac,
        })
    }

    /// Commit a prepared token into the active table (infallible once prepared).
    fn commit_mint(&mut self, token: &QuotaToken) {
        self.remaining
            .insert((token.epoch, token.quota_id), token.limit);
    }

    /// Mint a fresh quota token granting `self.requests_per_spend` requests in `epoch`.
    /// Callers MUST only invoke this after verifying an admission proof (prefer
    /// [`accept_spend_for_quota`]).
    pub fn mint(&mut self, epoch: u64) -> Result<QuotaToken> {
        let tok = self.prepare_mint(epoch, epoch)?;
        self.commit_mint(&tok);
        Ok(tok)
    }

    /// Consume 1 request from `token` if its MAC and `limit` match this verifier's policy,
    /// its `epoch` falls in `[now_epoch.saturating_sub(max_epoch_lag), now_epoch]`, and it still
    /// has remaining quota. Returns the remaining count after consumption.
    pub fn consume(
        &mut self,
        token: &QuotaToken,
        now_epoch: u64,
        max_epoch_lag: u64,
    ) -> Result<u32> {
        if token.limit != self.requests_per_spend {
            return Err(AnonError::Rejected);
        }
        if token.epoch > now_epoch || now_epoch - token.epoch > max_epoch_lag {
            return Err(AnonError::Rejected);
        }
        let expected = compute_mac(
            &self.key,
            &self.scope_label,
            token.epoch,
            &token.quota_id,
            token.limit,
        );
        if !bool::from(expected.ct_eq(&token.mac)) {
            return Err(AnonError::Rejected);
        }
        let Some(rem) = self.remaining.get_mut(&(token.epoch, token.quota_id)) else {
            return Err(AnonError::Replay);
        };
        if *rem == 0 {
            return Err(AnonError::Replay);
        }
        *rem -= 1;
        let left = *rem;
        if left == 0 {
            self.remaining.remove(&(token.epoch, token.quota_id));
        }
        Ok(left)
    }

    /// Drop all expired quota entries strictly older than `min_epoch`.
    pub fn prune_before(&mut self, min_epoch: u64) {
        self.remaining.retain(|&(epoch, _), _| epoch >= min_epoch);
    }

    /// Scope label bound into this verifier's MACs.
    pub fn scope_label(&self) -> &[u8] {
        &self.scope_label
    }

    /// Fixed requests granted per accepted `SpendProof`.
    pub fn requests_per_spend(&self) -> u32 {
        self.requests_per_spend
    }

    /// Total maximum requests one holder with `budget_k` spends can obtain per epoch under this
    /// verifier's policy (`budget_k * requests_per_spend`, saturating on u64).
    pub fn max_requests_per_holder_epoch(&self, budget_k: u32) -> u64 {
        u64::from(budget_k).saturating_mul(u64::from(self.requests_per_spend))
    }

    /// Current number of active tokens tracked in memory.
    pub fn active_tokens(&self) -> usize {
        self.remaining.len()
    }
}

/// Verify a `SpendProof` (recording its nullifier atomically in `store`) and mint an unlinkable
/// [`QuotaToken`] granting `quotas.requests_per_spend()` follow-up requests for
/// `(quotas.scope_label(), freshness.now_epoch)`.
///
/// Note on lagged roots: [`accept_spend`] verifies the proof and records its nullifier under
/// `scope_context(scope_label, freshness.now_epoch)` (not `signed_root.epoch`), so a spend against
/// a lagged root within `freshness.max_age` still consumes the holder's `freshness.now_epoch`
/// budget and cannot amplify current-epoch quota.
///
/// **Failure-atomic:** capacity check and CSPRNG token preparation happen *before* `accept_spend`
/// consumes the nullifier, so an out-of-capacity store or entropy error never burns the holder's
/// spend proof. A rejected or replayed `SpendProof` never inserts a token.
///
/// **Total budget:** across all `0..budget_k` spend indices in `freshness.now_epoch`, one holder
/// can obtain at most `quotas.max_requests_per_holder_epoch(budget_k)` requests.
#[allow(clippy::too_many_arguments)]
pub fn accept_spend_for_quota<S: NullifierStore>(
    store: &mut S,
    quotas: &mut QuotaVerifier,
    signed_root: &SignedRoot,
    issuer_pk: &IssuerPublicKey,
    freshness: &Freshness,
    budget_k: u32,
    signal: &Signal,
    proof: &SpendProof,
) -> Result<QuotaToken> {
    let min_live = freshness.now_epoch.saturating_sub(freshness.max_age);
    // `accept_spend` binds both the proof's scope and nullifier insertion to `freshness.now_epoch`.
    let prepared = quotas.prepare_mint(freshness.now_epoch, min_live)?;
    let _nullifier = accept_spend(
        store,
        signed_root,
        issuer_pk,
        freshness,
        quotas.scope_label(),
        budget_k,
        signal,
        proof,
    )?;
    quotas.commit_mint(&prepared);
    Ok(prepared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_token_roundtrip_consume_exhaust_capacity_and_prune() {
        let mut qv = QuotaVerifier::new(b"gip/mailbox/append", 3, 2).unwrap();
        assert_eq!(qv.max_requests_per_holder_epoch(2), 6);
        let tok = qv.mint(100).unwrap();
        let wire = tok.to_bytes();
        assert_eq!(wire.len(), QUOTA_TOKEN_BYTES);
        let parsed = QuotaToken::from_bytes(&wire).unwrap();
        assert_eq!(parsed, tok);

        assert_eq!(qv.consume(&parsed, 100, 1).unwrap(), 2);
        assert_eq!(qv.consume(&parsed, 101, 1).unwrap(), 1);
        assert_eq!(qv.consume(&parsed, 101, 1).unwrap(), 0);
        // Exhausted: rejected as Replay and removed from active map.
        assert_eq!(qv.consume(&parsed, 101, 1), Err(AnonError::Replay));
        assert_eq!(qv.active_tokens(), 0);

        // Capacity enforcement + automatic stale-epoch pruning.
        let tok_a = qv.mint(100).unwrap();
        let _tok_b = qv.mint(100).unwrap();
        assert_eq!(qv.active_tokens(), 2);
        assert_eq!(
            qv.mint(100),
            Err(AnonError::InvalidParameter("quota store at capacity"))
        );
        // Advancing to epoch 101 prunes epoch 100 entries on prepare_mint.
        let tok_c = qv.mint(101).unwrap();
        assert_eq!(qv.active_tokens(), 1);
        assert_eq!(qv.consume(&tok_a, 100, 0), Err(AnonError::Replay));
        // Future or stale epoch rejected before touching store.
        assert_eq!(qv.consume(&tok_c, 100, 1), Err(AnonError::Rejected));
        assert_eq!(qv.consume(&tok_c, 103, 1), Err(AnonError::Rejected));
    }

    #[test]
    fn quota_token_tamper_and_cross_scope_rejected() {
        let mut qv = QuotaVerifier::new(b"gip/uplink/open", 5, 16).unwrap();
        let mut other_scope = QuotaVerifier::new(b"gip/mailbox/append", 5, 16).unwrap();
        let tok = qv.mint(42).unwrap();

        // Cross-scope verifier rejects.
        assert_eq!(other_scope.consume(&tok, 42, 1), Err(AnonError::Rejected));

        // Tamper every field.
        let mut bad_limit = tok.clone();
        bad_limit.limit = 6;
        assert_eq!(qv.consume(&bad_limit, 42, 1), Err(AnonError::Rejected));

        let mut bad_epoch = tok.clone();
        bad_epoch.epoch = 43;
        assert_eq!(qv.consume(&bad_epoch, 43, 1), Err(AnonError::Rejected));

        let mut bad_id = tok.clone();
        bad_id.quota_id[0] ^= 1;
        assert_eq!(qv.consume(&bad_id, 42, 1), Err(AnonError::Rejected));

        let mut bad_mac = tok.clone();
        bad_mac.mac[31] ^= 1;
        assert_eq!(qv.consume(&bad_mac, 42, 1), Err(AnonError::Rejected));

        // Wire negative cases: bad tag, wrong length, zero limit.
        let mut w = tok.to_bytes();
        w[0] ^= 1;
        assert_eq!(
            QuotaToken::from_bytes(&w),
            Err(AnonError::Wire("bad quota token version tag"))
        );
        assert_eq!(
            QuotaToken::from_bytes(&w[..QUOTA_TOKEN_BYTES - 1]),
            Err(AnonError::Wire("wrong quota token length"))
        );
        let mut w_zero = tok.to_bytes();
        w_zero[48..52].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            QuotaToken::from_bytes(&w_zero),
            Err(AnonError::Wire("quota limit out of range"))
        );
    }
}
