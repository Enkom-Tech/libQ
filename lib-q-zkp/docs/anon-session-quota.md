# Session-Quota Amortization for `libq.anon.v1`

## Why

A single `libq.anon.v1` hiding STARK proof (`0x2130`–`0x2133`) is **0.64–0.83 MiB** on the wire
and takes **1.7–8.0 s** to prove on a workstation (longer on a phone). That is acceptable once per
session or per hourly/daily epoch, but impractical per chat message or per datagram.

## Mechanism (`lib_q_zkp::anon::quota`)

1. **One STARK per quota window:** the client sends one `SpendProof` (`0x2132`, bound via `signal`
   to the quota request) over a stream or HTTP body.
2. **Failure-atomic admission & fixed-policy minting:** the verifier creates
   `QuotaVerifier::new(scope_label, requests_per_spend, max_active_tokens)` and calls
   `accept_spend_for_quota(...)`. It enforces `max_active_tokens` and prepares token entropy first
   (so capacity/entropy errors never burn a holder's spend nullifier), verifies the signed root,
   freshness, scope, budget `k`, and STARK proof, records the nullifier in its `NullifierStore`,
   and commits an 84-byte `QuotaToken`:
   ```text
   "libq.anon.v1.qta" (16) ‖ quota_id (24) ‖ epoch (u64 LE) ‖ limit (u32 LE) ‖ mac (32)
   ```
   where `mac = cSHAKE256("libq.anon.v1.quota-mac", key ‖ len(scope) ‖ scope ‖ epoch ‖ quota_id ‖ limit)`.
   Under this amortized policy, `budget_k` caps **sessions (spends) per epoch**, giving each holder
   at most `budget_k * requests_per_spend` total requests in `(scope, epoch)` (use
   `requests_per_spend = 1` or plain `accept_spend` if `budget_k` must cap individual requests).
3. **84-byte follow-up requests:** the client presents the `QuotaToken` on up to `limit` follow-up
   requests within the accepted epoch window (`[now_epoch - max_epoch_lag, now_epoch]`). Each
   request costs one cSHAKE256 MAC check (microseconds) instead of a 700 KiB STARK proof.
4. **Privacy boundary:** follow-up requests using the **same** `QuotaToken` are linkable to each
   other within that session/window (intended, like a session cookie), but **unlinkable** to the
   holder's identity, credential leaf, or any other `QuotaToken` minted in another epoch or scope.
   Clients needing strict per-message unlinkability across two messages simply mint separate tokens
   or submit separate `SpendProof`s.
5. **Replicas & restart:** `QuotaVerifier`'s key and remaining-count map are verifier-local (shared
   across replicas of one verifier, pruned with `prune_before(min_epoch)` as epochs advance).
