//! Personhood, token, blind-issuance and parameter tests.

use std::sync::LazyLock;

use super::credential::{Holder, Issuer, Predicate, Predicates, Presentation};
use super::credential::{present, verify_presentation};
use super::params::{opened_count, security_bits};
use super::personhood::{
    InMemoryNullifierStore, NullifierStore, PersonRegistry, UniquenessProof, accept_unique,
    prove_unique, prove_unique_with_seeds, verify_unique,
};
use super::signed_root::{Freshness, IssuerKey, Purpose, SignedRoot};
use super::tests_cred::{SEEDS, fresh, key, sign};
use super::tokens::{
    SpendProof, TokenIssuer, TokenWallet, accept_spend, scope_context, spend, spend_with_seeds,
    verify_spend,
};
use super::*;

struct Reg {
    key: IssuerKey,
    registry: PersonRegistry,
    holder: Holder,
    index: usize,
    signed: SignedRoot,
    ctx: Context,
    signal: Signal,
    wire: Vec<u8>,
}

static REG: LazyLock<Reg> = LazyLock::new(|| {
    let key = key(3);
    let mut registry = PersonRegistry::new(3, key.public().id()).unwrap();
    registry
        .register(&Holder::from_seed(b"p0").commitment(&key.public().id()))
        .unwrap();
    let holder = Holder::from_seed(b"p1");
    let index = registry
        .register(&holder.commitment(&key.public().id()))
        .unwrap();
    registry
        .register(&Holder::from_seed(b"p2").commitment(&key.public().id()))
        .unwrap();
    let signed = registry.sign_root(&key, 40).unwrap();
    let ctx = Context::from_label(b"election-2026");
    let signal = Signal::from_payload(b"ballot ciphertext");
    let path = registry.auth_path(index).unwrap();
    let proof = prove_unique_with_seeds(
        &holder,
        &key.public().id(),
        &path,
        &signed.root,
        &ctx,
        &signal,
        SEEDS,
    )
    .unwrap();
    let wire = proof.to_bytes().unwrap();
    Reg {
        key,
        registry,
        holder,
        index,
        signed,
        ctx,
        signal,
        wire,
    }
});

fn v_unique(r: &Reg, ctx: &Context, signal: &Signal, wire: &[u8]) -> Result<Nullifier> {
    let p = UniquenessProof::from_bytes(wire)?;
    verify_unique(&r.signed, &r.key.public(), &fresh(42), ctx, signal, &p)
}

#[test]
fn unique_round_trip_and_negatives() {
    let r = &*REG;
    assert!(v_unique(r, &r.ctx, &r.signal, &r.wire).is_ok());
    assert_eq!(
        v_unique(
            r,
            &Context::from_label(b"other-election"),
            &r.signal,
            &r.wire
        ),
        Err(AnonError::Rejected)
    );
    assert_eq!(
        v_unique(r, &r.ctx, &Signal::from_payload(b"other ballot"), &r.wire),
        Err(AnonError::Rejected)
    );
    let mut flipped = r.wire.clone();
    flipped[wire::HEADER_BYTES + 5000] ^= 0x10;
    assert!(v_unique(r, &r.ctx, &r.signal, &flipped).is_err());
    let mut p = UniquenessProof::from_bytes(&r.wire).unwrap();
    p.nullifier.0[3] += Cell::new(1);
    let bad = verify_unique(
        &r.signed,
        &r.key.public(),
        &fresh(42),
        &r.ctx,
        &r.signal,
        &p,
    );
    assert_eq!(bad, Err(AnonError::Rejected));
    // Not enrolled / revoked members cannot prove.
    let outsider = Holder::from_seed(b"outsider");
    let path = r.registry.auth_path(r.index).unwrap();
    let e = prove_unique(
        &outsider,
        &r.key.public().id(),
        &path,
        &r.signed.root,
        &r.ctx,
        &r.signal,
    );
    assert_eq!(e.err(), Some(AnonError::NotInTree));
    let mut reg2 = r.registry.clone();
    let new_root = reg2.revoke(r.index).unwrap();
    let e = prove_unique(
        &r.holder,
        &r.key.public().id(),
        &reg2.auth_path(r.index).unwrap(),
        &new_root,
        &r.ctx,
        &r.signal,
    );
    assert_eq!(e.err(), Some(AnonError::NotInTree));
    let signed2 = reg2.sign_root(&r.key, 41).unwrap();
    let p = UniquenessProof::from_bytes(&r.wire).unwrap();
    let old = verify_unique(&signed2, &r.key.public(), &fresh(42), &r.ctx, &r.signal, &p);
    assert_eq!(old, Err(AnonError::Rejected));
    // Stale registry root.
    let stale = verify_unique(
        &r.signed,
        &r.key.public(),
        &Freshness {
            now_epoch: 60,
            max_age: 5,
        },
        &r.ctx,
        &r.signal,
        &p,
    );
    assert_eq!(stale, Err(AnonError::Rejected));
}

#[test]
fn nullifier_store_rejects_the_second_use_per_context_only() {
    let r = &*REG;
    let pk = r.key.public();
    let p1 = UniquenessProof::from_bytes(&r.wire).unwrap();
    let mut store = InMemoryNullifierStore::new();
    let n = accept_unique(
        &mut store,
        &r.signed,
        &pk,
        &fresh(42),
        &r.ctx,
        &r.signal,
        &p1,
    )
    .unwrap();
    assert!(store.contains(&r.ctx, &n));
    // Same member, same context, a different ballot and a fresh proof: same nullifier, rejected.
    let signal2 = Signal::from_payload(b"second ballot");
    let path = r.registry.auth_path(r.index).unwrap();
    let p2 = prove_unique(&r.holder, &pk.id(), &path, &r.signed.root, &r.ctx, &signal2).unwrap();
    assert_eq!(p2.nullifier, n);
    let again = accept_unique(
        &mut store,
        &r.signed,
        &pk,
        &fresh(42),
        &r.ctx,
        &signal2,
        &p2,
    );
    assert_eq!(again, Err(AnonError::Replay));
    assert_eq!(store.len(), 1);
    // A proof that fails verification never burns a nullifier.
    let mut other_ctx_store = InMemoryNullifierStore::new();
    let bad = accept_unique(
        &mut other_ctx_store,
        &r.signed,
        &pk,
        &fresh(42),
        &Context::from_label(b"x"),
        &r.signal,
        &p1,
    );
    assert_eq!(bad, Err(AnonError::Rejected));
    assert!(other_ctx_store.is_empty());
    // A different context is a different scope.
    let ctx2 = Context::from_label(b"election-2027");
    let p3 = prove_unique(&r.holder, &pk.id(), &path, &r.signed.root, &ctx2, &r.signal).unwrap();
    assert_ne!(p3.nullifier, n);
    assert!(
        accept_unique(
            &mut store,
            &r.signed,
            &pk,
            &fresh(42),
            &ctx2,
            &r.signal,
            &p3
        )
        .is_ok()
    );
    assert_eq!(
        store.try_insert(&ctx2, &p3.nullifier),
        Err(AnonError::Replay)
    );
}

struct Tok {
    key: IssuerKey,
    issuer: TokenIssuer,
    signed: SignedRoot,
}

const LABEL: &[u8] = b"api.example/ratelimit";
const EPOCH: u64 = 7;

static TOK: LazyLock<Tok> = LazyLock::new(|| {
    let key = key(4);
    let id = key.public().id();
    let mut issuer = TokenIssuer::new(3, id, 2).unwrap();
    issuer
        .enroll(&Holder::from_seed(b"tok-holder").commitment(&id), 500)
        .unwrap();
    issuer
        .enroll(&Holder::from_seed(b"tok-other").commitment(&id), 500)
        .unwrap();
    let signed = issuer.sign_root(&key, EPOCH).unwrap();
    Tok {
        key,
        issuer,
        signed,
    }
});

#[test]
fn wallet_of_a_non_member_cannot_spend() {
    let t = &*TOK;
    let signal = Signal::from_payload(b"GET /resource");
    let scope = scope_context(LABEL, EPOCH);
    let mut w = TokenWallet::new(
        Holder::from_seed(b"not enrolled"),
        t.issuer.credential(0).unwrap(),
        2,
    )
    .unwrap();
    assert_eq!(
        w.spend(&t.signed.root, &scope, &signal).err(),
        Some(AnonError::NotInTree)
    );
    assert_eq!(
        w.remaining(&scope),
        2,
        "a failed spend does not consume a counter"
    );
}

#[test]
fn spend_budget_scope_epoch_and_replay() {
    let t = &*TOK;
    let pk = t.key.public();
    let holder = Holder::from_seed(b"tok-holder");
    let cred = t.issuer.credential(0).unwrap();
    let signal = Signal::from_payload(b"GET /resource");
    let scope = scope_context(LABEL, EPOCH);
    let now = Freshness {
        now_epoch: EPOCH,
        max_age: 0,
    };
    let mut store = InMemoryNullifierStore::new();
    let s0 = spend_with_seeds(
        &holder,
        &cred,
        &t.signed.root,
        (&scope, 2, 0),
        &signal,
        SEEDS,
    )
    .unwrap();
    let s0b = SpendProof::from_bytes(&s0.to_bytes().unwrap()).unwrap();
    let n0 = accept_spend(&mut store, &t.signed, &pk, &now, LABEL, 2, &signal, &s0b).unwrap();
    assert_eq!(
        accept_spend(&mut store, &t.signed, &pk, &now, LABEL, 2, &signal, &s0b),
        Err(AnonError::Replay)
    );
    let s1 = spend(&holder, &cred, &t.signed.root, &scope, 2, 1, &signal).unwrap();
    assert_ne!(
        s1.nullifier, n0,
        "each counter value is a distinct nullifier"
    );
    assert!(accept_spend(&mut store, &t.signed, &pk, &now, LABEL, 2, &signal, &s1).is_ok());
    // Counter 2 is outside the budget: the prover refuses; a verifier with k = 1 rejects counter 1.
    let over = spend(&holder, &cred, &t.signed.root, &scope, 2, 2, &signal);
    assert!(matches!(over, Err(AnonError::InvalidParameter(_))));
    assert_eq!(
        verify_spend(&t.signed, &pk, &now, LABEL, 1, &signal, &s1),
        Err(AnonError::Rejected)
    );
    // The verifier derives scope and epoch itself: another label, another clock epoch, another
    // signal all fail.
    assert_eq!(
        verify_spend(&t.signed, &pk, &now, b"other/api", 2, &signal, &s0b),
        Err(AnonError::Rejected)
    );
    let later = Freshness {
        now_epoch: EPOCH + 1,
        max_age: 5,
    };
    assert_eq!(
        verify_spend(&t.signed, &pk, &later, LABEL, 2, &signal, &s0b),
        Err(AnonError::Rejected)
    );
    let sig2 = Signal::from_payload(b"GET /other");
    assert_eq!(
        verify_spend(&t.signed, &pk, &now, LABEL, 2, &sig2, &s0b),
        Err(AnonError::Rejected)
    );
    assert_ne!(scope, scope_context(LABEL, EPOCH + 1));
}

#[test]
fn wallet_counts_and_exhausts() {
    let t = &*TOK;
    let signal = Signal::from_payload(b"req");
    let scope = scope_context(LABEL, EPOCH);
    let mut w = TokenWallet::new(
        Holder::from_seed(b"tok-holder"),
        t.issuer.credential(0).unwrap(),
        1,
    )
    .unwrap();
    assert_eq!(w.remaining(&scope), 1);
    assert!(w.spend(&t.signed.root, &scope, &signal).is_ok());
    assert_eq!(w.remaining(&scope), 0);
    let e = w.spend(&t.signed.root, &scope, &signal);
    assert!(matches!(e, Err(AnonError::InvalidParameter(_))));
    let bad = TokenIssuer::new(3, [0; 32], 0).err();
    assert_eq!(
        bad,
        Some(AnonError::InvalidParameter(
            "token budget k must be 1..=2^16"
        ))
    );
}

#[test]
fn blind_issuance_then_presentation() {
    let key = key(5);
    let id = key.public().id();
    let mut issuer = Issuer::new_blind(3, id).unwrap();
    let holder = Holder::from_seed(b"blind-holder");
    let policy = Predicates {
        slot0: Predicate::AtMost(12_000),
        slot1: Predicate::Between(100, 1_000),
    };
    let sig = Signal::from_payload(b"issuer challenge || holder channel binding");
    let attrs = [9_000, 400, 123_456, 789];
    let (req, mut cred) = request_issuance(&holder, &id, attrs, &policy, &sig).unwrap();
    let req = IssuanceRequest::from_bytes(&req.to_bytes().unwrap()).unwrap();
    // Wrong session binding, wrong policy, wrong issuer.
    let other_sig = Signal::from_payload(b"another session");
    assert_eq!(
        verify_issuance_request(&id, &policy, &other_sig, &req),
        Err(AnonError::Rejected)
    );
    let strict = Predicates {
        slot0: Predicate::AtMost(8_000),
        ..policy
    };
    assert_eq!(
        verify_issuance_request(&id, &strict, &sig, &req),
        Err(AnonError::Rejected)
    );
    assert_eq!(
        verify_issuance_request(&[3u8; 32], &policy, &sig, &req),
        Err(AnonError::Rejected)
    );
    let index = issue_blind(&mut issuer, &policy, &sig, &req).unwrap();
    assert!(
        issuer.credential(index).is_err(),
        "the issuer never learned the attributes"
    );
    cred.path = issuer.auth_path(index).unwrap();
    let signed = issuer.sign_root(&key, 1).unwrap();
    let preds = Predicates {
        slot0: Predicate::AtMost(9_500),
        slot1: Predicate::AtLeast(300),
    };
    let ctx = Context::from_label(b"verifier");
    let s = Signal::from_payload(b"msg");
    let p = present(&holder, &cred, &signed.root, &ctx, &preds, &s).unwrap();
    let p = Presentation::from_bytes(&p.to_bytes().unwrap()).unwrap();
    let r = verify_presentation(
        &signed,
        &key.public(),
        &Freshness {
            now_epoch: 1,
            max_age: 0,
        },
        Purpose::BlindCredential,
        &ctx,
        &preds,
        &s,
        &p,
    );
    assert!(r.is_ok());
    // A holder whose attributes violate the issuer policy cannot even produce a request.
    let young = request_issuance(&holder, &id, [13_000, 400, 0, 0], &policy, &sig);
    assert_eq!(young.err(), Some(AnonError::PredicateFalse));
}

#[test]
fn hiding_row_guard_refuses_short_traces() {
    use super::params::{HIDING_MARGIN, NUM_QUERIES, require_hiding_rows};
    assert!(require_hiding_rows(64).is_err());
    assert!(require_hiding_rows(NUM_QUERIES + 16 + HIDING_MARGIN - 1).is_err());
    assert!(require_hiding_rows(NUM_QUERIES + 16 + HIDING_MARGIN).is_ok());
    for depth in 1..=MAX_DEPTH {
        for h in [
            crate::air::narrow_credential_v1::credential_trace_height_v1(depth),
            crate::air::narrow_membership_v1::membership_trace_height_v1(depth),
            crate::air::rate_limited_token_baby_bear::token_trace_height(depth),
        ] {
            assert!(require_hiding_rows(h).is_ok(), "depth {depth} height {h}");
        }
    }
    assert!(
        require_hiding_rows(crate::air::issuance_request_baby_bear::issuance_trace_height())
            .is_ok()
    );
}

#[test]
fn proof_shape_and_depth_are_pinned() {
    let r = &*REG;
    let mut p = UniquenessProof::from_bytes(&r.wire).unwrap();
    p.proof.degree_bits += 1;
    let e = verify_unique(
        &r.signed,
        &r.key.public(),
        &fresh(42),
        &r.ctx,
        &r.signal,
        &p,
    );
    assert_eq!(e, Err(AnonError::Rejected));
    // A depth-0 or oversized root is refused without panicking.
    let p = UniquenessProof::from_bytes(&r.wire).unwrap();
    let id = r.key.public().id();
    for depth in [0u8, 33, 255] {
        let root = PublicRoot {
            depth,
            digest: r.signed.root.digest,
        };
        let at = verify_unique_at_root(&id, &root, &r.ctx, &r.signal, &p);
        assert!(
            matches!(at, Err(AnonError::InvalidParameter(_))),
            "depth {depth}"
        );
    }
    // The registry id is bound: the same proof under another registry id fails.
    let at = verify_unique_at_root(&[8u8; 32], &r.signed.root, &r.ctx, &r.signal, &p);
    assert_eq!(at, Err(AnonError::Rejected));
}

/// Sizes and timings for the docs: `cargo test -p lib-q-zkp --features anon --release --lib
/// anon::tests_flows::measure -- --ignored --nocapture`.
#[test]
#[ignore]
fn measure() {
    use std::time::Instant;
    let key = key(9);
    let id = key.public().id();
    let now = Freshness {
        now_epoch: 1,
        max_age: 0,
    };
    for depth in [3usize, 10, 20, 32] {
        let mut issuer = Issuer::new(depth, id).unwrap();
        let holder = Holder::from_seed(b"m");
        let idx = issuer
            .issue(&holder.commitment(&id), [9_000, 200, 0, 1])
            .unwrap();
        let signed = sign(&issuer, &key, 1);
        let cred = issuer.credential(idx).unwrap();
        let (ctx, sig) = (Context::from_label(b"c"), Signal::from_payload(b"s"));
        let preds = Predicates {
            slot0: Predicate::Equals(9_000),
            slot1: Predicate::AtLeast(100),
        };
        let t0 = Instant::now();
        let p = present(&holder, &cred, &signed.root, &ctx, &preds, &sig).unwrap();
        let prove = t0.elapsed();
        let wire = p.to_bytes().unwrap();
        let p = Presentation::from_bytes(&wire).unwrap();
        let t1 = Instant::now();
        let ok = verify_presentation(
            &signed,
            &key.public(),
            &now,
            Purpose::Credential,
            &ctx,
            &preds,
            &sig,
            &p,
        );
        let verify = t1.elapsed();
        let l = opened_count(&p.proof);
        let sb = security_bits(p.proof.degree_bits, l);
        println!(
            "MEASURED credential depth={depth} prove_ms={} verify_ms={} wire_bytes={} degree_bits={} l={l} ok={} proven_pq={:.1} conj_pq={:.1} eps_mca={:.1} eps_c={:.1} deep={:.1}",
            prove.as_millis(),
            verify.as_millis(),
            wire.len(),
            p.proof.degree_bits,
            ok.is_ok(),
            sb.overall_proven_pq,
            sb.overall_conjectured_pq,
            sb.eps_mca,
            sb.eps_c,
            sb.deep_ali
        );
    }
    let mut reg = PersonRegistry::new(20, id).unwrap();
    let holder = Holder::from_seed(b"m");
    let idx = reg.register(&holder.commitment(&id)).unwrap();
    let signed = reg.sign_root(&key, 1).unwrap();
    let path = reg.auth_path(idx).unwrap();
    let (ctx, sig) = (Context::from_label(b"c"), Signal::from_payload(b"s"));
    let t0 = Instant::now();
    let p = prove_unique(&holder, &id, &path, &signed.root, &ctx, &sig).unwrap();
    let prove = t0.elapsed();
    let t1 = Instant::now();
    verify_unique(&signed, &key.public(), &now, &ctx, &sig, &p).unwrap();
    let l = opened_count(&p.proof);
    println!(
        "MEASURED unique depth=20 prove_ms={} verify_ms={} wire_bytes={} degree_bits={} l={l}",
        prove.as_millis(),
        t1.elapsed().as_millis(),
        p.to_bytes().unwrap().len(),
        p.proof.degree_bits
    );
}

fn kat_fields() -> Vec<(&'static str, String)> {
    use digest::Digest as _;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let r = &*REG;
    let t = &*TOK;
    let holder = Holder::from_seed(b"tok-holder");
    let cred = t.issuer.credential(0).unwrap();
    let scope = scope_context(LABEL, EPOCH);
    let signal = Signal::from_payload(b"GET /resource");
    let s = spend_with_seeds(
        &holder,
        &cred,
        &t.signed.root,
        (&scope, 2, 0),
        &signal,
        SEEDS,
    )
    .unwrap();
    let sw = s.to_bytes().unwrap();
    let u = UniquenessProof::from_bytes(&r.wire).unwrap();
    vec![
        ("unique_registry_root", hex(&r.signed.root.to_bytes())),
        ("unique_ctx", hex(&r.ctx.to_bytes())),
        ("unique_signal", hex(&r.signal.to_bytes())),
        ("unique_nullifier", hex(&u.nullifier.to_bytes())),
        ("unique_wire_len", r.wire.len().to_string()),
        (
            "unique_wire_sha3_256",
            hex(&lib_q_sha3::Sha3_256::digest(&r.wire)),
        ),
        ("spend_root", hex(&t.signed.root.to_bytes())),
        ("spend_scope", hex(&scope.to_bytes())),
        ("spend_nullifier", hex(&s.nullifier.to_bytes())),
        ("spend_wire_len", sw.len().to_string()),
        (
            "spend_wire_sha3_256",
            hex(&lib_q_sha3::Sha3_256::digest(&sw)),
        ),
    ]
}

#[test]
fn known_answer_vector_unique_and_spend() {
    let kat = include_str!("../../tests/vectors/anon-v1/unique_spend_kat.txt");
    for (k, v) in kat_fields() {
        let line = kat
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k} = ")))
            .unwrap_or_else(|| panic!("missing {k}"));
        assert_eq!(line.trim(), v, "{k}");
    }
}

/// `cargo test -p lib-q-zkp --features anon --release --lib anon::tests_flows::kat_regenerate -- --ignored --nocapture`
#[test]
#[ignore]
fn kat_regenerate() {
    for (k, v) in kat_fields() {
        println!("{k} = {v}");
    }
}

#[test]
fn proofs_are_bound_to_statement_depth_and_parameter_tag() {
    use super::params::{Statement, verifier_config};
    use crate::air::narrow_membership_v1::{MembershipStatementV1, verify_membership_v1_zk};
    let r = &*REG;
    let p = UniquenessProof::from_bytes(&r.wire).unwrap();
    let st = MembershipStatementV1 {
        root: r.signed.root.digest,
        ctx: r.ctx.0,
        nullifier: p.nullifier.0,
        issuer: issuer_cells(&r.key.public().id()),
        signal: r.signal.0,
    };
    let pinned = verifier_config(Statement::Membership, 3);
    assert!(
        verify_membership_v1_zk(&pinned, 3, &p.proof, &st),
        "control: pinned config accepts"
    );
    for (stmt, depth) in [
        (Statement::Credential, 3u8),
        (Statement::Token, 3),
        (Statement::Issuance, 3),
        (Statement::Membership, 4),
        (Statement::Membership, 2),
    ] {
        let other = verifier_config(stmt, depth);
        assert!(
            !verify_membership_v1_zk(&other, 3, &p.proof, &st),
            "{stmt:?} depth {depth}"
        );
    }
}

#[test]
fn spend_mints_amortized_session_quota_across_indices_and_fails_atomically_at_capacity() {
    let t = &*TOK;
    let pk = t.key.public();
    let holder = Holder::from_seed(b"tok-holder");
    let cred = t.issuer.credential(0).unwrap();
    let signal = Signal::from_payload(b"POST /quota-mint");
    let scope = scope_context(LABEL, EPOCH);
    let now = Freshness {
        now_epoch: EPOCH,
        max_age: 0,
    };
    let mut store = InMemoryNullifierStore::new();
    // Policy: 4 requests per spend, budget_k = 2 spends -> 8 max requests/holder/epoch; cap 1 active token.
    let mut quotas = QuotaVerifier::new(LABEL, 4, 1).unwrap();
    assert_eq!(quotas.max_requests_per_holder_epoch(2), 8);
    let s0 = spend_with_seeds(
        &holder,
        &cred,
        &t.signed.root,
        (&scope, 2, 0),
        &signal,
        SEEDS,
    )
    .unwrap();
    let s1 = spend_with_seeds(
        &holder,
        &cred,
        &t.signed.root,
        (&scope, 2, 1),
        &signal,
        SEEDS,
    )
    .unwrap();
    let tok0 = accept_spend_for_quota(
        &mut store,
        &mut quotas,
        &t.signed,
        &pk,
        &now,
        2,
        &signal,
        &s0,
    )
    .unwrap();
    // Replayed spend index 0 fails with Replay and mints nothing.
    assert_eq!(
        accept_spend_for_quota(
            &mut store,
            &mut quotas,
            &t.signed,
            &pk,
            &now,
            2,
            &signal,
            &s0,
        ),
        Err(AnonError::InvalidParameter("quota store at capacity"))
    );
    // Distinct spend index 1 fails atomically while at capacity (nullifier NOT consumed!).
    assert_eq!(
        accept_spend_for_quota(
            &mut store,
            &mut quotas,
            &t.signed,
            &pk,
            &now,
            2,
            &signal,
            &s1,
        ),
        Err(AnonError::InvalidParameter("quota store at capacity"))
    );
    // Drain tok0 (4 requests), freeing the single capacity slot.
    for expected_left in [3, 2, 1, 0] {
        assert_eq!(quotas.consume(&tok0, EPOCH, 1).unwrap(), expected_left);
    }
    assert_eq!(quotas.consume(&tok0, EPOCH, 1), Err(AnonError::Replay));
    // Replayed spend index 0 now explicitly hits Replay.
    assert_eq!(
        accept_spend_for_quota(
            &mut store,
            &mut quotas,
            &t.signed,
            &pk,
            &now,
            2,
            &signal,
            &s0,
        ),
        Err(AnonError::Replay)
    );
    // Spend index 1 STILL succeeds (proving its nullifier was not burned during capacity error!).
    let tok1 = accept_spend_for_quota(
        &mut store,
        &mut quotas,
        &t.signed,
        &pk,
        &now,
        2,
        &signal,
        &s1,
    )
    .unwrap();
    for expected_left in [3, 2, 1, 0] {
        assert_eq!(quotas.consume(&tok1, EPOCH, 1).unwrap(), expected_left);
    }
    assert_eq!(quotas.consume(&tok1, EPOCH, 1), Err(AnonError::Replay));

    // Cross-epoch lagged-root regression: `accept_spend` scopes both proof verification and
    // nullifier storage to `freshness.now_epoch`, not `signed_root.epoch`.
    let mut store_lag = InMemoryNullifierStore::new();
    let mut quotas_lag = QuotaVerifier::new(LABEL, 2, 4).unwrap();
    let lag_freshness = Freshness {
        now_epoch: EPOCH + 1,
        max_age: 1,
    };
    // 1. An `EPOCH`-scoped spend (`s0`) MUST be rejected at `now_epoch = EPOCH + 1` even when
    //    `t.signed` (epoch `EPOCH`) is still within `max_age = 1`.
    assert_eq!(
        accept_spend_for_quota(
            &mut store_lag,
            &mut quotas_lag,
            &t.signed,
            &pk,
            &lag_freshness,
            2,
            &signal,
            &s0,
        ),
        Err(AnonError::Rejected)
    );
    // 2. An `(EPOCH + 1)`-scoped spend proved against the lagged `EPOCH` root consumes spend
    //    index 0 in `EPOCH + 1`, so presenting the same index against a fresh `EPOCH + 1` root
    //    is rejected as Replay (no cross-epoch budget amplification).
    let scope_next = scope_context(LABEL, EPOCH + 1);
    let s_next_lag = spend_with_seeds(
        &holder,
        &cred,
        &t.signed.root,
        (&scope_next, 2, 0),
        &signal,
        SEEDS,
    )
    .unwrap();
    let tok_lag = accept_spend_for_quota(
        &mut store_lag,
        &mut quotas_lag,
        &t.signed,
        &pk,
        &lag_freshness,
        2,
        &signal,
        &s_next_lag,
    )
    .unwrap();
    assert_eq!(tok_lag.epoch, EPOCH + 1);
    let signed_next = t
        .key
        .sign_root(Purpose::Token, EPOCH + 1, &t.signed.root)
        .unwrap();
    assert_eq!(
        accept_spend_for_quota(
            &mut store_lag,
            &mut quotas_lag,
            &signed_next,
            &pk,
            &lag_freshness,
            2,
            &signal,
            &s_next_lag,
        ),
        Err(AnonError::Replay)
    );
}
