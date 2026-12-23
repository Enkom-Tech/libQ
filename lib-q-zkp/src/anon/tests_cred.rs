//! Credential, signed-root and wire tests. One seeded presentation is built once and shared.

use std::sync::LazyLock;

use digest::Digest as _;

use super::credential::{Credential, Holder, Issuer, Predicate, Predicates, Presentation};
use super::credential::{present, present_with_seeds, verify_presentation};
use super::signed_root::{Freshness, IssuerKey, IssuerPublicKey, Purpose, SignedRoot};
use super::*;

pub(crate) const DEPTH: usize = 3;
pub(crate) const SEEDS: ([u8; 32], [u8; 32]) = ([7u8; 32], [9u8; 32]);

pub(crate) struct Fixture {
    pub key: IssuerKey,
    pub pk: IssuerPublicKey,
    pub issuer: Issuer,
    pub holder: Holder,
    pub index: usize,
    pub cred: Credential,
    pub signed: SignedRoot,
    pub ctx: Context,
    pub signal: Signal,
    pub preds: Predicates,
    pub wire: Vec<u8>,
}

pub(crate) fn fresh(now: u64) -> Freshness {
    Freshness {
        now_epoch: now,
        max_age: 10,
    }
}

pub(crate) fn key(seed: u8) -> IssuerKey {
    IssuerKey::from_seed(&lib_q_ml_dsa::Zeroizing::new([seed; 32]))
}

pub(crate) fn sign(issuer: &Issuer, key: &IssuerKey, epoch: u64) -> SignedRoot {
    key.sign_root_with_randomness(Purpose::Credential, epoch, &issuer.root(), [5u8; 32])
        .expect("sign")
}

pub(crate) fn fixture() -> &'static Fixture {
    &F
}

static F: LazyLock<Fixture> = LazyLock::new(|| {
    let key = key(1);
    let pk = key.public();
    let mut issuer = Issuer::new(DEPTH, pk.id()).unwrap();
    let other = Holder::from_seed(b"someone else");
    issuer
        .issue(&other.commitment(&pk.id()), [5_000, 300, 0, 0])
        .unwrap();
    let holder = Holder::from_seed(b"alice");
    let index = issuer
        .issue(&holder.commitment(&pk.id()), [9_000, 200, 0, 77])
        .unwrap();
    let cred = issuer.credential(index).unwrap();
    let signed = sign(&issuer, &key, 100);
    let ctx = Context::from_label(b"service-A/2026");
    let signal = Signal::from_payload(b"login request #1");
    let preds = Predicates {
        slot0: Predicate::Equals(9_000),
        slot1: Predicate::AtLeast(150),
    };
    let p = present_with_seeds(&holder, &cred, &signed.root, &ctx, &preds, &signal, SEEDS)
        .expect("present");
    let wire = p.to_bytes().unwrap();
    Fixture {
        key,
        pk,
        issuer,
        holder,
        index,
        cred,
        signed,
        ctx,
        signal,
        preds,
        wire,
    }
});

fn check(f: &Fixture, wire: &[u8]) -> Result<Nullifier> {
    let p = Presentation::from_bytes(wire)?;
    verify_presentation(
        &f.signed,
        &f.pk,
        &fresh(105),
        Purpose::Credential,
        &f.ctx,
        &f.preds,
        &f.signal,
        &p,
    )
}

#[test]
fn presentation_round_trips_and_discloses_only_the_nullifier() {
    let f = fixture();
    let n = check(f, &f.wire).expect("verifies");
    let p = Presentation::from_bytes(&f.wire).unwrap();
    assert_eq!(n, p.nullifier);
    assert_eq!(p.to_bytes().unwrap(), f.wire, "canonical re-encoding");
    let id = f.pk.id();
    assert!(f.holder.owns(&id, &f.holder.commitment(&id)));
    assert!(
        !f.holder
            .owns(&id, &Holder::from_seed(b"bob").commitment(&id))
    );
    assert!(
        !f.holder.owns(&[1u8; 32], &f.holder.commitment(&id)),
        "commitments are issuer-bound"
    );
}

#[test]
fn wrong_root_ctx_signal_and_predicates_are_rejected() {
    let f = fixture();
    let p = Presentation::from_bytes(&f.wire).unwrap();
    let v = |signed: &SignedRoot, ctx: &Context, preds: &Predicates, sig: &Signal| {
        verify_presentation(
            signed,
            &f.pk,
            &fresh(105),
            Purpose::Credential,
            ctx,
            preds,
            sig,
            &p,
        )
    };
    // A root the issuer signed, but of a different tree.
    let mut other = Issuer::new(DEPTH, f.pk.id()).unwrap();
    other
        .issue(&f.holder.commitment(&f.pk.id()), [9_000, 200, 0, 77])
        .unwrap();
    let wrong_root = sign(&other, &f.key, 100);
    assert_eq!(
        v(&wrong_root, &f.ctx, &f.preds, &f.signal),
        Err(AnonError::Rejected)
    );
    assert_eq!(
        v(
            &f.signed,
            &Context::from_label(b"service-B"),
            &f.preds,
            &f.signal
        ),
        Err(AnonError::Rejected)
    );
    // R2: the signal is bound; a different payload fails.
    assert_eq!(
        v(
            &f.signed,
            &f.ctx,
            &f.preds,
            &Signal::from_payload(b"login request #2")
        ),
        Err(AnonError::Rejected)
    );
    // Tampered disclosure: the proof disclosed attribute 9000; claiming 9001 fails, and so does a
    // predicate that was never proven.
    for preds in [
        Predicates {
            slot0: Predicate::Equals(9_001),
            ..f.preds
        },
        Predicates {
            slot1: Predicate::AtLeast(151),
            ..f.preds
        },
        Predicates::ANY,
    ] {
        assert_eq!(
            v(&f.signed, &f.ctx, &preds, &f.signal),
            Err(AnonError::Rejected)
        );
    }
    // Out-of-range public bound is refused before the verifier runs.
    let huge = Predicates {
        slot0: Predicate::AtLeast(1 << 29),
        ..f.preds
    };
    assert!(matches!(
        v(&f.signed, &f.ctx, &huge, &f.signal),
        Err(AnonError::InvalidParameter(_))
    ));
}

#[test]
fn wrong_nullifier_is_rejected() {
    let f = fixture();
    let mut p = Presentation::from_bytes(&f.wire).unwrap();
    p.nullifier.0[0] += Cell::new(1);
    let r = verify_presentation(
        &f.signed,
        &f.pk,
        &fresh(105),
        Purpose::Credential,
        &f.ctx,
        &f.preds,
        &f.signal,
        &p,
    );
    assert_eq!(r, Err(AnonError::Rejected));
}

#[test]
fn false_predicates_and_oversized_attributes_cannot_be_proven_or_issued() {
    let f = fixture();
    let no = Predicates {
        slot0: Predicate::Equals(9_001),
        slot1: Predicate::Any,
    };
    let r = present(&f.holder, &f.cred, &f.signed.root, &f.ctx, &no, &f.signal);
    assert_eq!(r.err(), Some(AnonError::PredicateFalse));
    let mut issuer = Issuer::new(2, [0u8; 32]).unwrap();
    let c = f.holder.commitment(&[0u8; 32]);
    assert!(matches!(
        issuer.issue(&c, [1 << 29, 1, 0, 0]),
        Err(AnonError::InvalidParameter(_))
    ));
    assert!(matches!(
        issuer.issue(&c, [1, 1 << 29, 0, 0]),
        Err(AnonError::InvalidParameter(_))
    ));
    assert!(matches!(
        issuer.issue(&c, [1, 1, 0, u32::MAX]),
        Err(AnonError::InvalidParameter(_))
    ));
    assert!(issuer.is_empty());
}

#[test]
fn proof_bit_flips_never_verify() {
    let f = fixture();
    let n = f.wire.len();
    // Header bytes, nullifier bytes, and positions spread over the proof body.
    let mut positions: Vec<usize> = vec![0, 11, 12, 13, 40, 48, 49, 52, 53];
    positions.extend((0..16).map(|i| wire::HEADER_BYTES + i * (n - wire::HEADER_BYTES) / 16 + 3));
    for pos in positions {
        let mut bad = f.wire.clone();
        bad[pos] ^= 0x01;
        assert!(check(f, &bad).is_err(), "flip at byte {pos} accepted");
    }
}

#[test]
fn truncated_extended_and_cross_kind_wire_is_rejected() {
    let f = fixture();
    for cut in [
        0usize,
        5,
        20,
        wire::HEADER_BYTES - 1,
        wire::HEADER_BYTES,
        f.wire.len() - 1,
    ] {
        assert!(
            matches!(check(f, &f.wire[..cut]), Err(AnonError::Wire(_))),
            "cut {cut}"
        );
    }
    let mut extended = f.wire.clone();
    extended.push(0);
    assert!(matches!(check(f, &extended), Err(AnonError::Wire(_))));
    // Declared length consistent with the extension still fails: trailing bytes after the proof.
    let mut declared = f.wire.clone();
    declared.push(0);
    let len = u32::try_from(declared.len() - wire::HEADER_BYTES).unwrap();
    declared[wire::HEADER_BYTES - 4..wire::HEADER_BYTES].copy_from_slice(&len.to_le_bytes());
    assert!(matches!(check(f, &declared), Err(AnonError::Wire(_))));
    // A presentation is not a uniqueness proof, and a wrong tag is refused.
    assert!(matches!(
        UniquenessProof::from_bytes(&f.wire),
        Err(AnonError::Wire("wrong statement kind"))
    ));
    let mut tag = f.wire.clone();
    tag[3] ^= 0x20;
    assert!(matches!(
        check(f, &tag),
        Err(AnonError::Wire("bad version tag"))
    ));
    // Non-canonical nullifier limb.
    let mut nc = f.wire.clone();
    nc[13..17].copy_from_slice(&0x7800_0001u32.to_le_bytes());
    assert!(matches!(
        check(f, &nc),
        Err(AnonError::Wire("non-canonical field element"))
    ));
}

#[test]
fn signed_root_negatives() {
    let f = fixture();
    let p = Presentation::from_bytes(&f.wire).unwrap();
    let v = |s: &SignedRoot, pk: &IssuerPublicKey, now: u64| {
        verify_presentation(
            s,
            pk,
            &fresh(now),
            Purpose::Credential,
            &f.ctx,
            &f.preds,
            &f.signal,
            &p,
        )
    };
    assert!(v(&f.signed, &f.pk, 105).is_ok());
    assert!(v(&f.signed, &f.pk, 110).is_ok(), "age == max_age is fresh");
    assert_eq!(v(&f.signed, &f.pk, 111), Err(AnonError::Rejected), "stale");
    assert_eq!(
        v(&f.signed, &f.pk, 99),
        Err(AnonError::Rejected),
        "from the future"
    );
    let mut bad_sig = f.signed.clone();
    bad_sig.signature[100] ^= 1;
    assert_eq!(v(&bad_sig, &f.pk, 105), Err(AnonError::Rejected));
    let wrong_pk = key(2).public();
    assert_eq!(v(&f.signed, &wrong_pk, 105), Err(AnonError::Rejected));
    let mut relabelled = f.signed.clone();
    relabelled.issuer_id = wrong_pk.id();
    assert_eq!(v(&relabelled, &wrong_pk, 105), Err(AnonError::Rejected));
    let mut epoch = f.signed.clone();
    epoch.epoch = 104; // signature covers epoch 100
    assert_eq!(v(&epoch, &f.pk, 105), Err(AnonError::Rejected));
    let mut other = Issuer::new(DEPTH, f.pk.id()).unwrap();
    other
        .issue(&f.holder.commitment(&f.pk.id()), [1, 1, 0, 1])
        .unwrap();
    let mut swapped = f.signed.clone();
    swapped.root = other.root(); // root from another publication under this epoch's signature
    assert_eq!(v(&swapped, &f.pk, 105), Err(AnonError::Rejected));
    // Codec.
    let bytes = f.signed.to_bytes();
    assert_eq!(SignedRoot::from_bytes(&bytes).unwrap(), f.signed);
    assert!(SignedRoot::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert_eq!(IssuerPublicKey::from_bytes(&f.pk.to_bytes()).unwrap(), f.pk);
}

#[test]
fn revoked_leaf_fails_after_the_root_changes() {
    let f = fixture();
    let mut issuer = f.issuer.clone();
    let new_root = issuer.revoke(f.index).unwrap();
    assert_ne!(new_root, f.signed.root);
    let signed2 = sign(&issuer, &f.key, 101);
    let p = Presentation::from_bytes(&f.wire).unwrap();
    // The old presentation no longer verifies against the new root.
    let r = verify_presentation(
        &signed2,
        &f.pk,
        &fresh(105),
        Purpose::Credential,
        &f.ctx,
        &f.preds,
        &f.signal,
        &p,
    );
    assert_eq!(r, Err(AnonError::Rejected));
    // And the holder cannot build a new one: its leaf is gone.
    assert!(issuer.credential(f.index).is_err());
    let stale = present(
        &f.holder,
        &f.cred,
        &signed2.root,
        &f.ctx,
        &f.preds,
        &f.signal,
    );
    assert_eq!(stale.err(), Some(AnonError::NotInTree));
    // Others keep working: their path against the new root reaches it.
    let other = issuer.credential(0).unwrap();
    let other_holder = Holder::from_seed(b"someone else");
    let leaf = crate::air::anon_hash_v1::leaf_v1(
        &other_holder.commitment(&f.pk.id()),
        &other.attrs.map(Cell::new),
    );
    assert!(other.path.reaches(&leaf, &new_root));
    assert!(!f.cred.path.reaches(&leaf, &new_root));
}

#[test]
fn presentations_under_different_contexts_share_only_the_root() {
    let f = fixture();
    let ctx2 = Context::from_label(b"service-B/2026");
    let p2 = present(
        &f.holder,
        &f.cred,
        &f.signed.root,
        &ctx2,
        &f.preds,
        &f.signal,
    )
    .unwrap();
    let p1 = Presentation::from_bytes(&f.wire).unwrap();
    assert_ne!(p1.nullifier, p2.nullifier);
    assert_ne!(p1.proof.commitments.trace, p2.proof.commitments.trace);
    assert_ne!(
        p1.proof.commitments.quotient_chunks,
        p2.proof.commitments.quotient_chunks
    );
    // Nothing on the wire except the version header repeats: nullifier and proof differ entirely.
    let w2 = p2.to_bytes().unwrap();
    let (a, b) = (&f.wire[13..], &w2[13..]);
    assert!(
        a.iter().zip(b).filter(|(x, y)| x == y).count() < a.len() / 50,
        "unexpected overlap"
    );
    let r = verify_presentation(
        &f.signed,
        &f.pk,
        &fresh(105),
        Purpose::Credential,
        &ctx2,
        &f.preds,
        &f.signal,
        &p2,
    );
    assert!(r.is_ok());
    // Same holder, same ctx, fresh randomness: same nullifier (so reuse is detectable), new proof.
    let again = present(
        &f.holder,
        &f.cred,
        &f.signed.root,
        &f.ctx,
        &f.preds,
        &f.signal,
    )
    .unwrap();
    assert_eq!(again.nullifier, p1.nullifier);
    assert_ne!(again.to_bytes().unwrap(), f.wire);
}

#[test]
fn same_context_under_two_issuers_gives_unlinkable_nullifiers() {
    let f = fixture();
    let key_b = key(6);
    let mut b = Issuer::new(DEPTH, key_b.public().id()).unwrap();
    let idx = b
        .issue(
            &f.holder.commitment(&key_b.public().id()),
            [9_000, 200, 0, 77],
        )
        .unwrap();
    assert_ne!(
        f.holder.commitment(&f.pk.id()),
        f.holder.commitment(&key_b.public().id()),
        "C is issuer-bound"
    );
    let signed_b = sign(&b, &key_b, 100);
    let cred_b = b.credential(idx).unwrap();
    let p = present(
        &f.holder,
        &cred_b,
        &signed_b.root,
        &f.ctx,
        &f.preds,
        &f.signal,
    )
    .unwrap();
    let p1 = Presentation::from_bytes(&f.wire).unwrap();
    assert_ne!(p.nullifier, p1.nullifier);
    let ok = verify_presentation(
        &signed_b,
        &key_b.public(),
        &fresh(105),
        Purpose::Credential,
        &f.ctx,
        &f.preds,
        &f.signal,
        &p,
    );
    assert!(ok.is_ok());
    // A leaf of issuer B presented as issuer A: the issuer binding fails.
    let cross = verify_presentation(
        &f.signed,
        &f.pk,
        &fresh(105),
        Purpose::Credential,
        &f.ctx,
        &f.preds,
        &f.signal,
        &p,
    );
    assert_eq!(cross, Err(AnonError::Rejected));
}

#[test]
fn proofs_are_deterministic_for_fixed_seeds() {
    let f = fixture();
    let p = present_with_seeds(
        &f.holder,
        &f.cred,
        &f.signed.root,
        &f.ctx,
        &f.preds,
        &f.signal,
        SEEDS,
    )
    .unwrap();
    assert_eq!(p.to_bytes().unwrap(), f.wire);
}

#[test]
fn known_answer_vector() {
    let f = fixture();
    let kat = include_str!("../../tests/vectors/anon-v1/presentation_kat.txt");
    let get = |k: &str| {
        kat.lines()
            .find_map(|l| l.strip_prefix(&format!("{k} = ")))
            .unwrap_or_else(|| panic!("missing {k}"))
            .trim()
            .to_string()
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let p = Presentation::from_bytes(&f.wire).unwrap();
    assert_eq!(get("nullifier"), hex(&p.nullifier.to_bytes()));
    assert_eq!(get("root"), hex(&f.signed.root.to_bytes()));
    assert_eq!(
        get("signed_root_sha3_256"),
        hex(&lib_q_sha3::Sha3_256::digest(f.signed.to_bytes()))
    );
    assert_eq!(get("wire_len"), f.wire.len().to_string());
    assert_eq!(
        get("wire_sha3_256"),
        hex(&lib_q_sha3::Sha3_256::digest(&f.wire))
    );
    assert_eq!(get("ctx"), hex(&f.ctx.to_bytes()));
    assert_eq!(get("signal"), hex(&f.signal.to_bytes()));
    assert_eq!(get("issuer_id"), hex(&f.pk.id()));
}

/// Regenerates the KAT body: `cargo test -p lib-q-zkp --features anon --release --lib
/// anon::tests_cred::kat_regenerate -- --ignored --nocapture`.
#[test]
#[ignore]
fn kat_regenerate() {
    let f = fixture();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let p = Presentation::from_bytes(&f.wire).unwrap();
    println!("nullifier = {}", hex(&p.nullifier.to_bytes()));
    println!("root = {}", hex(&f.signed.root.to_bytes()));
    println!(
        "signed_root_sha3_256 = {}",
        hex(&lib_q_sha3::Sha3_256::digest(f.signed.to_bytes()))
    );
    println!("wire_len = {}", f.wire.len());
    println!(
        "wire_sha3_256 = {}",
        hex(&lib_q_sha3::Sha3_256::digest(&f.wire))
    );
    println!("ctx = {}", hex(&f.ctx.to_bytes()));
    println!("signal = {}", hex(&f.signal.to_bytes()));
    println!("issuer_id = {}", hex(&f.pk.id()));
}

#[test]
fn v0_wire_tag_is_refused() {
    let f = fixture();
    let mut legacy = f.wire.clone();
    legacy[..12].copy_from_slice(b"libq.anon.v0");
    assert_eq!(
        Presentation::from_bytes(&legacy).err(),
        Some(AnonError::Wire("bad version tag"))
    );
    assert!(
        f.wire.len() <= 1_048_576,
        "depth-3 presentation proof must stay within GIP AnonProofV1 1 MiB cap"
    );
}
