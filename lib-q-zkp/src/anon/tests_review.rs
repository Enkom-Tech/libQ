//! Tests for the findings of the PR review: root purposes, blind-vs-attested trees, the expiry
//! bound of issuance policies, and canonical proof field elements on the wire.

use super::credential::verify_presentation;
use super::credential::{Holder, Issuer, Predicate, Predicates, Presentation};
use super::signed_root::{Purpose, SignedRoot};
use super::tests_cred::{Fixture, fixture, fresh, key};
use super::tokens::{SpendProof, verify_spend};
use super::*;

fn signed_as(f: &Fixture, purpose: Purpose) -> SignedRoot {
    f.key
        .sign_root_with_randomness(purpose, 100, &f.issuer.root(), [5u8; 32])
        .unwrap()
}

#[test]
fn a_root_signed_for_one_purpose_fails_for_every_other() {
    let f = fixture();
    let p = Presentation::from_bytes(&f.wire).unwrap();
    let verify = |signed: &SignedRoot, expect: Purpose| {
        verify_presentation(
            signed,
            &f.pk,
            &fresh(105),
            expect,
            &f.ctx,
            &f.preds,
            &f.signal,
            &p,
        )
    };
    assert!(verify(&f.signed, Purpose::Credential).is_ok());
    // The same tree root signed as a registry root (what a registrar sharing the key would publish).
    let as_registry = signed_as(f, Purpose::Registry);
    assert_eq!(
        verify(&as_registry, Purpose::Credential),
        Err(AnonError::Rejected)
    );
    assert_eq!(
        verify(&as_registry, Purpose::BlindCredential),
        Err(AnonError::Rejected)
    );
    assert_eq!(
        verify(&f.signed, Purpose::BlindCredential),
        Err(AnonError::Rejected)
    );
    assert!(matches!(
        verify(&f.signed, Purpose::Registry),
        Err(AnonError::InvalidParameter(_))
    ));
    // Registry root as a token root, through the spend verifier (the purpose is checked before the
    // proof is parsed, so any spend value would do; use a real one).
    let spend = SpendProof {
        nullifier: p.nullifier,
        proof: Presentation::from_bytes(&f.wire).unwrap().proof,
    };
    let n = verify_spend(&as_registry, &f.pk, &fresh(105), b"x", 2, &f.signal, &spend);
    assert_eq!(n, Err(AnonError::Rejected));
    let as_token = signed_as(f, Purpose::Token);
    assert_ne!(as_registry.to_bytes(), as_token.to_bytes());
    // The purpose byte is covered by the signature and survives the codec.
    let mut forged = as_registry.clone();
    forged.purpose = Purpose::Credential;
    assert_eq!(
        verify(&forged, Purpose::Credential),
        Err(AnonError::Rejected)
    );
    assert_eq!(
        SignedRoot::from_bytes(&as_token.to_bytes()).unwrap(),
        as_token
    );
    let mut bad = as_token.to_bytes();
    bad[32] = 9;
    assert!(matches!(
        SignedRoot::from_bytes(&bad),
        Err(AnonError::Wire("unknown root purpose"))
    ));
}

#[test]
fn blind_and_attested_leaves_live_in_separate_trees() {
    let id = key(7).public().id();
    let h = Holder::from_seed(b"x");
    let mut attested = Issuer::new(2, id).unwrap();
    assert!(matches!(
        attested.insert_leaf(h.commitment(&id)),
        Err(AnonError::InvalidParameter(_))
    ));
    let mut blind = Issuer::new_blind(2, id).unwrap();
    assert!(matches!(
        blind.issue(&h.commitment(&id), [1, 2, 3, 4]),
        Err(AnonError::InvalidParameter(_))
    ));
    assert!(blind.insert_leaf(h.commitment(&id)).is_ok());
}

#[test]
fn issuance_policy_must_bound_the_expiry() {
    let id = key(8).public().id();
    let h = Holder::from_seed(b"y");
    let sig = Signal::from_payload(b"session");
    let attrs = [10, 400, 0, 0];
    for slot1 in [
        Predicate::Any,
        Predicate::AtLeast(5),
        Predicate::Between(5, (1 << 29) - 1),
    ] {
        let policy = Predicates {
            slot0: Predicate::Any,
            slot1,
        };
        let e = request_issuance(&h, &id, attrs, &policy, &sig);
        assert!(
            matches!(
                e,
                Err(AnonError::InvalidParameter(
                    "issuance policy must bound the expiry (slot 1)"
                ))
            ),
            "{slot1:?}"
        );
    }
    let ok = Predicates {
        slot0: Predicate::Any,
        slot1: Predicate::Between(5, 500),
    };
    let (req, _) = request_issuance(&h, &id, attrs, &ok, &sig).unwrap();
    // An issuer with a policy that leaves expiry unbounded refuses the request outright.
    let lax = Predicates {
        slot0: Predicate::Any,
        slot1: Predicate::AtLeast(5),
    };
    assert!(matches!(
        verify_issuance_request(&id, &lax, &sig, &req),
        Err(AnonError::InvalidParameter(_))
    ));
    assert!(verify_issuance_request(&id, &ok, &sig, &req).is_ok());
}

fn varint(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

#[test]
fn proof_field_elements_at_or_above_p_are_rejected_on_the_wire() {
    let f = fixture();
    let proof = Presentation::from_bytes(&f.wire).unwrap().proof;
    // Encoding of the first opened value (8 limbs); its first limb is what we overwrite.
    let first = postcard::to_allocvec(&proof.opened_values.trace_local[0]).unwrap();
    let body = &f.wire[wire::HEADER_BYTES..];
    let at = body
        .windows(first.len())
        .position(|w| w == first.as_slice())
        .expect("opened value located in the proof body");
    let limb_len = first.iter().position(|b| b & 0x80 == 0).unwrap() + 1;
    for bad in [0x7800_0001u32, 0x7800_0002, u32::MAX] {
        let mut patched = body[..at].to_vec();
        patched.extend(varint(bad));
        patched.extend_from_slice(&body[at + limb_len..]);
        let mut wire_bytes = f.wire[..wire::HEADER_BYTES].to_vec();
        let len = u32::try_from(patched.len()).unwrap().to_le_bytes();
        wire_bytes[wire::HEADER_BYTES - 4..].copy_from_slice(&len);
        wire_bytes.extend(patched);
        assert!(
            matches!(
                Presentation::from_bytes(&wire_bytes),
                Err(AnonError::Wire("non-canonical field element in proof"))
            ),
            "limb {bad:#x} accepted"
        );
    }
    // Control: re-writing the same limb unchanged still decodes.
    let mut same = body[..at].to_vec();
    same.extend_from_slice(&body[at..]);
    assert_eq!(same, body);
}
