//! Every public `anon` prover's proof is bound to every public input it is verified against.

use lib_q_stark_field_testing::assert_rejects_changed_public_inputs;

use super::credential::{
    Holder, Issuer, Predicate, Predicates, Presentation, present, verify_presentation_at_root,
};
use super::issuance::{IssuanceRequest, request_issuance, verify_issuance_request};
use super::personhood::{PersonRegistry, UniquenessProof, prove_unique, verify_unique_at_root};
use super::tokens::{SpendProof, TokenIssuer, scope_context, spend, verify_spend_at_root};
use super::*;

const DEPTH: usize = 3;
const ID: [u8; 32] = [3u8; 32];

type Label = (&'static str, usize);

/// What a verifier supplies besides the proof bytes, plus the nullifier the prover claims.
#[derive(Clone)]
struct Public {
    issuer_id: [u8; 32],
    root: PublicRoot,
    context: Context,
    signal: Signal,
    nullifier: Nullifier,
}

/// `honest` with element `i` of one field changed, for every `i` below `len`.
fn each<'a, T: Clone>(
    honest: &'a T,
    field: &'static str,
    len: usize,
    change: impl Fn(&mut T, usize) + 'a,
) -> impl Iterator<Item = (Label, T)> + 'a {
    (0..len).map(move |i| {
        let mut changed = honest.clone();
        change(&mut changed, i);
        ((field, i), changed)
    })
}

fn changes(honest: &Public) -> Vec<(Label, Public)> {
    each(honest, "issuer", ID.len(), |p, i| p.issuer_id[i] ^= 1)
        .chain(each(honest, "root depth", 1, |p, _| p.root.depth += 1))
        .chain(each(honest, "root", honest.root.digest.len(), |p, i| {
            p.root.digest[i] += Cell::new(1)
        }))
        .chain(each(honest, "context", honest.context.0.len(), |p, i| {
            p.context.0[i] += Cell::new(1)
        }))
        .chain(each(honest, "signal", honest.signal.0.len(), |p, i| {
            p.signal.0[i] += Cell::new(1)
        }))
        .chain(each(
            honest,
            "nullifier",
            honest.nullifier.0.len(),
            |p, i| p.nullifier.0[i] += Cell::new(1),
        ))
        .collect()
}

fn holder() -> Holder {
    Holder::from_seed(b"public-inputs")
}

fn signal() -> Signal {
    Signal::from_payload(b"payload")
}

#[test]
fn uniqueness_proof_rejects_changed_public_inputs() {
    let holder = holder();
    let mut registry = PersonRegistry::new(DEPTH, ID).unwrap();
    let index = registry.register(&holder.commitment(&ID)).unwrap();
    let root = registry.root();
    let context = Context::from_label(b"election");
    let path = registry.auth_path(index).unwrap();
    let proof = prove_unique(&holder, &ID, &path, &root, &context, &signal()).expect("prove");
    let wire = proof.to_bytes().unwrap();
    let honest = Public {
        issuer_id: ID,
        root,
        context,
        signal: signal(),
        nullifier: proof.nullifier,
    };
    assert_rejects_changed_public_inputs(&honest, changes(&honest), |p| {
        let mut proof = UniquenessProof::from_bytes(&wire).unwrap();
        proof.nullifier = p.nullifier;
        verify_unique_at_root(&p.issuer_id, &p.root, &p.context, &p.signal, &proof).is_ok()
    });
}

#[test]
fn presentation_rejects_changed_public_inputs() {
    let holder = holder();
    let mut issuer = Issuer::new(DEPTH, ID).unwrap();
    let index = issuer
        .issue(&holder.commitment(&ID), [9_000, 400, 1, 2])
        .unwrap();
    let credential = issuer.credential(index).unwrap();
    let root = issuer.root();
    let context = Context::from_label(b"service");
    let predicates = Predicates {
        slot0: Predicate::Between(8_000, 10_000),
        slot1: Predicate::Any,
    };
    let proof = present(
        &holder,
        &credential,
        &root,
        &context,
        &predicates,
        &signal(),
    )
    .expect("present");
    let wire = proof.to_bytes().unwrap();
    let public = Public {
        issuer_id: ID,
        root,
        context,
        signal: signal(),
        nullifier: proof.nullifier,
    };
    let honest = (public.clone(), predicates);
    // Each changed predicate still holds for the attributes: only the binding can refuse it.
    let other_predicates = [
        Predicates {
            slot0: Predicate::Between(8_001, 10_000),
            ..predicates
        },
        Predicates {
            slot0: Predicate::Between(8_000, 10_001),
            ..predicates
        },
        Predicates {
            slot1: Predicate::AtLeast(1),
            ..predicates
        },
    ];
    let changed = changes(&public)
        .into_iter()
        .map(|(label, p)| (label, (p, predicates)))
        .chain(
            other_predicates
                .into_iter()
                .enumerate()
                .map(|(i, other)| (("predicate", i), (public.clone(), other))),
        );
    assert_rejects_changed_public_inputs(&honest, changed, |(p, predicates)| {
        let mut proof = Presentation::from_bytes(&wire).unwrap();
        proof.nullifier = p.nullifier;
        verify_presentation_at_root(
            &p.issuer_id,
            &p.root,
            &p.context,
            predicates,
            &p.signal,
            &proof,
        )
        .is_ok()
    });
}

#[test]
fn spend_rejects_changed_public_inputs() {
    let holder = holder();
    let budget = 4;
    let mut issuer = TokenIssuer::new(DEPTH, ID, budget).unwrap();
    let index = issuer.enroll(&holder.commitment(&ID), 100).unwrap();
    let credential = issuer.credential(index).unwrap();
    let root = issuer.root();
    let context = scope_context(b"public-inputs", 50);
    let proof = spend(&holder, &credential, &root, &context, budget, 1, &signal()).expect("spend");
    let wire = proof.to_bytes().unwrap();
    let public = Public {
        issuer_id: ID,
        root,
        context,
        signal: signal(),
        nullifier: proof.nullifier,
    };
    let honest = (public.clone(), budget);
    let changed = changes(&public)
        .into_iter()
        .map(|(label, p)| (label, (p, budget)))
        .chain([3, 5].map(|k| (("budget", k as usize), (public.clone(), k))));
    assert_rejects_changed_public_inputs(&honest, changed, |(p, k)| {
        let mut proof = SpendProof::from_bytes(&wire).unwrap();
        proof.nullifier = p.nullifier;
        verify_spend_at_root(&p.issuer_id, &p.root, &p.context, *k, &p.signal, &proof).is_ok()
    });
}

#[test]
fn issuance_request_rejects_changed_public_inputs() {
    #[derive(Clone)]
    struct Request {
        issuer_id: [u8; 32],
        policy: Predicates,
        signal: Signal,
        leaf: Digest,
    }

    let policy = Predicates {
        slot0: Predicate::AtMost(12_000),
        slot1: Predicate::Between(100, 1_000),
    };
    let (request, _) =
        request_issuance(&holder(), &ID, [9_000, 400, 1, 2], &policy, &signal()).expect("request");
    let wire = request.to_bytes().unwrap();
    let honest = Request {
        issuer_id: ID,
        policy,
        signal: signal(),
        leaf: request.leaf,
    };
    let policies = [
        Predicates {
            slot0: Predicate::AtMost(12_001),
            ..policy
        },
        Predicates {
            slot1: Predicate::Between(101, 1_000),
            ..policy
        },
        Predicates {
            slot1: Predicate::Between(100, 1_001),
            ..policy
        },
    ];
    let changed: Vec<_> = each(&honest, "issuer", ID.len(), |r, i| r.issuer_id[i] ^= 1)
        .chain(each(&honest, "policy", policies.len(), |r, i| {
            r.policy = policies[i]
        }))
        .chain(each(&honest, "signal", honest.signal.0.len(), |r, i| {
            r.signal.0[i] += Cell::new(1)
        }))
        .chain(each(&honest, "leaf", honest.leaf.len(), |r, i| {
            r.leaf[i] += Cell::new(1)
        }))
        .collect();
    assert_rejects_changed_public_inputs(&honest, changed, |r| {
        let mut request = IssuanceRequest::from_bytes(&wire).unwrap();
        request.leaf = r.leaf;
        verify_issuance_request(&r.issuer_id, &r.policy, &r.signal, &request).is_ok()
    });
}
