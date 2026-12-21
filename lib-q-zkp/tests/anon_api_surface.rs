//! The v1 AIR modules must not be reachable from outside the crate: otherwise a caller could build
//! a v1 AIR and trace and prove it with its own config (own seeds, no statement tag, no hiding-row
//! guard). This file compiles against the public anon API only and checks the module declarations.

use lib_q_zkp::anon::{
    Context, Holder, Issuer, Predicate, Predicates, Purpose, Signal, accept_unique, present,
    prove_unique, verify_presentation, verify_spend, verify_unique,
};

const V1_MODULES: [&str; 7] = [
    "anon_hash_v1",
    "anon_v1_engine",
    "anon_v1_trace",
    "narrow_credential_v1",
    "narrow_membership_v1",
    "rate_limited_token_baby_bear",
    "issuance_request_baby_bear",
];

fn source(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn v1_air_modules_are_crate_private_and_not_reexported() {
    let air = source("src/air/mod.rs");
    let lib = source("src/lib.rs");
    for m in V1_MODULES {
        assert!(
            air.lines()
                .any(|l| l.trim() == format!("pub(crate) mod {m};")),
            "{m} must be declared `pub(crate) mod`"
        );
        assert!(
            !air.lines().any(|l| l.trim() == format!("pub mod {m};")),
            "{m} must not be `pub mod`"
        );
        for (name, text) in [("air/mod.rs", &air), ("lib.rs", &lib)] {
            let reexported = text
                .lines()
                .any(|l| l.trim_start().starts_with("pub use") && l.contains(m));
            assert!(!reexported, "{m} re-exported from {name}");
        }
    }
}

#[test]
fn public_api_is_enough_to_run_a_session_without_touching_a_config() {
    // Compile-time use of the public surface; the session itself is covered by the lib tests.
    let holder = Holder::from_seed(b"surface");
    let id = [7u8; 32];
    let mut issuer = Issuer::new(2, id).expect("issuer");
    let index = issuer
        .issue(&holder.commitment(&id), [1, 2, 0, 0])
        .expect("issue");
    let cred = issuer.credential(index).expect("credential");
    let ctx = Context::from_label(b"surface");
    let signal = Signal::from_payload(b"m");
    let preds = Predicates {
        slot0: Predicate::Any,
        slot1: Predicate::Any,
    };
    // A wrong-depth root is refused without proving anything.
    let mut root = issuer.root();
    root.depth = 0;
    let refused = present(&holder, &cred, &root, &ctx, &preds, &signal);
    assert!(refused.is_err());
    let _ = (
        Purpose::Credential,
        prove_unique,
        verify_unique,
        accept_unique::<lib_q_zkp::anon::InMemoryNullifierStore>,
        verify_presentation,
        verify_spend,
    );
}
