//! Seal/open latency budgets for HPKE message sizes. They live here, not in the
//! correctness suite, because a wall-clock bound fails on a loaded test runner.
use std::hint::black_box;
use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use lib_q_core::{Algorithm, KemContext, KemPublicKey, KemSecretKey};
use lib_q_hpke::HpkeContext;
use lib_q_kem::LibQKemProvider;

const MAX_OPERATION_SECONDS: f64 = 0.1;

fn measure(iterations: u64, enforce_budget: bool, mut operation: impl FnMut()) -> Duration {
    let start = Instant::now();
    for _ in 0..iterations {
        operation();
    }
    let elapsed = start.elapsed();
    if enforce_budget {
        let seconds_per_operation = elapsed.as_secs_f64() / iterations as f64;
        assert!(
            seconds_per_operation <= MAX_OPERATION_SECONDS,
            "HPKE sample mean {seconds_per_operation:.6}s exceeds the 100 ms operation budget"
        );
    }
    elapsed
}

fn performance_security(c: &mut Criterion) {
    // Cargo also invokes Criterion targets from `cargo test --all-targets`.
    // Only real benchmark runs enforce budgets, never Criterion's test mode.
    let enforce_budget = std::env::args().any(|arg| arg == "--bench")
        && !std::env::args().any(|arg| arg == "--test");
    let mut kem = KemContext::with_provider(Box::new(LibQKemProvider::new().unwrap()));
    let keypair = kem.generate_keypair(Algorithm::MlKem512, None).unwrap();
    let pk = KemPublicKey::new(keypair.public_key().as_bytes().to_vec());
    let sk = KemSecretKey::new(keypair.secret_key().as_bytes().to_vec());
    let mut hpke = HpkeContext::with_provider(Box::new(LibQKemProvider::new().unwrap()));
    let info = b"performance test";
    let aad = b"additional data";
    let mut group = c.benchmark_group("hpke_message_sizes");

    for size in [16, 64, 256, 1024, 4096, 16384] {
        let message = vec![0u8; size];
        group.bench_function(BenchmarkId::new("seal", size), |b| {
            b.iter_custom(|iterations| {
                measure(iterations, enforce_budget, || {
                    black_box(hpke.seal(&pk, info, aad, black_box(&message)).unwrap());
                })
            });
        });

        let (enc, ciphertext) = hpke.seal(&pk, info, aad, &message).unwrap();
        assert_eq!(
            hpke.open(&enc, &sk, info, aad, &ciphertext).unwrap(),
            message
        );
        group.bench_function(BenchmarkId::new("open", size), |b| {
            b.iter_custom(|iterations| {
                measure(iterations, enforce_budget, || {
                    black_box(
                        hpke.open(&enc, &sk, info, aad, black_box(&ciphertext))
                            .unwrap(),
                    );
                })
            });
        });
    }
    group.finish();
}

criterion_group!(benches, performance_security);
criterion_main!(benches);
