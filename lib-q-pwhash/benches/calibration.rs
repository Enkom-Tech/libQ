//! Calibration bench: one TSMH-1 derivation at each device-class preset.
//!
//! Run it ON the target device (`cargo bench -p lib-q-pwhash --bench calibration`) and compare the
//! median against the latency budget in the ADR. A preset is retuned by changing
//! `DeviceClass::params`, which changes no stored record: old records keep their own header and
//! are re-derived upward on the next unlock (`Header::needs_rehash`).

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use lib_q_pwhash::{DeviceClass, derive};

fn calibration(c: &mut Criterion) {
    let mut group = c.benchmark_group("tsmh1-device-class");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(20));
    for class in [
        DeviceClass::Server,
        DeviceClass::Phone,
        DeviceClass::Desktop,
    ] {
        let p = class.params();
        let name = format!("{class:?} m={}KiB t={} p={}", p.m_kib(), p.t(), p.p());
        group.bench_function(name, |b| {
            let mut out = [0u8; 32];
            b.iter(|| {
                derive(
                    black_box(&p),
                    black_box(b"correct horse battery staple"),
                    black_box(&[0x5A; 16]),
                    b"bench",
                    &mut out,
                )
                .expect("preset is valid");
                black_box(out)
            })
        });
    }
    group.finish();
}

criterion_group!(benches, calibration);
criterion_main!(benches);
