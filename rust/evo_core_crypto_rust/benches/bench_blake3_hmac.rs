//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
//! Benchmark tests for BLAKE3 HMAC implementation.
//==================================================================================================
use evo_core_crypto_rust::{UCryptoBlake3Hmac, UCryptoRandom};
use criterion::{criterion_group, criterion_main, Criterion};
//==================================================================================================
fn bench_hmac_compute(c: &mut Criterion) {
    let key = UCryptoRandom::do_generate();
    let data = b"benchmark message for HMAC computation";

    c.bench_function("bench_blake3_hmac_compute", |b| {
        b.iter(|| {
            let _hmac = UCryptoBlake3Hmac::do_compute(&key, data);
        })
    });
}

fn bench_hmac_verify(c: &mut Criterion) {
    let key = UCryptoRandom::do_generate();
    let data = b"benchmark message for HMAC verification";
    let hmac = UCryptoBlake3Hmac::do_compute(&key, data).unwrap();

    c.bench_function("bench_blake3_hmac_verify", |b| {
        b.iter(|| {
            let _result = UCryptoBlake3Hmac::do_verify(&key, data, &hmac);
        })
    });
}

fn bench_hmac_streaming(c: &mut Criterion) {
    let key = UCryptoRandom::do_generate();
    let chunks = vec![
        b"chunk1 for streaming ",
        b"chunk2 for streaming ",
        b"chunk3 for streaming",
    ];

    c.bench_function("bench_blake3_hmac_streaming", |b| {
        b.iter(|| {
            let _hmac = UCryptoBlake3Hmac::do_compute_streaming(&key, chunks.clone());
        })
    });
}

fn bench_hmac_derive_key(c: &mut Criterion) {
    let master_key = UCryptoRandom::do_generate();
    let context = "signing";
    let data = b"data for key derivation";

    c.bench_function("bench_blake3_hmac_derive_key", |b| {
        b.iter(|| {
            let _derived = UCryptoBlake3Hmac::do_derive_key(&master_key, context, data);
        })
    });
}

fn bench_hmac_key_normalization(c: &mut Criterion) {
    // Short key (16 bytes)
    let short_key = [0x01u8; 16];
    let data = b"test data";

    c.bench_function("bench_blake3_hmac_short_key", |b| {
        b.iter(|| {
            let _hmac = UCryptoBlake3Hmac::do_compute(&short_key, data);
        })
    });

    // Long key (64 bytes)
    let long_key = [0x01u8; 64];

    c.bench_function("bench_blake3_hmac_long_key", |b| {
        b.iter(|| {
            let _hmac = UCryptoBlake3Hmac::do_compute(&long_key, data);
        })
    });
}
//--------------------------------------------------------------------------------------------------
criterion_group!(
    benches,
    bench_hmac_compute,
    bench_hmac_verify,
    bench_hmac_streaming,
    bench_hmac_derive_key,
    bench_hmac_key_normalization
);
criterion_main!(benches);
//==================================================================================================
