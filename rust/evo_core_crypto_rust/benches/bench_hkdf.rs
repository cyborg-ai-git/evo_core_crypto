//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use evo_core_crypto_rust::UCryptoHkdf;
//==================================================================================================
fn bench_extract(c: &mut Criterion) {
    let salt = [0u8; 32];
    let ikm = b"input keying material for benchmarking";

    c.bench_function("hkdf_blake3_extract", |b| {
        b.iter(|| {
            UCryptoHkdf::do_extract(black_box(&salt), black_box(ikm))
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_expand(c: &mut Criterion) {
    let prk = UCryptoHkdf::do_extract(&[0u8; 32], b"input keying material");
    let info = b"application context";

    c.bench_function("hkdf_blake3_expand_32", |b| {
        b.iter(|| {
            UCryptoHkdf::do_expand(black_box(&prk), black_box(info), 32).unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_expand_128(c: &mut Criterion) {
    let prk = UCryptoHkdf::do_extract(&[0u8; 32], b"input keying material");
    let info = b"application context";

    c.bench_function("hkdf_blake3_expand_128", |b| {
        b.iter(|| {
            UCryptoHkdf::do_expand(black_box(&prk), black_box(info), 128).unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_derive_key(c: &mut Criterion) {
    let salt = [0u8; 32];
    let ikm = b"input keying material for benchmarking";
    let info = b"application context";

    c.bench_function("hkdf_blake3_derive_key_32", |b| {
        b.iter(|| {
            UCryptoHkdf::do_derive_key(black_box(&salt), black_box(ikm), black_box(info), 32).unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_full_cycle(c: &mut Criterion) {
    let salt = [0u8; 32];
    let ikm = b"input keying material for benchmarking";
    let info = b"application context";

    c.bench_function("hkdf_blake3_full_cycle_64", |b| {
        b.iter(|| {
            UCryptoHkdf::do_derive_key(black_box(&salt), black_box(ikm), black_box(info), 64).unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
criterion_group!(benches, bench_extract, bench_expand, bench_expand_128, bench_derive_key, bench_full_cycle);
criterion_main!(benches);
//==================================================================================================
