//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use evo_core_crypto_rust::UCryptoArgon2;
//==================================================================================================
fn bench_hash_password(c: &mut Criterion) {
    let password = b"my_secure_password";

    c.bench_function("argon2_hash_password", |b| {
        b.iter(|| {
            UCryptoArgon2::do_hash_password(black_box(password)).unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_verify_password(c: &mut Criterion) {
    let password = b"my_secure_password";
    let hash_data = UCryptoArgon2::do_hash_password(password).unwrap();

    c.bench_function("argon2_verify_password", |b| {
        b.iter(|| {
            UCryptoArgon2::do_verify_password(black_box(password), black_box(&hash_data)).unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_derive_key(c: &mut Criterion) {
    let password = b"my_secure_password";
    let salt = [0u8; 32];

    c.bench_function("argon2_derive_key_32", |b| {
        b.iter(|| {
            UCryptoArgon2::do_derive_key(black_box(password), black_box(&salt), 32).unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_full_cycle(c: &mut Criterion) {
    let password = b"my_secure_password";

    c.bench_function("argon2_full_cycle", |b| {
        b.iter(|| {
            let hash_data = UCryptoArgon2::do_hash_password(black_box(password)).unwrap();
            UCryptoArgon2::do_verify_password(black_box(password), black_box(&hash_data)).unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
criterion_group!(benches, bench_hash_password, bench_verify_password, bench_derive_key, bench_full_cycle);
criterion_main!(benches);
//==================================================================================================
