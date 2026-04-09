//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use std::hint::black_box;
use criterion::{criterion_group, criterion_main, Criterion};
use evo_core_crypto_rust::UCryptoKyber;


fn bench_keypair_generation(c: &mut Criterion) {
    c.bench_function("bench_kyber_kem_keypair_generation", |b| {
        b.iter(|| {
            UCryptoKyber::do_create_key_pair().unwrap();
        })
    });
}

fn bench_encapsulation(c: &mut Criterion) {
    let (pk, _) = UCryptoKyber::do_create_key_pair().unwrap();

    c.bench_function("bench_kyber_encapsulation", |b| {
        b.iter(|| {
            UCryptoKyber::do_kem_encapsulate(black_box(&pk)).unwrap();
        })
    });
}

fn bench_decapsulation(c: &mut Criterion) {
    let (pk, sk) = UCryptoKyber::do_create_key_pair().unwrap();
    let (ciphertext, _) = UCryptoKyber::do_kem_encapsulate(&pk).unwrap();

    c.bench_function("bench_kyber_decapsulation", |b| {
        b.iter(|| {
            UCryptoKyber::do_kem_decapsulate(black_box(&sk), black_box(&ciphertext)).unwrap();
        })
    });
}

fn bench_full_kem_exchange(c: &mut Criterion) {
    c.bench_function("bench_kyber_full_kem_exchange", |b| {
        b.iter(|| {
            // Alice generates a keypair
            let (pk_alice, sk_alice) = UCryptoKyber::do_create_key_pair().unwrap();

            // Bob generates a keypair
            let (pk_bob, sk_bob) = UCryptoKyber::do_create_key_pair().unwrap();

            // Alice encapsulates to Bob
            let (ciphertext, shared_secret_alice) = UCryptoKyber::do_kem_encapsulate(&pk_bob).unwrap();

            // Bob decapsulates from Alice
            let shared_secret_bob = UCryptoKyber::do_kem_decapsulate(&sk_bob, &ciphertext).unwrap();

            // Verify they match
            assert_eq!(shared_secret_alice, shared_secret_bob);
        })
    });
}

criterion_group!(
    benches,
    bench_keypair_generation,
    bench_encapsulation,
    bench_decapsulation,
    bench_full_kem_exchange
);
criterion_main!(benches);