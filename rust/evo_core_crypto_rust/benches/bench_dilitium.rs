//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use evo_core_crypto_rust::UCryptoShaBlake3;
use std::hint::black_box;
use criterion::{ criterion_group, criterion_main, Criterion};
use evo_core_crypto_rust::UCryptoDilitium;
use evo_core_crypto_rust::do_hash256_raw;

fn bench_keypair_generation(c: &mut Criterion) {
    c.bench_function("dilithium_keypair_generation", |b| {
        b.iter(|| {
            UCryptoDilitium::do_create_key_pair().unwrap();
        })
    });
}

fn bench_signing(c: &mut Criterion) {
    let (_, sk) = UCryptoDilitium::do_create_key_pair().unwrap();
    let test_message = b"Hello World";
    let hash_message = do_hash256_raw!(test_message);

    c.bench_function("dilithium_signing", |b| {
        b.iter(|| {
            UCryptoDilitium::do_sign(black_box(&sk), black_box(&hash_message)).unwrap();
        })
    });
}

fn bench_verification(c: &mut Criterion) {
    let (pk, sk) = UCryptoDilitium::do_create_key_pair().unwrap();
    let test_message = b"Hello World";
    let hash_message = do_hash256_raw!(test_message);
    let signature = UCryptoDilitium::do_sign(&sk, &hash_message).unwrap();

    c.bench_function("dilithium_verification", |b| {
        b.iter(|| {
            UCryptoDilitium::do_verify_sign(
                black_box(&pk),
                black_box(&signature),
                black_box(&hash_message)
            ).unwrap();
        })
    });
}

fn bench_full_cycle(c: &mut Criterion) {
    let test_message = b"Hello World";
    let hash_message = do_hash256_raw!(test_message);

    c.bench_function("dilithium_full_cycle", |b| {
        b.iter(|| {
            let (pk, sk) = UCryptoDilitium::do_create_key_pair().unwrap();
            let signature = UCryptoDilitium::do_sign(&sk, &hash_message).unwrap();
            UCryptoDilitium::do_verify_sign(&pk, &signature, &hash_message).unwrap();
        })
    });
}

criterion_group!(
    benches,
    bench_keypair_generation,
    bench_signing,
    bench_verification,
    bench_full_cycle
);
criterion_main!(benches);