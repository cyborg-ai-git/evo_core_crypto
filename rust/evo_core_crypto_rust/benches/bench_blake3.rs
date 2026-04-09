//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use evo_core_crypto_rust::UCryptoShaBlake3;
use criterion::{criterion_group, criterion_main, Criterion};
use evo_core_entity::UId;
use evo_core_crypto_rust::{do_hash256_raw};
//==================================================================================================
fn bench_hash_256(c: &mut Criterion) {
    let key =UId::id();
    let plaintext = b"secret message";

    c.bench_function("bench_blake_hash_256", |b| {
        b.iter(|| {
            let hash = do_hash256_raw!(plaintext);
        })
    });
}
//--------------------------------------------------------------------------------------------------
criterion_group!(benches, bench_hash_256);
criterion_main!(benches);
//==================================================================================================