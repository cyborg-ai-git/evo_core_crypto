use criterion::{criterion_group, criterion_main, Criterion};
use evo_core_entity::UId;

use std::hint::black_box;
use evo_core_crypto_rust::UCryptoChacha20Poly1305;

fn bench_encrypt(c: &mut Criterion) {
    let key =UId::id();
    let plaintext = b"secret message";

    c.bench_function("bench_chacha20poly1305_encrypt", |b| {
        b.iter(|| {
            UCryptoChacha20Poly1305::do_encrypt(black_box(&key), black_box(plaintext)).unwrap()
        })
    });
}

fn bench_decrypt(c: &mut Criterion) {
    let key =UId::id();
    let plaintext = b"secret message";
    let encrypted = UCryptoChacha20Poly1305::do_encrypt(&key, plaintext).unwrap();

    c.bench_function("bench_chacha20poly1305_decrypt", |b| {
        b.iter(|| {
            UCryptoChacha20Poly1305::do_decrypt(black_box(&key), black_box(&encrypted)).unwrap()
        })
    });
}

fn bench_both(c: &mut Criterion) {
    let key =UId::id();
    let plaintext = b"secret message";

    c.bench_function("bench_chacha20poly1305_both", |b| {
        b.iter(|| {
            let encrypted = UCryptoChacha20Poly1305::do_encrypt(black_box(&key), black_box(plaintext)).unwrap();
            UCryptoChacha20Poly1305::do_decrypt(black_box(&key), black_box(&encrypted)).unwrap()
        })
    });
}

criterion_group!(benches, bench_encrypt, bench_decrypt, bench_both);
criterion_main!(benches);