//#=================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//#=================================================================================================
use criterion::{Criterion, criterion_group, criterion_main};
use evo_core_crypto_kyber::{Ake, KyberError, keypair};
use evo_core_entity::UId;
use chacha20poly1305::aead::OsRng;
use std::hint::black_box;
//#=================================================================================================
fn bench_ake_full_exchange(c: &mut Criterion) {
    c.bench_function("kyber_ake_full", |b| {
        b.iter(|| {
            let mut rng = OsRng;
            let mut alice = Ake::new();
            let mut bob = Ake::new();
            let alice_keys = keypair(&mut rng);
            let bob_keys = keypair(&mut rng);

            //generated from sha256(kyber, dilitium) random as example
            let id_alice = UId::id(); //random id
            // Alice initiates key exchange with bob
            let client_send = alice.do_client_send(&bob_keys.public, id_alice, &mut rng);

            // Bob receives the request and authenticates Alice, sends
            // encapsulated shared secret back
            let server_send= bob
                .do_server_send(&client_send, &alice_keys.public, &bob_keys.secret, &mut rng)
                .unwrap();

            // Alice authenticates and decapsulates
            alice
                .do_client_confirm(server_send, &alice_keys.secret)
                .unwrap();

            // Verify they have the same shared secret
            assert_eq!(alice.shared_secret, bob.shared_secret);
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_ake_client_init(c: &mut Criterion) {
    let mut rng = OsRng;
    let bob_keys = keypair(&mut rng);

    c.bench_function("kyber_ake_do_client_send", |b| {
        b.iter(|| {
            let mut alice = Ake::new();
            alice.do_client_send(black_box(&bob_keys.public), UId::id(), &mut rng)
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_ake_server_receive(c: &mut Criterion) {
    let mut rng = OsRng;
    let mut alice = Ake::new();
    let alice_keys = keypair(&mut rng);
    let bob_keys = keypair(&mut rng);
    let client_send = alice.do_client_send(&bob_keys.public, UId::id(), &mut rng);

    c.bench_function("kyber_ake_do_server_send", |b| {
        b.iter(|| {
            let mut bob = Ake::new();
            bob.do_server_send(
                black_box(&client_send),
                black_box(&alice_keys.public),
                black_box(&bob_keys.secret),
                &mut rng,
            )
            .unwrap()
        })
    });
}
//--------------------------------------------------------------------------------------------------
fn bench_ake_client_confirm(c: &mut Criterion) {
    let mut rng = OsRng;
    let mut alice = Ake::new();
    let alice_keys = keypair(&mut rng);
    let bob_keys = keypair(&mut rng);
    let client_send = alice.do_client_send(&bob_keys.public, UId::id(), &mut rng);
    let mut bob = Ake::new();
    let server_send = bob
        .do_server_send(&client_send, &alice_keys.public, &bob_keys.secret, &mut rng)
        .unwrap();

    c.bench_function("kyber_ake_do_client_confirm", |b| {
        b.iter(|| {
            let mut alice = Ake::new();
            // We need to reinitialize to the same state, but for benchmarking
            // we'll just use the precomputed server_send
            alice
                .do_client_confirm(
                    black_box(server_send.clone()),
                    black_box(&alice_keys.secret),
                )
                .unwrap()
        })
    });
}
//#=================================================================================================
criterion_group!(
    benches,
    bench_ake_full_exchange,
    bench_ake_client_init,
    bench_ake_server_receive,
    bench_ake_client_confirm
);
criterion_main!(benches);
//#=================================================================================================