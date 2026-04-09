# evo_core_crypto

Post-quantum and symmetric cryptography workspace for Evo Framework projects.

This repository contains Rust and WASM implementations exposed through a single facade crate.

## Status

- Beta project
- Current workspace version in `Cargo.toml`: `2026.4.82249`
- License: `CC BY-NC-ND 4.0` (see `LICENSE.txt`)

## Workspace Layout

This repository is a Cargo workspace with three members:

- `evo_core_crypto`  
  Target-selection facade:
  - native targets -> re-exports `evo_core_crypto_rust`
  - `wasm32` browser targets -> re-exports `evo_core_crypto_wasm`
- `rust/evo_core_crypto_rust`  
  Native implementation
- `wasm/evo_core_crypto_wasm`  
  WebAssembly implementation

## Implemented APIs

Main exported types (both native and WASM):

- `UCryptoShaBlake3`
- `UCryptoChacha20Poly1305`
- `UCryptoArgon2`
- `UCryptoHkdf`
- `UCryptoKyber`
- `UCryptoDilitium`
- `UCryptoRandom`
- `UCryptoExt`
- Kyber exchange state/types re-exported from dependency crate: `Uake`, `Ake`

## Cryptographic Features

- BLAKE3-based hashing utilities (32-byte and 64-byte output helpers)
- ChaCha20-Poly1305 authenticated encryption
- Argon2id password hashing and key derivation
- HKDF-style extract/expand using BLAKE3 keyed hash
- Kyber1024 KEM + UAKE/AKE flows (via `evo_core_crypto_kyber`)
- Dilithium mode5 signatures (via `evo_core_crypto_dilithium`)
- Random 32-byte generation

## Important Notes

1. Hash API naming is legacy:
   - functions/macros named `do_sha256*` / `do_sha512*` are implemented with `blake3`, not SHA-2.
2. AES-GCM source exists in `rust/.../u_crypto_aes_gcm.rs` but is not exported by active modules.
3. ChaCha20-Poly1305 wrapper currently supports payload-only encryption (no explicit AAD parameter in API).

## Security Documentation

- Current audit and open issues: `SECURITY_ISSUE.md`

If you use this in production, review `SECURITY_ISSUE.md` first and apply the pending hardening items.

## Build and Test

From repository root:

```bash
# Native crate tests
cargo test -p evo_core_crypto_rust

# Facade crate tests (if any)
cargo test -p evo_core_crypto

# WASM crate tests (requires wasm target/tooling)
cargo test -p evo_core_crypto_wasm --target wasm32-unknown-unknown
```

## Minimal Usage (Native)

```rust
use evo_core_crypto::{
    UCryptoArgon2, UCryptoChacha20Poly1305, UCryptoDilitium, UCryptoHkdf, UCryptoKyber,
    do_sha256_raw, do_sha512_raw,
};

// BLAKE3-based hash helpers (legacy "sha" naming)
let h256 = do_sha256_raw!(b"hello");
let h512 = do_sha512_raw!(b"hello");

// Password hash + verify
let hash_data = UCryptoArgon2::do_hash_password(b"password")?;
let valid = UCryptoArgon2::do_verify_password(b"password", &hash_data)?;

// Symmetric encryption
let key = [7u8; 32];
let ciphertext = UCryptoChacha20Poly1305::do_encrypt(&key, b"secret")?;
let plaintext = UCryptoChacha20Poly1305::do_decrypt(&key, &ciphertext)?;

// HKDF derive
let derived = UCryptoHkdf::do_derive_key(b"salt", b"ikm", b"context", 32)?;

// PQ signatures
let (pk_sig, sk_sig) = UCryptoDilitium::do_create_key_pair()?;
let sig = UCryptoDilitium::do_sign(&sk_sig, &h256)?;
let sig_ok = UCryptoDilitium::do_verify_sign(&pk_sig, &sig, &h256)?;

// PQ KEM keypair
let (_pk_kem, _sk_kem) = UCryptoKyber::do_create_key_pair()?;
# Ok::<(), evo_framework::EnumError>(())
```

## Repository Structure

```text
evo_core_crypto/
├── Cargo.toml
├── evo_core_crypto/                  # facade crate
├── rust/evo_core_crypto_rust/        # native implementation
├── wasm/evo_core_crypto_wasm/        # wasm implementation
├── SECURITY_ISSUE.md
└── README.md
```

## License

`CC BY-NC-ND 4.0` - see `LICENSE.txt`.
