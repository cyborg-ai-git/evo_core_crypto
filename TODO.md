# evo_core_crypto - Progress

## Legend
⏳ Pending | 🔄 In Progress | ✅ Done | ❌ Failed | ⚠️ Blocked

---

## 1. User Request
> Add Argon2 (argon2 = "0.5") password hashing to rust and wasm as u_crypto_argon2. Add HKDF key derivation using blake3 only (no sha2/sha3) as u_crypto_hkdf. Follow evo framework syntax. Create tests and benches for rust, tests only for wasm. Verify no regressions. Update README.md.
> Update rand to the latest secure version. For rust use latest rand crate. For wasm check latest secure that is compatible. Remove old workspace.dependencies. Rerun tests to verify.

---

## 2. Analysis
| # | Requirement | Priority | Notes |
|---|-------------|----------|-------|
| 2.1 | Add Argon2id password hashing and KDF | High | argon2 = "0.5" crate, rust + wasm |
| 2.2 | Add HKDF using blake3 keyed hash as PRF | High | No new crate, uses existing blake3 1.8.2 |
| 2.3 | Follow evo framework patterns | High | UCrypto* struct, static methods, EnumError, license header |
| 2.4 | Tests for rust (integration) and wasm | High | Comprehensive coverage, error cases |
| 2.5 | Benchmarks for rust only | Medium | Criterion-based, all operations |
| 2.6 | No regressions on existing code | Critical | Do not modify existing files beyond module registration |
| 2.7 | Update README.md | Low | Project structure and feature list |
| 2.8 | Update rand to latest secure version | High | rand 0.8.5 → 0.9.2, getrandom 0.2 → 0.3 |
| 2.9 | Remove old workspace.dependencies | Medium | rand = "0.8.5" and getrandom entries |
| 2.10 | Handle rand_core version incompatibility | High | kyber/chacha20poly1305 use rand_core 0.6, rand 0.9 uses rand_core 0.9 |

---

## 3. Implementation Plan
| # | Task | Status | Notes |
|---|------|--------|-------|
| 3.1 | Add argon2 = "0.5" to rust Cargo.toml | ✅ | |
| 3.2 | Add argon2 = "0.5" to wasm Cargo.toml | ✅ | |
| 3.3 | Create rust u_crypto_argon2.rs | ✅ | do_hash_password, do_verify_password, do_derive_key |
| 3.4 | Create wasm u_crypto_argon2.rs | ✅ | Same API as rust |
| 3.5 | Register argon2 module in mod.rs + lib.rs (rust) | ✅ | |
| 3.6 | Register argon2 module in mod.rs + lib.rs (wasm) | ✅ | |
| 3.7 | Create rust test_u_crypto_argon2.rs | ✅ | 7 tests |
| 3.8 | Create rust bench_argon2.rs | ✅ | 4 benchmarks |
| 3.9 | Add argon2 wasm test to test_core_crypto.rs | ✅ | |
| 3.10 | Create rust u_crypto_hkdf.rs | ✅ | blake3 keyed hash as PRF, RFC 5869 pattern |
| 3.11 | Create wasm u_crypto_hkdf.rs | ✅ | Same API as rust |
| 3.12 | Register hkdf module in mod.rs + lib.rs (rust) | ✅ | |
| 3.13 | Register hkdf module in mod.rs + lib.rs (wasm) | ✅ | |
| 3.14 | Create rust test_u_crypto_hkdf.rs | ✅ | 12 tests |
| 3.15 | Create rust bench_hkdf.rs | ✅ | 5 benchmarks |
| 3.16 | Add hkdf wasm test to test_core_crypto.rs | ✅ | |
| 3.17 | Add bench entries to Cargo.toml | ✅ | bench_argon2, bench_hkdf |
| 3.18 | Run all tests (no regressions) | ✅ | 25/25 pass |
| 3.19 | Run all benchmarks | ✅ | 24 benchmarks pass |
| 3.20 | Update README.md | ✅ | Features + project structure |
| 3.21 | Remove workspace.dependencies from root Cargo.toml | ✅ | Removed rand = "0.8.5" and getrandom entries |
| 3.22 | Update rust Cargo.toml: rand 0.8.5 → 0.9 | ✅ | |
| 3.23 | Update wasm Cargo.toml: rand 0.9 + getrandom 0.3 (wasm_js) | ✅ | Also kept getrandom 0.2 (js) for transitive deps |
| 3.24 | Update rand API: thread_rng() → rng() in own code | ✅ | u_crypto_random.rs, u_crypto_argon2.rs (rust + wasm) |
| 3.25 | Fix kyber trait incompatibility: use OsRng from aead | ✅ | chacha20poly1305::aead::OsRng (rand_core 0.6 compatible) |
| 3.26 | Fix chacha20poly1305 OsRng import | ✅ | rand::rngs::OsRng → chacha20poly1305::aead::OsRng |
| 3.27 | Update bench_kyber_ake.rs | ✅ | thread_rng → OsRng |
| 3.28 | Update test_u_crypto_kyber_ake.rs | ✅ | thread_rng → OsRng |
| 3.29 | Run all tests after rand update | ✅ | 25/25 pass, 0 regressions |
| 3.30 | Run all benchmarks after rand update | ✅ | 25 benchmarks pass |

---

## 4. Components Status

### 4.1 Utility Modules
| Component | Rust | WASM | Tests (Rust) | Tests (WASM) | Bench | Notes |
|-----------|------|------|--------------|--------------|-------|-------|
| u_crypto_blake3 | ✅ | ✅ | ✅ 1 test | ✅ | ✅ 1 bench | Pre-existing |
| u_crypto_chacha20poly1305 | ✅ | ✅ | ✅ 1 test | ✅ | ✅ 3 benches | Pre-existing |
| u_crypto_kyber | ✅ | ✅ | ✅ 2 tests | ✅ | ✅ 8 benches | Pre-existing (KEM + AKE) |
| u_crypto_dilitium | ✅ | ✅ | ✅ 2 tests | ✅ | ✅ 4 benches | Pre-existing |
| u_crypto_random | ✅ | ✅ | - | ✅ | - | Pre-existing |
| u_crypto_ext | ✅ | ✅ | - | - | - | Pre-existing |
| u_crypto_aes_gcm | ⚠️ | - | ⚠️ | - | ⚠️ | Commented out (pre-existing) |
| u_crypto_argon2 | ✅ | ✅ | ✅ 7 tests | ✅ | ✅ 4 benches | **NEW** |
| u_crypto_hkdf | ✅ | ✅ | ✅ 12 tests | ✅ | ✅ 5 benches | **NEW** |

### 4.2 Packages
| Package | cargo check | cargo test | cargo bench | Notes |
|---------|-------------|------------|-------------|-------|
| evo_core_crypto_rust | ✅ | ✅ 25/25 | ✅ 25 benches | rand 0.9.2 |
| evo_core_crypto_wasm | ✅ | - | - | WASM tests require wasm32 target |
| evo_core_crypto | ✅ | - | - | Re-exports from rust/wasm |

---

## 5. Current Task
> All tasks completed (including rand 0.9.2 update).

---

## 6. Blocked
| # | Blocker | Waiting For |
|---|---------|-------------|
| 6.1 | test_aes_gcm.rs references UCryptoAesGcm (commented out) | Pre-existing issue, not related to this work |
| 6.2 | bench_aes_gcm entry in Cargo.toml had no file | Commented out to fix build |

---

## 7. Test Results
```
test tests::test_u_chacha20poly1305 ... ok                          (pre-existing)
test result: ok. 1 passed; 0 failed

test tests::test_crypto_blake3 ... ok                               (pre-existing)
test result: ok. 1 passed; 0 failed

test tests::test_u_crypto_argon2_invalid_hash_data ... ok           (NEW)
test tests::test_u_crypto_argon2_invalid_salt_length ... ok         (NEW)
test tests::test_u_crypto_argon2_hash_password ... ok               (NEW)
test tests::test_u_crypto_argon2_derive_key_different_lengths ... ok (NEW)
test tests::test_u_crypto_argon2_derive_key ... ok                  (NEW)
test tests::test_u_crypto_argon2_verify_password ... ok             (NEW)
test tests::test_u_crypto_argon2_unique_salt ... ok                 (NEW)
test result: ok. 7 passed; 0 failed

test tests::test_u_crypto_dilithium_pk_from_sk ... ok               (pre-existing)
test tests::test_u_crypto_dilithium ... ok                          (pre-existing)
test result: ok. 2 passed; 0 failed

test tests::test_u_crypto_hkdf_expand_different_info ... ok         (NEW)
test tests::test_u_crypto_hkdf_derive_key ... ok                    (NEW)
test tests::test_u_crypto_hkdf_expand ... ok                        (NEW)
test tests::test_u_crypto_hkdf_derive_key_various_lengths ... ok    (NEW)
test tests::test_u_crypto_hkdf_extract ... ok                       (NEW)
test tests::test_u_crypto_hkdf_extract_different_salts ... ok       (NEW)
test tests::test_u_crypto_hkdf_extract_empty_salt ... ok            (NEW)
test tests::test_u_crypto_hkdf_extract_non_32_byte_salt ... ok      (NEW)
test tests::test_u_crypto_hkdf_derive_key_with_chacha20 ... ok      (NEW)
test tests::test_u_crypto_hkdf_invalid_prk_length ... ok            (NEW)
test tests::test_u_crypto_hkdf_zero_output_length ... ok            (NEW)
test tests::test_u_crypto_hkdf_max_output_length ... ok             (NEW)
test result: ok. 12 passed; 0 failed

test tests::test_ake ... ok                                         (pre-existing)
test result: ok. 1 passed; 0 failed

test tests::test_u_crypto_kyber_uake ... ok                         (pre-existing)
test result: ok. 1 passed; 0 failed

TOTAL: 25 passed; 0 failed; 0 regressions
```

### Benchmark Results

#### HKDF Blake3 (NEW)
| #  | Operation                     | Time (µs)    | Time (s)      |
|----|-------------------------------|--------------|---------------|
| 1  | hkdf_blake3_extract           | 0.0763       | 0.000000076   |
| 2  | hkdf_blake3_expand_32         | 0.1014       | 0.000000101   |
| 3  | hkdf_blake3_expand_128        | 0.3730       | 0.000000373   |
| 4  | hkdf_blake3_derive_key_32     | 0.1954       | 0.000000195   |
| 5  | hkdf_blake3_full_cycle_64     | 0.3116       | 0.000000312   |

#### Argon2 (NEW)
| #  | Operation                     | Time (µs)    | Time (s)      |
|----|-------------------------------|--------------|---------------|
| 1  | argon2_hash_password          | 16073.0000   | 0.016073000   |
| 2  | argon2_verify_password        | 17070.0000   | 0.017070000   |
| 3  | argon2_derive_key_32          | 15632.0000   | 0.015632000   |
| 4  | argon2_full_cycle             | 33620.0000   | 0.033620000   |

#### Blake3 (pre-existing)
| #  | Operation                     | Time (µs)    | Time (s)      |
|----|-------------------------------|--------------|---------------|
| 1  | bench_blake_hash_256          | 0.0860       | 0.000000086   |

#### ChaCha20Poly1305 (pre-existing)
| #  | Operation                     | Time (µs)    | Time (s)      |
|----|-------------------------------|--------------|---------------|
| 1  | chacha20poly1305_encrypt      | 1.4002       | 0.000001400   |
| 2  | chacha20poly1305_decrypt      | 1.2257       | 0.000001226   |
| 3  | chacha20poly1305_both         | 2.6845       | 0.000002685   |

#### Dilithium (pre-existing)
| #  | Operation                     | Time (µs)    | Time (s)      |
|----|-------------------------------|--------------|---------------|
| 1  | dilithium_keypair_generation  | 202.4800     | 0.000202480   |
| 2  | dilithium_signing             | 735.6000     | 0.000735600   |
| 3  | dilithium_verification        | 201.9900     | 0.000201990   |
| 4  | dilithium_full_cycle          | 1007.0000    | 0.001007000   |

#### Kyber KEM (pre-existing)
| #  | Operation                     | Time (µs)    | Time (s)      |
|----|-------------------------------|--------------|---------------|
| 1  | kyber_kem_keypair_generation  | 58.7970      | 0.000058797   |
| 2  | kyber_encapsulation           | 75.4340      | 0.000075434   |
| 3  | kyber_decapsulation           | 75.1870      | 0.000075187   |
| 4  | kyber_full_kem_exchange       | 251.8700     | 0.000251870   |

#### Kyber AKE (pre-existing)
| #  | Operation                     | Time (µs)    | Time (s)      |
|----|-------------------------------|--------------|---------------|
| 1  | kyber_ake_full                | 674.5500     | 0.000674550   |
| 2  | kyber_ake_client_send         | 120.9600     | 0.000120960   |
| 3  | kyber_ake_server_send         | 262.1300     | 0.000262130   |
| 4  | kyber_ake_client_confirm      | 131.5300     | 0.000131530   |

---

## 8. Done
| # | Task | Date |
|---|------|------|
| 8.1 | Argon2 utility (rust + wasm) | 2026-02-06 |
| 8.2 | Argon2 tests (7 rust + 1 wasm) | 2026-02-06 |
| 8.3 | Argon2 benchmarks (4) | 2026-02-06 |
| 8.4 | HKDF blake3 utility (rust + wasm) | 2026-02-06 |
| 8.5 | HKDF tests (12 rust + 1 wasm) | 2026-02-06 |
| 8.6 | HKDF benchmarks (5) | 2026-02-06 |
| 8.7 | README.md updated | 2026-02-06 |
| 8.8 | Full regression test pass (25/25) | 2026-02-06 |
| 8.9 | Full benchmark run (25 benches) | 2026-02-06 |
| 8.10 | rand updated to 0.9.2 (rust + wasm) | 2026-02-06 |
| 8.11 | Removed workspace.dependencies (rand/getrandom) | 2026-02-06 |
| 8.12 | Fixed rand_core version incompatibility (kyber/chacha20poly1305) | 2026-02-06 |
| 8.13 | Full regression test pass after rand update (25/25) | 2026-02-06 |
| 8.14 | Full benchmark run after rand update (25 benches) | 2026-02-06 |

---

## 9. Notes
- HKDF uses blake3 keyed hash as PRF replacing HMAC (RFC 5869 extract-and-expand pattern)
- No new crate needed for HKDF - blake3 1.8.2 already in dependencies
- RustCrypto hkdf crate (87M+ downloads) incompatible with blake3 (requires digest traits)
- Argon2 uses argon2 = "0.5" crate with default Argon2id variant
- Commented out pre-existing broken bench_aes_gcm Cargo.toml entry (no file existed)
- Pre-existing test_aes_gcm.rs fails independently (references commented-out UCryptoAesGcm)
- All new code introduces zero new warnings
- rand updated from 0.8.5 to 0.9.2 (latest stable, released 2025-07-20)
- getrandom updated from 0.2 (js) to 0.3 (wasm_js) for rand 0.9 WASM support
- rand 0.9 API changes: thread_rng() deprecated → rng(), gen() → random()
- rand_core version conflict: kyber/chacha20poly1305 use rand_core 0.6, rand 0.9 uses rand_core 0.9
- Solution: use chacha20poly1305::aead::OsRng (rand_core 0.6 compatible) for kyber/chacha20poly1305 interactions
- Own code (u_crypto_random, u_crypto_argon2) uses new rand::rng() API
- WASM keeps getrandom 0.2 (js) as aliased dep for transitive kyber/chacha20poly1305 compatibility
- Removed workspace.dependencies section from root Cargo.toml (each package manages its own)
