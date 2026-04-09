# evo_core_crypto - Current Security Review

Audit date: **April 8, 2026**  
Scope: active workspace crates and active source paths only

- `evo_core_crypto`
- `rust/evo_core_crypto_rust/src/**`
- `wasm/evo_core_crypto_wasm/src/**`

This report replaces older findings that mixed resolved and unresolved issues.

## Executive Summary

Current unresolved issues found in active code:

- High: 3
- Medium: 6
- Low: 4
- Info: 2

Most important unresolved risks:

1. Dilithium signing path accepts unvalidated secret-key input length.
2. Hash API naming still presents BLAKE3 as SHA-256/SHA-512.
3. Input handling and error semantics are inconsistent between native and WASM signature verification.

## What Was Already Fixed (Compared to Older Report)

These items are now fixed in current code:

- `do_sha512_raw` now uses BLAKE3 XOF (`finalize_xof`) and returns true 64-byte output.
  - `rust/.../u_crypto_blake3.rs:136-142`
  - `wasm/.../u_crypto_blake3.rs:133-139`
- Constant-time compare is used for:
  - hash verification (`ct_eq`) in BLAKE3 module
  - Argon2 password verification (`ct_eq`)
- Dilithium `do_check_sk` now validates public/secret key correspondence through `get_pk_from_sk`.

## Open Findings

### HIGH-01: BLAKE3 Exposed as SHA API

Severity: **High**  
Impact: protocol misuse / interoperability failure

Problem:

- Macros and methods are named `do_sha256*` and `do_sha512*` but use `blake3`.
- Public docs/comments still describe them as SHA functions.

References:

- `rust/.../u_crypto_blake3.rs:12-47, 91-107, 122-142`
- `wasm/.../u_crypto_blake3.rs:9-44, 88-104, 119-139`
- `rust/.../src/lib.rs:22-23, 50-53`
- `wasm/.../src/lib.rs:20-21, 48-51`

Recommendation:

- Rename API to explicit BLAKE3 names (`do_blake3_256`, `do_blake3_xof_64`) or add real SHA-2 implementations and deprecate legacy names.

---

### HIGH-02: Dilithium Signing Does Not Validate Secret Key Length

Severity: **High**  
Impact: malformed input handling risk; potential undefined behavior depending on downstream crate behavior

Problem:

- `do_sign` passes `sk` directly to `crypto_sign_signature` without checking `SECRETKEYBYTES`.

References:

- `rust/.../u_crypto_dilitium.rs:25-29`
- `wasm/.../u_crypto_dilitium.rs:25-29`

Recommendation:

- Reject wrong key sizes before calling the signing primitive.

---

### HIGH-03: Native/WASM Signature Verify Behavior Is Inconsistent

Severity: **High**  
Impact: security policy drift between targets

Problem:

- Native (`rust`) returns `Err(...)` on verify failure.
- WASM returns `Ok(false)` for all verify errors.
- Neither path validates `pk` and `sig` lengths inside `do_verify_sign`.

References:

- `rust/.../u_crypto_dilitium.rs:32-45`
- `wasm/.../u_crypto_dilitium.rs:32-41`

Recommendation:

- Define one contract and keep both targets identical:
  - `Err` for malformed input
  - `Ok(false)` for cryptographic mismatch

---

### MED-01: Panic Risk in `UCryptoExt::to_u64` for Short `Vec<u8>`

Severity: **Medium**  
Impact: panic-driven DoS

Problem:

- `bytes.copy_from_slice(&self[0..8])` panics when `self.len() < 8`.

References:

- `rust/.../u_crypto_ext.rs:53-56`
- `wasm/.../u_crypto_ext.rs:53-56`

Recommendation:

- Add bounds check and explicit fallback behavior.

---

### MED-02: ChaCha Decrypt Length Validation Is Too Weak + Wrong Error Message

Severity: **Medium**  
Impact: weak input validation and misleading diagnostics

Problem:

- Decrypt checks `data_fat.len() < 12`, but AEAD minimum packet size is `12 nonce + 16 tag = 28`.
- Error text says "Invalid key length" and prints `key.len()` instead of ciphertext length.

References:

- `rust/.../u_crypto_chacha20poly1305.rs:65-67`
- `wasm/.../u_crypto_chacha20poly1305.rs:65-67`

Recommendation:

- Validate `< 28` and return ciphertext-length error.

---

### MED-03: HKDF Intermediate Secret Material Is Not Zeroized

Severity: **Medium**  
Impact: secret lifetime in memory longer than needed

Problem:

- `prk_key` and `t_prev` remain in memory until normal drop without explicit wipe.

References:

- `rust/.../u_crypto_hkdf.rs:84-102`
- `wasm/.../u_crypto_hkdf.rs:84-102`

Recommendation:

- Zeroize temporary secret buffers before return.

---

### MED-04: Shared Secret Persistence in Kyber AKE/UAKE State

Severity: **Medium**  
Impact: secret linger in state objects

Problem:

- Functions return `uake.shared_secret.to_vec()` / `ake.shared_secret.to_vec()` while state objects still hold the same secret.

References:

- `rust/.../u_crypto_kyber.rs:172,204,338,380`
- `wasm/.../u_crypto_kyber.rs:172,204,338,380`

Recommendation:

- Add API to extract-and-zeroize shared secrets (or wrap with `Zeroizing`).

---

### MED-05: Unpinned Git Dependencies (`version = "*"`)

Severity: **Medium**  
Impact: supply-chain risk / non-reproducible builds

Problem:

- Core crypto dependencies are pulled from Git with wildcard versions and no fixed tag/rev.

References:

- `rust/evo_core_crypto_rust/Cargo.toml:38-66, 70-80`
- `wasm/evo_core_crypto_wasm/Cargo.toml:41-69`

Recommendation:

- Pin to immutable `rev` or signed release tags.

---

### MED-06: No AAD Support in ChaCha Wrapper API

Severity: **Medium**  
Impact: context/header binding must be implemented externally

Problem:

- API encrypts/decrypts plaintext only; no explicit associated-data parameter.

References:

- `rust/.../u_crypto_chacha20poly1305.rs:20-90`
- `wasm/.../u_crypto_chacha20poly1305.rs:20-90`

Recommendation:

- Add AAD overload with `Payload { msg, aad }`.

---

### LOW-01: Broad Warning Suppression in Library Roots

Severity: **Low**  
Impact: can hide maintainability/security warning signals

References:

- `rust/.../src/lib.rs:9-11`
- `wasm/.../src/lib.rs:6-8`

Recommendation:

- Remove blanket `#![allow(...)]` and address warnings explicitly.

---

### LOW-02: `panic = "abort"` Also Set in Dev Profile

Severity: **Low**  
Impact: less graceful failure/debug behavior

References:

- `rust/evo_core_crypto_rust/Cargo.toml:90-91`
- `wasm/evo_core_crypto_wasm/Cargo.toml:89-90`

Recommendation:

- Consider `panic = "unwind"` for dev profile.

---

### LOW-03: Error Context Labels Are Inaccurate in Several Kyber Paths

Severity: **Low**  
Impact: incident/debug friction

Examples:

- `UCryptoKyber::do_kem_encapsulate` maps errors using context `"UCryptoKyber::do_check_hash_pk"`.
- Similar mismatch appears in decapsulate and UAKE/AKE error mapping paths.

References:

- `rust/.../u_crypto_kyber.rs:86-91, 105-110, 178-179, 386-387`
- `wasm/.../u_crypto_kyber.rs` equivalent sections

Recommendation:

- Align context strings to actual function names.

---

### LOW-04: `log` Version Mismatch Between Native and WASM

Severity: **Low**  
Impact: maintenance inconsistency

References:

- `rust/evo_core_crypto_rust/Cargo.toml:29` -> `0.4.29`
- `wasm/evo_core_crypto_wasm/Cargo.toml:29` -> `0.4.28`

Recommendation:

- Align versions unless a specific compatibility reason exists.

---

### INFO-01: Dead Computation in `do_check_pk`

Severity: **Info**

Problem:

- `let _hash = do_sha256_raw!(&pk);` is computed and never used.

References:

- `rust/.../u_crypto_kyber.rs:38`
- `wasm/.../u_crypto_kyber.rs:38`

---

### INFO-02: Legacy/Unused Modules and Comments Can Mislead

Severity: **Info**

Examples:

- Unexported `u_crypto_aes_gcm.rs` in native source tree.
- Comments/docs still describe SHA semantics although implementation is BLAKE3.

Recommendation:

- Clearly mark inactive modules and align comments with real behavior.

## Prioritized Remediation Plan

1. Unify and harden Dilithium sign/verify input validation (HIGH-02, HIGH-03).
2. Resolve hash naming/API ambiguity (HIGH-01).
3. Fix panic-risk and packet validation issues (MED-01, MED-02).
4. Zeroize HKDF and key-exchange intermediate secrets (MED-03, MED-04).
5. Pin dependency revisions and align cross-target behavior (MED-05 + LOW set).

## Notes

- This report intentionally describes current state of active code as of April 8, 2026.
- No source-code changes are included in this report update; this document is analysis-only.
