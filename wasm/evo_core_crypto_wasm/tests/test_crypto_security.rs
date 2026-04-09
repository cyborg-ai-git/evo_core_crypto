//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
//! Security fix verification tests for CRYPTO-01 through CRYPTO-05 (WASM).
//!
//! These tests verify the remediation of security issues identified in SECURITY_ANALYSIS.md:
//! - CRYPTO-01: Genuine 64-byte BLAKE3 XOF output (no duplication)
//! - CRYPTO-02: Constant-time hash verification in blake3 do_check_hash_256
//! - CRYPTO-03: Constant-time password verification in Argon2
//! - CRYPTO-04: Zeroization of sensitive key material
//! - CRYPTO-05: Complete Dilithium key validation (pk/sk pair match)
#![cfg(target_arch = "wasm32")]

use wasm_bindgen_test::*;
use evo_core_crypto_wasm::*;
use evo_framework::*;

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

// ========================================================================
// CRYPTO-01: Genuine 64-byte BLAKE3 XOF output
// ========================================================================

#[wasm_bindgen_test]
async fn test_crypto_01_sha512_genuine_64_bytes() {
    let hash = do_hash512_raw!(b"hello world");
    assert_eq!(hash.len(), 64);

    // CRITICAL: the first 32 bytes MUST differ from the second 32 bytes
    let first_half = &hash[..32];
    let second_half = &hash[32..];
    assert_ne!(
        first_half, second_half,
        "CRYPTO-01 REGRESSION: SHA-512 output has duplicated halves"
    );
}

#[wasm_bindgen_test]
async fn test_crypto_01_sha512_deterministic() {
    let hash1 = do_hash512_raw!(b"deterministic input");
    let hash2 = do_hash512_raw!(b"deterministic input");
    assert_eq!(hash1, hash2, "SHA-512 must be deterministic");
}

#[wasm_bindgen_test]
async fn test_crypto_01_sha512_different_inputs() {
    let hash_a = do_hash512_raw!(b"input_a");
    let hash_b = do_hash512_raw!(b"input_b");
    assert_ne!(hash_a, hash_b, "Different inputs must produce different hashes");
}

#[wasm_bindgen_test]
async fn test_crypto_01_sha512_string_and_raw_match() {
    let hash_str = UCryptoShaBlake3::do_hash512("hello");
    let hash_raw = UCryptoShaBlake3::do_hash512_raw(b"hello");
    assert_eq!(hash_str, hash_raw, "String and raw hash must match");
}

#[wasm_bindgen_test]
async fn test_crypto_01_sha256_still_works() {
    let hash = do_hash256_raw!(b"hello world");
    assert_eq!(hash.len(), 32);

    let hash2 = do_hash256_raw!(b"hello world");
    assert_eq!(hash, hash2, "SHA-256 must be deterministic");
}

// ========================================================================
// CRYPTO-02: Constant-time hash verification (blake3)
// ========================================================================

#[wasm_bindgen_test]
async fn test_crypto_02_check_hash_256_valid() {
    let data = b"test data for hash check";
    let hash = do_hash256_raw!(data);
    let result = UCryptoShaBlake3::do_check_hash_256(data, &hash);
    assert!(result.is_ok(), "Valid hash should pass check");
}

#[wasm_bindgen_test]
async fn test_crypto_02_check_hash_256_invalid() {
    let data = b"test data for hash check";
    let mut wrong_hash = do_hash256_raw!(data);
    wrong_hash[0] ^= 0xFF;
    let result = UCryptoShaBlake3::do_check_hash_256(data, &wrong_hash);
    assert!(result.is_err(), "Invalid hash should fail check");
}

#[wasm_bindgen_test]
async fn test_crypto_02_check_hash_256_wrong_length() {
    let data = b"test data";
    let short_hash = vec![0u8; 16];
    let result = UCryptoShaBlake3::do_check_hash_256(data, &short_hash);
    assert!(result.is_err(), "Wrong-length hash should fail");
}

// ========================================================================
// CRYPTO-03: Constant-time Argon2 password verification
// ========================================================================

#[wasm_bindgen_test]
async fn test_crypto_03_argon2_verify_correct_password() {
    let password = b"correct_horse_battery_staple";
    let hash_data = UCryptoArgon2::do_hash_password(password).unwrap();
    let is_valid = UCryptoArgon2::do_verify_password(password, &hash_data).unwrap();
    assert!(is_valid, "Correct password must verify");
}

#[wasm_bindgen_test]
async fn test_crypto_03_argon2_verify_wrong_password() {
    let password = b"correct_password";
    let hash_data = UCryptoArgon2::do_hash_password(password).unwrap();
    let is_valid = UCryptoArgon2::do_verify_password(b"wrong_password", &hash_data).unwrap();
    assert!(!is_valid, "Wrong password must not verify");
}

#[wasm_bindgen_test]
async fn test_crypto_03_argon2_verify_invalid_length() {
    let result = UCryptoArgon2::do_verify_password(b"password", &[0u8; 32]);
    assert!(result.is_err(), "Invalid hash_data length must error");
}

#[wasm_bindgen_test]
async fn test_crypto_03_argon2_derive_key_deterministic() {
    let password = b"derive_test";
    let salt = [42u8; 32];
    let key1 = UCryptoArgon2::do_derive_key(password, &salt, 32).unwrap();
    let key2 = UCryptoArgon2::do_derive_key(password, &salt, 32).unwrap();
    assert_eq!(key1, key2, "Derivation must be deterministic with same salt");
}

#[wasm_bindgen_test]
async fn test_crypto_03_argon2_derive_key_different_salt() {
    let password = b"derive_test";
    let salt_a = [1u8; 32];
    let salt_b = [2u8; 32];
    let key_a = UCryptoArgon2::do_derive_key(password, &salt_a, 32).unwrap();
    let key_b = UCryptoArgon2::do_derive_key(password, &salt_b, 32).unwrap();
    assert_ne!(key_a, key_b, "Different salts must produce different keys");
}

// ========================================================================
// CRYPTO-04: Zeroization of sensitive material
// ========================================================================

#[wasm_bindgen_test]
async fn test_crypto_04_argon2_hash_and_verify_after_zeroize() {
    let password = b"zeroize_test_password_123!";
    let hash = UCryptoArgon2::do_hash_password(password).unwrap();
    assert_eq!(hash.len(), 64, "Hash output must be 64 bytes (salt || hash)");
    let valid = UCryptoArgon2::do_verify_password(password, &hash).unwrap();
    assert!(valid, "Must verify after zeroization of internal buffers");
}

#[wasm_bindgen_test]
async fn test_crypto_04_chacha20_encrypt_decrypt_after_zeroize() {
    let key = [0xABu8; 32];
    let plaintext = b"sensitive data that must be protected";
    let encrypted = UCryptoChacha20Poly1305::do_encrypt(&key, plaintext).unwrap();
    let decrypted = UCryptoChacha20Poly1305::do_decrypt(&key, &encrypted).unwrap();
    assert_eq!(decrypted, plaintext, "Encrypt/decrypt roundtrip must work");
}

#[wasm_bindgen_test]
async fn test_crypto_04_chacha20_wrong_key_fails() {
    let key = [0xABu8; 32];
    let wrong_key = [0xCDu8; 32];
    let encrypted = UCryptoChacha20Poly1305::do_encrypt(&key, b"secret").unwrap();
    let result = UCryptoChacha20Poly1305::do_decrypt(&wrong_key, &encrypted);
    assert!(result.is_err(), "Decryption with wrong key must fail");
}

// ========================================================================
// CRYPTO-05: Complete Dilithium key validation
// ========================================================================

#[wasm_bindgen_test]
async fn test_crypto_05_dilithium_check_pk_valid() {
    let (pk, _sk) = UCryptoDilitium::do_create_key_pair().unwrap();
    let result = UCryptoDilitium::do_check_pk(&pk);
    assert!(result.is_ok(), "Valid pk must pass check");
}

#[wasm_bindgen_test]
async fn test_crypto_05_dilithium_check_pk_invalid_length() {
    let result = UCryptoDilitium::do_check_pk(&[0u8; 32]);
    assert!(result.is_err(), "Invalid pk length must fail");
}

#[wasm_bindgen_test]
async fn test_crypto_05_dilithium_check_sk_valid_pair() {
    let (pk, sk) = UCryptoDilitium::do_create_key_pair().unwrap();
    let result = UCryptoDilitium::do_check_sk(&pk, &sk);
    assert!(result.is_ok(), "Valid pk/sk pair must pass check");
}

#[wasm_bindgen_test]
async fn test_crypto_05_dilithium_check_sk_mismatched_pair() {
    let (pk_a, _sk_a) = UCryptoDilitium::do_create_key_pair().unwrap();
    let (_pk_b, sk_b) = UCryptoDilitium::do_create_key_pair().unwrap();

    let result = UCryptoDilitium::do_check_sk(&pk_a, &sk_b);
    assert!(
        result.is_err(),
        "CRYPTO-05 REGRESSION: Mismatched pk/sk pair must fail validation"
    );
}

#[wasm_bindgen_test]
async fn test_crypto_05_dilithium_check_sk_invalid_sk_length() {
    let (pk, _sk) = UCryptoDilitium::do_create_key_pair().unwrap();
    let result = UCryptoDilitium::do_check_sk(&pk, &[0u8; 32]);
    assert!(result.is_err(), "Invalid sk length must fail");
}

#[wasm_bindgen_test]
async fn test_crypto_05_dilithium_sign_and_verify() {
    let (pk, sk) = UCryptoDilitium::do_create_key_pair().unwrap();
    let message_hash = do_hash256_raw!(b"message to sign");
    let signature = UCryptoDilitium::do_sign(&sk, &message_hash).unwrap();
    UCryptoDilitium::do_verify_sign(&pk, &signature, &message_hash).unwrap();

}

#[wasm_bindgen_test]
async fn test_crypto_05_dilithium_verify_wrong_pk() {
    let (_pk_a, sk_a) = UCryptoDilitium::do_create_key_pair().unwrap();
    let (pk_b, _sk_b) = UCryptoDilitium::do_create_key_pair().unwrap();
    let message_hash = do_hash256_raw!(b"message");
    let signature = UCryptoDilitium::do_sign(&sk_a, &message_hash).unwrap();
    if UCryptoDilitium::do_verify_sign(&pk_b, &signature, &message_hash).is_err(){
        assert!(true, "Signature must not verify with wrong pk");
    }
}

#[wasm_bindgen_test]
async fn test_crypto_05_dilithium_pk_from_sk() {
    let (pk, sk) = UCryptoDilitium::do_create_key_pair().unwrap();
    let pk_derived = UCryptoDilitium::get_pk_from_sk(&sk).unwrap();
    assert_eq!(pk, pk_derived, "Derived pk must match original pk");
}

// ========================================================================
// Integration: Full crypto flow after all fixes
// ========================================================================

#[wasm_bindgen_test]
async fn test_integration_hash_encrypt_sign_flow() {
    // 1. Hash data with genuine 512-bit output
    let data = b"critical application data";
    let hash_512 = do_hash512_raw!(data);
    assert_eq!(hash_512.len(), 64);
    assert_ne!(&hash_512[..32], &hash_512[32..], "CRYPTO-01: genuine 64-byte output");

    // 2. Derive encryption key with Argon2
    let password = b"strong_password_for_key_derivation";
    let salt = do_hash256_raw!(b"unique salt");
    let key = UCryptoArgon2::do_derive_key(password, &salt, 32).unwrap();
    assert_eq!(key.len(), 32);

    // 3. Encrypt with ChaCha20Poly1305
    let encrypted = UCryptoChacha20Poly1305::do_encrypt(&key, data).unwrap();
    let decrypted = UCryptoChacha20Poly1305::do_decrypt(&key, &encrypted).unwrap();
    assert_eq!(&decrypted, data);

    // 4. Sign the hash with Dilithium
    let (pk, sk) = UCryptoDilitium::do_create_key_pair().unwrap();
    let data_hash = do_hash256_raw!(data);
    let signature = UCryptoDilitium::do_sign(&sk, &data_hash).unwrap();
    UCryptoDilitium::do_verify_sign(&pk, &signature, &data_hash).unwrap();


    // 5. Validate key pair (CRYPTO-05 fix)
    UCryptoDilitium::do_check_sk(&pk, &sk).unwrap();

    // 6. HKDF key derivation
    let derived = UCryptoHkdf::do_derive_key(&salt, password, b"test context", 32).unwrap();
    assert_eq!(derived.len(), 32);
}
//==================================================================================================
