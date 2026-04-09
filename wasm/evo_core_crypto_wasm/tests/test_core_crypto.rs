//==================================================================================================
// CyborgAI - Master Peer Connection Tests for WASM
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
//! Test module for master peer connection and agent flow in WASM environment
//! Based on starter/evo_core_app_cli/rust/evo_core_app_cli_rust/examples/example_no_gui_agent.rs
//!
//! Run with: cargo make tests (headless) or cargo make tests_browser (browser)
#![cfg(target_arch = "wasm32")]

use wasm_bindgen_test::*;


use evo_framework::*;

use std::sync::{Arc, LazyLock};
use evo_core_crypto_wasm::{UCryptoArgon2, UCryptoHkdf, UCryptoDilitium, UCryptoKyber, UCryptoRandom};

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

//==================================================================================================


//==================================================================================================
// WASM Tests
//==================================================================================================

#[wasm_bindgen_test]
async fn test_core_crypto() {
    web_sys::console::log_1(&"🚀 Starting  test".into());

    UCryptoKyber::do_create_key_pair().unwrap();
    UCryptoDilitium::do_create_key_pair().unwrap();
    UCryptoRandom::do_generate();


    web_sys::console::log_1(&"✅ Test completed".into());
}

#[wasm_bindgen_test]
async fn test_core_crypto_argon2() {
    web_sys::console::log_1(&"🚀 Starting argon2 test".into());

    let password = b"my_secure_password";
    let hash_data = UCryptoArgon2::do_hash_password(password).unwrap();
    assert_eq!(hash_data.len(), 64);

    let is_valid = UCryptoArgon2::do_verify_password(password, &hash_data).unwrap();
    assert!(is_valid);

    let wrong_password = b"wrong_password";
    let is_valid_wrong = UCryptoArgon2::do_verify_password(wrong_password, &hash_data).unwrap();
    assert!(!is_valid_wrong);

    let salt = [0u8; 32];
    let key = UCryptoArgon2::do_derive_key(password, &salt, 32).unwrap();
    assert_eq!(key.len(), 32);

    web_sys::console::log_1(&"✅ Argon2 test completed".into());
}

#[wasm_bindgen_test]
async fn test_core_crypto_hkdf() {
    web_sys::console::log_1(&"🚀 Starting hkdf test".into());

    let salt = [0u8; 32];
    let ikm = b"input keying material";
    let info = b"application context";

    let prk = UCryptoHkdf::do_extract(&salt, ikm);
    assert_eq!(prk.len(), 32);

    let okm = UCryptoHkdf::do_expand(&prk, info, 64).unwrap();
    assert_eq!(okm.len(), 64);

    let key = UCryptoHkdf::do_derive_key(&salt, ikm, info, 32).unwrap();
    assert_eq!(key.len(), 32);

    // Deterministic
    let key_2 = UCryptoHkdf::do_derive_key(&salt, ikm, info, 32).unwrap();
    assert_eq!(key, key_2);

    web_sys::console::log_1(&"✅ HKDF test completed".into());
}
