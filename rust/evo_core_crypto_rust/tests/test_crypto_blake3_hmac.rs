//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
//! Comprehensive tests for BLAKE3 HMAC implementation.
//==================================================================================================
#[cfg(test)]
mod tests {
    use evo_core_crypto_rust::{
        UCryptoBlake3Hmac, UCryptoRandom,
        do_hmac_blake3, do_hmac_blake3_verify,
    };
    use evo_framework::EnumError;

    // ========================================================================
    // Basic Functionality Tests
    // ========================================================================

    #[test]
    fn test_hmac_basic_computation() -> Result<(), EnumError> {
        let key = [0x00u8; 32];
        let data = b"test message";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data)?;
        assert_eq!(hmac.len(), 32, "HMAC output must be 32 bytes");
        Ok(())
    }

    #[test]
    fn test_hmac_deterministic_output() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let data = b"deterministic test data";
        let hmac1 = UCryptoBlake3Hmac::do_compute(&key, data)?;
        let hmac2 = UCryptoBlake3Hmac::do_compute(&key, data)?;
        assert_eq!(hmac1, hmac2, "HMAC must be deterministic");
        Ok(())
    }

    #[test]
    fn test_hmac_key_variation() -> Result<(), EnumError> {
        let key1 = [0x01u8; 32];
        let key2 = [0x02u8; 32];
        let data = b"same message";
        let hmac1 = UCryptoBlake3Hmac::do_compute(&key1, data)?;
        let hmac2 = UCryptoBlake3Hmac::do_compute(&key2, data)?;
        assert_ne!(hmac1, hmac2, "Different keys must produce different HMACs");
        Ok(())
    }

    #[test]
    fn test_hmac_data_variation() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let data1 = b"message one";
        let data2 = b"message two";
        let hmac1 = UCryptoBlake3Hmac::do_compute(&key, data1)?;
        let hmac2 = UCryptoBlake3Hmac::do_compute(&key, data2)?;
        assert_ne!(hmac1, hmac2, "Different messages must produce different HMACs");
        Ok(())
    }

    // ========================================================================
    // Verification Tests
    // ========================================================================

    #[test]
    fn test_hmac_verify_valid() -> Result<(), EnumError> {
        let key = [0xABu8; 32];
        let data = b"message to verify";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data)?;
        UCryptoBlake3Hmac::do_verify(&key, data, &hmac)?;
        Ok(())
    }

    #[test]
    fn test_hmac_verify_invalid_tag() -> Result<(), EnumError> {
        let key = [0xABu8; 32];
        let data = b"message to verify";
        let mut invalid_hmac = [0x00u8; 32];
        invalid_hmac[0] = 0xFF;
        let result = UCryptoBlake3Hmac::do_verify(&key, data, &invalid_hmac);
        assert!(result.is_err(), "Invalid HMAC tag must fail verification");
        Ok(())
    }

    #[test]
    fn test_hmac_verify_wrong_data() -> Result<(), EnumError> {
        let key = [0xABu8; 32];
        let data_original = b"original message";
        let data_tampered = b"tampered message";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data_original)?;
        let result = UCryptoBlake3Hmac::do_verify(&key, data_tampered, &hmac);
        assert!(result.is_err(), "Verification must fail when data is tampered");
        Ok(())
    }

    #[test]
    fn test_hmac_verify_wrong_key() -> Result<(), EnumError> {
        let key_original = [0xABu8; 32];
        let key_wrong = [0xCDu8; 32];
        let data = b"same message";
        let hmac = UCryptoBlake3Hmac::do_compute(&key_original, data)?;
        let result = UCryptoBlake3Hmac::do_verify(&key_wrong, data, &hmac);
        assert!(result.is_err(), "Verification must fail with wrong key");
        Ok(())
    }

    #[test]
    fn test_hmac_verify_invalid_length() -> Result<(), EnumError> {
        let key = [0xABu8; 32];
        let data = b"test";
        let short_hmac = vec![0x00u8; 16];
        let result_short = UCryptoBlake3Hmac::do_verify(&key, data, &short_hmac);
        assert!(result_short.is_err(), "Too short HMAC must fail verification");
        let long_hmac = vec![0x00u8; 64];
        let result_long = UCryptoBlake3Hmac::do_verify(&key, data, &long_hmac);
        assert!(result_long.is_err(), "Too long HMAC must fail verification");
        Ok(())
    }

    // ========================================================================
    // Edge Cases: Empty Inputs
    // ========================================================================

    #[test]
    fn test_hmac_empty_key_compute() {
        let key = b"";
        let data = b"test message";
        let result = UCryptoBlake3Hmac::do_compute(key, data);
        assert!(result.is_err(), "Empty key must fail");
    }

    #[test]
    fn test_hmac_empty_key_verify() {
        let key = b"";
        let data = b"test message";
        let hmac = [0x00u8; 32];
        let result = UCryptoBlake3Hmac::do_verify(key, data, &hmac);
        assert!(result.is_err(), "Empty key must fail verification");
    }

    // ========================================================================
    // Edge Cases: Key Size Variation
    // ========================================================================

    #[test]
    fn test_hmac_16_byte_key() -> Result<(), EnumError> {
        let key = vec![0x42u8; 16];
        let data = b"test with 16-byte key";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data)?;
        UCryptoBlake3Hmac::do_verify(&key, data, &hmac)?;
        Ok(())
    }

    #[test]
    fn test_hmac_64_byte_key() -> Result<(), EnumError> {
        let key = vec![0x99u8; 64];
        let data = b"test with 64-byte key";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data)?;
        UCryptoBlake3Hmac::do_verify(&key, data, &hmac)?;
        Ok(())
    }

    #[test]
    fn test_hmac_100_byte_key() -> Result<(), EnumError> {
        let key = vec![0x77u8; 100];
        let data = b"test with 100-byte key";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data)?;
        UCryptoBlake3Hmac::do_verify(&key, data, &hmac)?;
        Ok(())
    }

    // ========================================================================
    // Streaming HMAC Tests
    // ========================================================================

    #[test]
    fn test_hmac_streaming_basic() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let chunks: [&[u8]; 3] = [b"chunk1", b"chunk2", b"chunk3"];
        let hmac_stream = UCryptoBlake3Hmac::do_compute_streaming(&key, &chunks)?;
        let hmac_single = UCryptoBlake3Hmac::do_compute(&key, b"chunk1chunk2chunk3")?;
        assert_eq!(hmac_stream, hmac_single, "Streaming must equal combined");
        Ok(())
    }

    #[test]
    fn test_hmac_streaming_single_chunk() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let chunks: [&[u8]; 1] = [b"single chunk"];
        let hmac_stream = UCryptoBlake3Hmac::do_compute_streaming(&key, &chunks)?;
        let hmac_single = UCryptoBlake3Hmac::do_compute(&key, b"single chunk")?;
        assert_eq!(hmac_stream, hmac_single);
        Ok(())
    }

    #[test]
    fn test_hmac_streaming_two_chunks() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let chunks: [&[u8]; 2] = [b"part1", b"part2"];
        let hmac_stream = UCryptoBlake3Hmac::do_compute_streaming(&key, &chunks)?;
        let hmac_single = UCryptoBlake3Hmac::do_compute(&key, b"part1part2")?;
        assert_eq!(hmac_stream, hmac_single);
        Ok(())
    }

    #[test]
    fn test_hmac_streaming_empty_key() {
        let key: &[u8] = &[];
        let chunks: [&[u8]; 2] = [b"chunk1", b"chunk2"];
        let result = UCryptoBlake3Hmac::do_compute_streaming(key, &chunks);
        assert!(result.is_err(), "Empty key must fail streaming HMAC");
    }

    // ========================================================================
    // Key Derivation Tests
    // ========================================================================

    #[test]
    fn test_hmac_derive_key_basic() -> Result<(), EnumError> {
        let master_key = [0xDEu8; 32];
        let derived = UCryptoBlake3Hmac::do_derive_key(&master_key, "signing", b"important message")?;
        assert_eq!(derived.len(), 32);
        Ok(())
    }

    #[test]
    fn test_hmac_derive_key_deterministic() -> Result<(), EnumError> {
        let master_key = [0xDEu8; 32];
        let derived1 = UCryptoBlake3Hmac::do_derive_key(&master_key, "signing", b"data")?;
        let derived2 = UCryptoBlake3Hmac::do_derive_key(&master_key, "signing", b"data")?;
        assert_eq!(derived1, derived2, "Key derivation must be deterministic");
        Ok(())
    }

    #[test]
    fn test_hmac_derive_key_different_contexts() -> Result<(), EnumError> {
        let master_key = [0xDEu8; 32];
        let derived1 = UCryptoBlake3Hmac::do_derive_key(&master_key, "context1", b"same data")?;
        let derived2 = UCryptoBlake3Hmac::do_derive_key(&master_key, "context2", b"same data")?;
        assert_ne!(derived1, derived2, "Different contexts must produce different keys");
        Ok(())
    }

    #[test]
    fn test_hmac_derive_key_empty_master() {
        let master_key = b"";
        let result = UCryptoBlake3Hmac::do_derive_key(master_key, "context", b"data");
        assert!(result.is_err(), "Empty master key must fail");
    }

    // ========================================================================
    // Macro Tests
    // ========================================================================

    #[test]
    fn test_hmac_compute_macro() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let data = b"macro test";
        let hmac_fn = UCryptoBlake3Hmac::do_compute(&key, data)?;
        let hmac_macro = do_hmac_blake3!(&key, data)?;
        assert_eq!(hmac_fn, hmac_macro, "Macro must match function");
        Ok(())
    }

    #[test]
    fn test_hmac_verify_macro_valid() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let data = b"verify macro test";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data)?;
        do_hmac_blake3_verify!(&key, data, &hmac)?;
        Ok(())
    }

    #[test]
    fn test_hmac_verify_macro_invalid() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let data = b"verify macro test";
        let invalid = [0xFFu8; 32];
        let result = do_hmac_blake3_verify!(&key, data, &invalid);
        assert!(result.is_err());
        Ok(())
    }

    // ========================================================================
    // Integration Tests
    // ========================================================================

    #[test]
    fn test_hmac_with_random_key() -> Result<(), EnumError> {
        let key = UCryptoRandom::do_generate();
        let data = b"data authenticated with random key";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data)?;
        UCryptoBlake3Hmac::do_verify(&key, data, &hmac)?;
        Ok(())
    }

    #[test]
    fn test_hmac_vec_output() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let data = b"test for vec conversion";
        let hmac = UCryptoBlake3Hmac::do_compute(&key, data)?;
        let vec: Vec<u8> = hmac.to_vec();
        assert_eq!(vec.len(), 32);
        assert_eq!(vec.as_slice(), &hmac[..]);
        Ok(())
    }

    // ========================================================================
    // Large Data Tests
    // ========================================================================

    #[test]
    fn test_hmac_large_data() -> Result<(), EnumError> {
        let key = [0x01u8; 32];
        let data = vec![0x42u8; 1_000_000];
        let hmac = UCryptoBlake3Hmac::do_compute(&key, &data)?;
        assert_eq!(hmac.len(), 32);
        UCryptoBlake3Hmac::do_verify(&key, &data, &hmac)?;
        Ok(())
    }

    // ========================================================================
    // Collision Resistance Tests (Statistical)
    // ========================================================================

    #[test]
    fn test_hmac_no_collision_small_set() -> Result<(), EnumError> {
        use std::collections::HashSet;
        let mut seen_hmacs: HashSet<String> = HashSet::new();
        for i in 0u32..1000 {
            let key = [0x01u8; 32];
            let data = i.to_le_bytes();
            let hmac = UCryptoBlake3Hmac::do_compute(&key, &data)?;
            let hex = hmac.iter().map(|b| format!("{:02x}", b)).collect::<String>();
            assert!(seen_hmacs.insert(hex), "Collision detected at iteration {}", i);
        }
        Ok(())
    }
}
//==================================================================================================
