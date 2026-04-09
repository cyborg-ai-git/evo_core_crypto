//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
#[cfg(test)]
mod tests {
    use evo_core_crypto_rust::*;
    use evo_core_log::*;
    use evo_framework::*;

    #[test]
    fn test_u_crypto_hkdf_extract() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let salt = [0u8; 32];
        let ikm = b"input keying material";
        let prk = UCryptoHkdf::do_extract(&salt, ikm);

        assert_eq!(prk.len(), 32);
        debug!("PRK length: {}", prk.len());

        // Deterministic: same input produces same PRK
        let prk_2 = UCryptoHkdf::do_extract(&salt, ikm);
        assert_eq!(prk, prk_2);
        debug!("deterministic extract verified");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_extract_different_salts() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let ikm = b"input keying material";
        let prk_1 = UCryptoHkdf::do_extract(&[1u8; 32], ikm);
        let prk_2 = UCryptoHkdf::do_extract(&[2u8; 32], ikm);

        assert_ne!(prk_1, prk_2);
        debug!("different salts produce different PRKs");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_extract_empty_salt() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let ikm = b"input keying material";
        let prk = UCryptoHkdf::do_extract(&[], ikm);

        assert_eq!(prk.len(), 32);
        debug!("empty salt extract verified");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_extract_non_32_byte_salt() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let ikm = b"input keying material";
        let short_salt = [1u8; 16];
        let long_salt = [2u8; 64];

        let prk_short = UCryptoHkdf::do_extract(&short_salt, ikm);
        let prk_long = UCryptoHkdf::do_extract(&long_salt, ikm);

        assert_eq!(prk_short.len(), 32);
        assert_eq!(prk_long.len(), 32);
        assert_ne!(prk_short, prk_long);
        debug!("non-32-byte salt handling verified");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_expand() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let prk = [42u8; 32];
        let info = b"application context";

        let okm_32 = UCryptoHkdf::do_expand(&prk, info, 32)?;
        assert_eq!(okm_32.len(), 32);
        debug!("expand to 32 bytes verified");

        let okm_64 = UCryptoHkdf::do_expand(&prk, info, 64)?;
        assert_eq!(okm_64.len(), 64);
        debug!("expand to 64 bytes verified");

        // First 32 bytes should match single-block expansion
        assert_eq!(&okm_64[..32], &okm_32[..32]);
        debug!("multi-block expansion consistency verified");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_expand_different_info() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let prk = [42u8; 32];
        let okm_1 = UCryptoHkdf::do_expand(&prk, b"info_1", 32)?;
        let okm_2 = UCryptoHkdf::do_expand(&prk, b"info_2", 32)?;

        assert_ne!(okm_1, okm_2);
        debug!("different info produces different OKM");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_derive_key() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let salt = [0u8; 32];
        let ikm = b"input keying material";
        let info = b"application context";

        let key = UCryptoHkdf::do_derive_key(&salt, ikm, info, 32)?;
        assert_eq!(key.len(), 32);
        debug!("derive_key 32 bytes verified");

        // Deterministic
        let key_2 = UCryptoHkdf::do_derive_key(&salt, ikm, info, 32)?;
        assert_eq!(key, key_2);
        debug!("deterministic derive_key verified");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_derive_key_various_lengths() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let salt = [0u8; 32];
        let ikm = b"input keying material";
        let info = b"application context";

        let key_16 = UCryptoHkdf::do_derive_key(&salt, ikm, info, 16)?;
        assert_eq!(key_16.len(), 16);

        let key_48 = UCryptoHkdf::do_derive_key(&salt, ikm, info, 48)?;
        assert_eq!(key_48.len(), 48);

        let key_128 = UCryptoHkdf::do_derive_key(&salt, ikm, info, 128)?;
        assert_eq!(key_128.len(), 128);

        debug!("various output lengths verified");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_derive_key_with_chacha20() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        // Derive a 32-byte key and use it with ChaCha20Poly1305
        let salt = b"my application salt value here!!";
        let ikm = b"shared secret from key exchange";
        let info = b"encryption key v1";

        let derived_key = UCryptoHkdf::do_derive_key(salt, ikm, info, 32)?;
        assert_eq!(derived_key.len(), 32);

        let plaintext = b"hello world";
        let encrypted = UCryptoChacha20Poly1305::do_encrypt(&derived_key, plaintext)?;
        let decrypted = UCryptoChacha20Poly1305::do_decrypt(&derived_key, &encrypted)?;
        assert_eq!(decrypted, plaintext);
        debug!("HKDF derived key works with ChaCha20Poly1305");

        Ok(())
    }

    #[test]
    fn test_u_crypto_hkdf_invalid_prk_length() {
        let short_prk = [0u8; 16];
        let result = UCryptoHkdf::do_expand(&short_prk, b"info", 32);
        assert!(result.is_err());
    }

    #[test]
    fn test_u_crypto_hkdf_zero_output_length() {
        let prk = [0u8; 32];
        let result = UCryptoHkdf::do_expand(&prk, b"info", 0);
        assert!(result.is_err());
    }

    #[test]
    fn test_u_crypto_hkdf_max_output_length() {
        let prk = [0u8; 32];
        // 255 * 32 = 8160 is the max
        let result = UCryptoHkdf::do_expand(&prk, b"info", 8160);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), 8160);

        // 8161 should fail
        let result_fail = UCryptoHkdf::do_expand(&prk, b"info", 8161);
        assert!(result_fail.is_err());
    }
}
//==================================================================================================
