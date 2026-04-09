//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use evo_core_crypto_rust::*;
    use evo_core_log::*;
    use evo_framework::*;

    #[test]
    fn test_u_crypto_argon2_hash_password() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let password = b"my_secure_password";
        let hash_data = UCryptoArgon2::do_hash_password(password)?;

        assert_eq!(hash_data.len(), 64);
        debug!("hash_data length: {}", hash_data.len());

        Ok(())
    }

    #[test]
    fn test_u_crypto_argon2_verify_password() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let password = b"my_secure_password";
        let hash_data = UCryptoArgon2::do_hash_password(password)?;

        let is_valid = UCryptoArgon2::do_verify_password(password, &hash_data)?;
        assert!(is_valid);
        debug!("password verification: {}", is_valid);

        let wrong_password = b"wrong_password";
        let is_valid_wrong = UCryptoArgon2::do_verify_password(wrong_password, &hash_data)?;
        assert!(!is_valid_wrong);
        debug!("wrong password verification: {}", is_valid_wrong);

        Ok(())
    }

    #[test]
    fn test_u_crypto_argon2_derive_key() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let password = b"my_secure_password";
        let salt = [0u8; 32];
        let key = UCryptoArgon2::do_derive_key(password, &salt, 32)?;

        assert_eq!(key.len(), 32);
        debug!("derived key length: {}", key.len());

        let key_2 = UCryptoArgon2::do_derive_key(password, &salt, 32)?;
        assert_eq!(key, key_2);
        debug!("deterministic derivation verified");

        Ok(())
    }

    #[test]
    fn test_u_crypto_argon2_unique_salt() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let password = b"my_secure_password";
        let hash_1 = UCryptoArgon2::do_hash_password(password)?;
        let hash_2 = UCryptoArgon2::do_hash_password(password)?;

        assert_ne!(hash_1, hash_2);
        debug!("unique salt produces different hashes");

        let is_valid_1 = UCryptoArgon2::do_verify_password(password, &hash_1)?;
        let is_valid_2 = UCryptoArgon2::do_verify_password(password, &hash_2)?;
        assert!(is_valid_1);
        assert!(is_valid_2);

        Ok(())
    }

    #[test]
    fn test_u_crypto_argon2_derive_key_different_lengths() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let password = b"my_secure_password";
        let salt = [1u8; 32];

        let key_32 = UCryptoArgon2::do_derive_key(password, &salt, 32)?;
        assert_eq!(key_32.len(), 32);

        let key_64 = UCryptoArgon2::do_derive_key(password, &salt, 64)?;
        assert_eq!(key_64.len(), 64);

        debug!("derived keys with different lengths verified");

        Ok(())
    }

    #[test]
    fn test_u_crypto_argon2_invalid_hash_data() {
        let password = b"my_secure_password";
        let invalid_hash = vec![0u8; 32];

        let result = UCryptoArgon2::do_verify_password(password, &invalid_hash);
        assert!(result.is_err());
    }

    #[test]
    fn test_u_crypto_argon2_invalid_salt_length() {
        let password = b"my_secure_password";
        let short_salt = [0u8; 4];

        let result = UCryptoArgon2::do_derive_key(password, &short_salt, 32);
        assert!(result.is_err());
    }
}
//==================================================================================================
