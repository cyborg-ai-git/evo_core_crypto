//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use argon2::Argon2;
use evo_core_log::*;
use evo_framework::EnumError;
use rand::{Rng};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
//==================================================================================================
pub struct UCryptoArgon2;
//--------------------------------------------------------------------------------------------------
impl UCryptoArgon2 {
    /// Hash a password using Argon2id with a random 32-byte salt.
    /// Returns salt || hash (32 + 32 = 64 bytes).
    pub fn do_hash_password(password: &[u8]) -> Result<Vec<u8>, EnumError> {
        let mut rng = rand::rng();
        let mut salt = [0u8; 32];
        rng.fill(&mut salt);

        let mut hash_output = [0u8; 32];
        let argon2 = Argon2::default();

        match argon2.hash_password_into(password, &salt, &mut hash_output) {
            Ok(()) => {
                let mut result = salt.to_vec();
                result.extend_from_slice(&hash_output);
                hash_output.zeroize();
                Ok(result)
            }
            Err(e) => {
                hash_output.zeroize();
                error!("Argon2 hash failed: {}", e);
                Err(EnumError::NotValidData)
            }
        }
    }

    /// Verify a password against a hash (salt || hash format, 64 bytes).
    pub fn do_verify_password(password: &[u8], hash_data: &[u8]) -> Result<bool, EnumError> {
        if hash_data.len() != 64 {
            error!(
                "Invalid hash data length: must be 64 bytes, got {}",
                hash_data.len()
            );

            return Err(EnumError::NotValidData);
        }

        let (salt, expected_hash) = hash_data.split_at(32);
        let mut hash_output = [0u8; 32];
        let argon2 = Argon2::default();

        match argon2.hash_password_into(password, salt, &mut hash_output) {
            Ok(()) => {
                let result = hash_output.ct_eq(expected_hash).into();
                hash_output.zeroize();
                Ok(result)
            }
            Err(e) => {
                hash_output.zeroize();
                error!("Argon2 verify failed: {}", e);
                Err(EnumError::NotValidData)
            }
        }
    }

    /// Derive a key from a password and salt using Argon2id.
    /// Salt must be at least 8 bytes. Key length must be at least 4 bytes.
    pub fn do_derive_key(password: &[u8], salt: &[u8], key_len: usize) -> Result<Vec<u8>, EnumError> {
        if salt.len() < 8 {
            error!(
                "Invalid salt length: must be at least 8 bytes, got {}",
                salt.len()
            );
            return Err(EnumError::NotValidData);
        }

        if key_len < 4 {
            error!("Invalid key length: must be at least 4 bytes, got {}", key_len);
            return Err(EnumError::NotValidData);
        }

        let mut output = vec![0u8; key_len];
        let argon2 = Argon2::default();

        match argon2.hash_password_into(password, salt, &mut output) {
            Ok(()) => Ok(output),
            Err(e) => {
                error!("Argon2 key derivation failed: {}", e);
                Err(EnumError::NotValidData)
            }
        }
    }
}
//==================================================================================================
