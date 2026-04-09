//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use evo_core_log::*;
use evo_framework::EnumError;
//==================================================================================================
// HKDF (HMAC-based Extract-and-Expand Key Derivation Function) using Blake3.
//
// Implements the extract-then-expand pattern from RFC 5869 using blake3 keyed hash
// as the PRF (replacing HMAC). Blake3 keyed hash provides a secure MAC suitable
// for replacing HMAC in the HKDF construction.
//
// - Extract: PRK = blake3::keyed_hash(salt_key, IKM)
// - Expand:  T(i) = blake3::keyed_hash(PRK, T(i-1) || info || [i])
//
// Maximum output length: 255 * 32 = 8160 bytes (per RFC 5869 convention).
//==================================================================================================
pub struct UCryptoHkdf;
//--------------------------------------------------------------------------------------------------
impl UCryptoHkdf {
    /// HKDF-Extract: Extract a pseudorandom key from input keying material.
    /// Uses blake3 keyed hash as the PRF (replacing HMAC).
    ///
    /// If salt is empty, a 32-byte zero key is used (per RFC 5869).
    /// If salt is not 32 bytes, it is hashed with blake3 to produce a 32-byte key.
    #[inline(always)]
    pub fn do_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
        let salt_key: [u8; 32] = if salt.is_empty() {
            [0u8; 32]
        } else if salt.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(salt);
            key
        } else {
            *blake3::hash(salt).as_bytes()
        };

        *blake3::keyed_hash(&salt_key, ikm).as_bytes()
    }

    /// HKDF-Expand: Expand a pseudorandom key to the desired output length.
    /// Uses blake3 keyed hash as the PRF (replacing HMAC).
    ///
    /// PRK must be exactly 32 bytes. Maximum output length is 8160 bytes (255 * 32).
    pub fn do_expand(prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, EnumError> {
        if prk.len() != 32 {
            error!("Invalid PRK length: must be 32 bytes, got {}", prk.len());
            return Err(EnumError::NotValidData);
        }

        if length == 0 {
            return Err(EnumError::NotValidData);
        }

        const HASH_LEN: usize = 32;
        const MAX_OUTPUT: usize = 255 * HASH_LEN;

        if length > MAX_OUTPUT {
            error!(
                "Output length too large: max {} bytes, got {}",
                MAX_OUTPUT, length
            );
            return Err(EnumError::NotValidData);
        }

        let mut prk_key = [0u8; 32];
        prk_key.copy_from_slice(prk);

        let n = (length + HASH_LEN - 1) / HASH_LEN;
        let mut okm = Vec::with_capacity(length);
        let mut t_prev = Vec::new();

        for i in 1..=n {
            let mut hasher = blake3::Hasher::new_keyed(&prk_key);
            hasher.update(&t_prev);
            hasher.update(info);
            hasher.update(&[i as u8]);
            let t_i = hasher.finalize();
            t_prev = t_i.as_bytes().to_vec();
            okm.extend_from_slice(t_i.as_bytes());
        }

        okm.truncate(length);
        Ok(okm)
    }

    /// HKDF Extract-and-Expand in one step.
    /// Derives key material from input keying material using salt and info context.
    ///
    /// Maximum output length is 8160 bytes (255 * 32).
    pub fn do_derive_key(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, EnumError> {
        let prk = Self::do_extract(salt, ikm);
        Self::do_expand(&prk, info, length)
    }
}
//==================================================================================================
