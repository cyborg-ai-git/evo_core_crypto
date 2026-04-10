//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
//! BLAKE3-based HMAC (Hash-based Message Authentication Code) implementation.
//!
//! This module provides HMAC functionality using BLAKE3 keyed hash as the underlying
//! PRF (Pseudo-Random Function), following the standard HMAC construction pattern.
//==================================================================================================
use blake3::keyed_hash;
use evo_framework::EnumError;
use evo_core_log::*;
use subtle::ConstantTimeEq;
//==================================================================================================
/// BLAKE3-based HMAC key size (32 bytes / 256 bits)
pub const HMAC_KEY_SIZE: usize = 32;

/// BLAKE3 HMAC output size (32 bytes / 256 bits)
pub const HMAC_OUTPUT_SIZE: usize = 32;
//==================================================================================================
#[macro_export]
macro_rules! do_hmac_blake3 {
    ($key:expr, $data:expr) => {
        UCryptoBlake3Hmac::do_compute($key, $data)
    };
}

#[macro_export]
macro_rules! do_hmac_blake3_verify {
    ($key:expr, $data:expr, $expected:expr) => {
        UCryptoBlake3Hmac::do_verify($key, $data, $expected)
    };
}
//==================================================================================================
/// BLAKE3-based HMAC implementation.
#[derive(Debug, Clone)]
pub struct UCryptoBlake3Hmac;

impl UCryptoBlake3Hmac {
    /// Computes HMAC using BLAKE3 keyed hash.
    ///
    /// # Arguments
    /// * `key` - Secret key (any length)
    /// * `data` - Message data to authenticate
    ///
    /// # Returns
    /// Result containing 32-byte HMAC output or error
    #[inline(always)]
    pub fn do_compute(key: &[u8], data: &[u8]) -> Result<[u8; HMAC_OUTPUT_SIZE], EnumError> {
        if key.is_empty() {
            error!("UCryptoBlake3Hmac: key cannot be empty");
            return Err(EnumError::NotValidData);
        }

        let normalized_key = Self::normalize_key(key);
        let hmac = *keyed_hash(&normalized_key, data).as_bytes();
        
        Ok(hmac)
    }

    /// Verifies an HMAC tag using constant-time comparison.
    ///
    /// # Arguments
    /// * `key` - Secret key
    /// * `data` - Message data
    /// * `expected` - Expected HMAC tag to verify against
    ///
    /// # Returns
    /// `Ok(())` if verification succeeds, `Err(EnumError)` otherwise
    #[inline(always)]
    pub fn do_verify(key: &[u8], data: &[u8], expected: &[u8]) -> Result<(), EnumError> {
        if key.is_empty() {
            error!("UCryptoBlake3Hmac: key cannot be empty for verification");
            return Err(EnumError::NotValidData);
        }

        if expected.len() != HMAC_OUTPUT_SIZE {
            error!(
                "UCryptoBlake3Hmac: invalid HMAC length: got {}, expected {}",
                expected.len(),
                HMAC_OUTPUT_SIZE
            );
            return Err(EnumError::NotValidData);
        }

        let computed = Self::do_compute(key, data)?;

        if computed.ct_eq(expected).into() {
            Ok(())
        } else {
            Err(EnumError::NotValidData)
        }
    }

    /// Normalizes the key to exactly 32 bytes.
    #[inline(always)]
    fn normalize_key(key: &[u8]) -> [u8; HMAC_KEY_SIZE] {
        let mut normalized = [0u8; HMAC_KEY_SIZE];

        if key.len() >= HMAC_KEY_SIZE {
            let hashed = blake3::hash(key);
            normalized.copy_from_slice(hashed.as_bytes());
        } else {
            normalized[..key.len()].copy_from_slice(key);
        }

        normalized
    }

    /// Derives a sub-key from a master key and context.
    pub fn do_derive_key(
        master_key: &[u8],
        context: &str,
        data: &[u8],
    ) -> Result<[u8; HMAC_OUTPUT_SIZE], EnumError> {
        if master_key.is_empty() {
            error!("UCryptoBlake3Hmac: master key cannot be empty");
            return Err(EnumError::NotValidData);
        }

        let mut combined = Vec::with_capacity(context.len() + data.len());
        combined.extend_from_slice(context.as_bytes());
        combined.extend_from_slice(data);

        Self::do_compute(master_key, &combined)
    }

    /// Creates an authentication tag for streaming data.
    pub fn do_compute_streaming(
        key: &[u8],
        chunks: &[&[u8]],
    ) -> Result<[u8; HMAC_OUTPUT_SIZE], EnumError> {
        if key.is_empty() {
            error!("UCryptoBlake3Hmac: key cannot be empty for streaming HMAC");
            return Err(EnumError::NotValidData);
        }

        let mut hasher = blake3::Hasher::new_keyed(&Self::normalize_key(key).into());

        for chunk in chunks {
            hasher.update(chunk);
        }

        Ok(*hasher.finalize().as_bytes())
    }
}
//==================================================================================================
