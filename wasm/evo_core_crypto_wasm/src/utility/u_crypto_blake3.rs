//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use evo_framework::{TypeID, EnumError};
use evo_core_log::*;
use subtle::ConstantTimeEq;
//==================================================================================================
#[macro_export]
macro_rules! do_hash256 {
    ($input:expr) => {
        UCryptoShaBlake3::do_hash256($input)
    };
}

// Macro to hash raw bytes using SHA-256.
//
// This macro is a convenient wrapper around `UCryptographySha::do_sha256_raw`.
#[macro_export]
macro_rules! do_hash256_raw {
    ($input:expr) => {
        UCryptoShaBlake3::do_hash256_raw($input)
    };
}

// Macro to hash a string using SHA-512.
//
// This macro is a convenient wrapper around `UCryptographySha::do_sha512`.
#[macro_export]
macro_rules! do_hash512 {
    ($input:expr) => {
        UCryptoShaBlake3::do_hash512($input)
    };
}

// Macro to hash raw bytes using SHA-512.
//
// This macro is a convenient wrapper around `UCryptographySha::do_sha512_raw`.
#[macro_export]
macro_rules! do_hash512_raw {
    ($input:expr) => {
        UCryptoShaBlake3::do_hash512_raw($input)
    };
}

// Main struct providing SHA-256 and SHA-512 hashing functionality.
//
// This struct provides static methods to compute SHA-256 and SHA-512 hashes
// from both string and raw byte inputs.
//==================================================================================================




#[derive(Debug)]
pub struct UCryptoShaBlake3;

impl UCryptoShaBlake3 {
    /// Verifies that a given hash matches the SHA-256 hash of a public key.
    ///
    /// # Arguments
    /// * `hash` - Expected SHA-256 hash value
    /// * `pk` - Public key to verify
    #[inline(always)]
    pub fn do_check_hash_256(data: &[u8], hash: &[u8]) -> Result<(), EnumError> {
        let computed = do_hash256_raw!(data);

        if computed.ct_eq(hash).into() {
            return Ok(());
        }

        Err(EnumError::NotValidData)
    }


    // Computes the SHA-256 hash of a string input.
    //
    // This method converts the input string to bytes and then computes its SHA-256 hash.
    //
    // # Arguments
    //
    // * `input` - The input string to hash
    //
    // # Returns
    //
    // A 32-byte array containing the SHA-256 hash
    #[inline(always)]
    pub fn do_hash256(input: &str) -> [u8; 32] {
        Self::do_hash256_raw(input.as_bytes())
    }

    // Computes the SHA-256 hash of raw bytes.
    //
    // # Arguments
    //
    // * `input` - The input bytes to hash
    //
    // # Returns
    //
    // A 32-byte array containing the SHA-256 hash
    #[inline(always)]
    pub fn do_hash256_raw(input: &[u8]) -> [u8; 32] {
        let hash = blake3::hash(input);
        hash.as_bytes().clone()
    }

    // Computes the SHA-512 hash of a string input.
    //
    // This method converts the input string to bytes and then computes its SHA-512 hash.
    //
    // # Arguments
    //
    // * `input` - The input string to hash
    //
    // # Returns
    //
    // A 64-byte array containing the SHA-512 hash
    #[inline(always)]
    pub fn do_hash512(input: &str) -> [u8; 64] {
        Self::do_hash512_raw(input.as_bytes())
    }

    // Computes the SHA-512 hash of raw bytes.
    //
    // # Arguments
    //
    // * `input` - The input bytes to hash
    //
    // # Returns
    //
    // A 64-byte array containing the SHA-512 hash
    #[inline(always)]
    pub fn do_hash512_raw(input: &[u8]) -> [u8; 64] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(input);
        let mut output = [0u8; 64];
        let mut output_reader = hasher.finalize_xof();
        output_reader.fill(&mut output);
        output
    }
    

    // Computes the SHA-512 hash of raw bytes.
    //
    // # Arguments
    //
    // * `input` - The input bytes to hash
    //
    // # Returns
    //
    // A 64-byte array containing the SHA-512 hash
    pub fn do_id_merge(id_0:TypeID, id_1:TypeID) -> TypeID {

        let mut id_merge = [0u8; 64];
        id_merge[..32].copy_from_slice(&id_0 );
        id_merge[32..].copy_from_slice(&id_1);
        Self::do_hash256_raw(&id_merge)

    }
    // Computes the SHA-512 hash of raw bytes.
    //
    // # Arguments
    //
    // * `input` - The input bytes to hash
    //
    // # Returns
    //
    // A 64-byte array containing the SHA-512 hash
    pub fn do_id_merge_2(id_0:TypeID, id_1:TypeID,id_2:TypeID) -> TypeID {

        let mut id_merge = [0u8;96];
        id_merge[..32].copy_from_slice(&id_0 );
        id_merge[32..64].copy_from_slice(&id_1);
        id_merge[64..].copy_from_slice(&id_2);
        Self::do_hash256_raw(&id_merge)

    }

}
//==================================================================================================