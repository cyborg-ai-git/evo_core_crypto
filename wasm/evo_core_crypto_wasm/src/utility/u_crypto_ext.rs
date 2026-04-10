//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use evo_core_log::error;
//==================================================================================================

// Extension trait providing foundation methods for hash results.
//
// This trait is implemented for both HASH-256 ([u8; 32]) and HASH-512 ([u8; 64]) hash results
// and provides methods to convert the hash to different formats.
pub trait UCryptoExt {
    // Converts the hash to a hexadecimal string representation.
    fn to_hex(&self) -> String;

    // Converts the hash to a vector of bytes.
    fn to_vec(&self) -> Vec<u8>;

    // Converts the first 8 bytes of the hash to a u64 value.
    //
    // This method takes the first 8 bytes of the hash and interprets them
    // as a big-endian u64 value.
    fn to_u64(&self) -> u64;
}
//--------------------------------------------------------------------------------------------------
impl UCryptoExt for [u8; 64] {
    fn to_hex(&self) -> String {
        self.iter()
            .map(|byte| format!("{:02x}", byte))
            .collect::<String>()
    }

    fn to_vec(&self) -> Vec<u8> {
        self.to_owned().into()
    }

    fn to_u64(&self) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self[0..8]);
        u64::from_be_bytes(bytes)
    }
}
//--------------------------------------------------------------------------------------------------
impl UCryptoExt for Vec<u8> {
    fn to_hex(&self) -> String {
        self.iter()
            .map(|byte| format!("{:02x}", byte))
            .collect::<String>()
    }

    fn to_vec(&self) -> Vec<u8> {
        self.to_owned().into()
    }

    fn to_u64(&self) -> u64 {
        if self.len() < 8 {
            error!(
                "Cannot convert to u64: insufficient bytes (got {}, need 8)",
                self.len()
            );
            return 0;
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self[0..8]);
        u64::from_be_bytes(bytes)
    }
}
//==================================================================================================
