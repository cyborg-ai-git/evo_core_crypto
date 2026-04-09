//#=================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//#=================================================================================================
use chacha20poly1305::aead::OsRng;
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit},
};
use evo_core_log::*;
use evo_framework::EnumError;
//==================================================================================================
pub struct UCryptoChacha20Poly1305;

impl UCryptoChacha20Poly1305 {
    pub fn do_encrypt(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EnumError> {
        // Validate key length (32 bytes for ChaCha20Poly1305)
        if key.len() != 32 {
            error!("Invalid key length: must be 32 bytes, got {}", key.len());
            return Err(EnumError::NotValidData);
        }

        let key = Key::from_slice(key);
        let cipher = ChaCha20Poly1305::new(key);
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);

        match cipher.encrypt(&nonce, plaintext) {
            Ok(ciphertext) => {
                // Combine nonce and ciphertext (nonce || ciphertext)
                let mut data_fat = nonce.to_vec();
                data_fat.extend_from_slice(&ciphertext);
                Ok(data_fat)
            }
            Err(e) => {
                error!("Encryption failed: {}", e);
                Err(EnumError::NotValidData)
            }
        }
    }

    pub fn do_decrypt(key: &[u8], data_fat: &[u8]) -> Result<Vec<u8>, EnumError> {
        // Validate key length
        if key.len() != 32 {
            error!("Invalid key length: must be 32 bytes, got {}", key.len());
            return Err(EnumError::NotValidData);
        }

        // Split data into nonce (12 bytes) and ciphertext
        if data_fat.len() < 12 {
            error!("Invalid key length: must be 12 bytes, got {}", key.len());
            return Err(EnumError::NotValidData);
        }
        let (nonce_bytes, ciphertext) = data_fat.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        let key = Key::from_slice(key);
        let cipher = ChaCha20Poly1305::new(key);

        match cipher.decrypt(nonce, ciphertext) {
            Ok(plaintext) => Ok(plaintext),
            Err(e) => {
                error!("Decryption failed: {}", e);
                Err(EnumError::NotValidData)
            }
        }
    }
}
//==================================================================================================
