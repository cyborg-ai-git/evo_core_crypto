//#=================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//#=================================================================================================
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aes_gcm::aead::{Aead, AeadCore, KeyInit};
use aes_gcm::aead::consts::U12;
use aes_gcm::aes::Aes256;
use evo_core_entity::{e_error};
use evo_framework::EnumError;
use evo_core_log::*;
//==================================================================================================
pub struct UCryptoAesGcm;
//--------------------------------------------------------------------------------------------------
impl UCryptoAesGcm {
    pub fn do_encrypt(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EnumError> {
        // Validate key length (32 bytes for AES-256-GCM)
        if key.len() != 32 {
            let error_message = format!("Invalid key length: must be 32 bytes, got {}", key.len());
            return Err(e_error(
                EnumError::NotValidData,
                &error_message,
                "UCryptoAesGcm::do_encrypt",
            ));
        }

        let key = Key::<Aes256Gcm>::try_from(key).map_err(|e| {
            e_error(
                EnumError::NotValidData,
                &format!("Invalid key format: {}", e),
                "UCryptoAesGcm::do_encrypt",
            )
        })?;

        let cipher = Aes256Gcm::new(&key);

        // Generate nonce using OsRng
        let nonce = Aes256Gcm::generate_nonce().map_err(|e| {
            e_error(
                EnumError::NotValidData,
                &format!("Invalid nonce format: {}", e),
                "UCryptoAesGcm::do_encrypt",
            )
        })?;

        match cipher.encrypt(&nonce, plaintext) {
            Ok(ciphertext) => {
                // Combine nonce and ciphertext (nonce || ciphertext)
                let mut data_fat = nonce.to_vec();
                data_fat.extend_from_slice(&ciphertext);
                Ok(data_fat)
            }
            Err(e) => {
                error!("Encryption failed: {}", e);
                Err(e_error(
                    EnumError::NotValidData,
                    &e.to_string(),
                    "UCryptoAesGcm::do_encrypt",
                ))
            }
        }
    }

    pub fn do_decrypt(key: &[u8], data_fat: &[u8]) -> Result<Vec<u8>, EnumError> {
        // Validate key length
        if key.len() != 32 {
            let error_message = format!("Invalid key length: must be 32 bytes, got {}", key.len());
            return Err(e_error(
                EnumError::NotValidData,
                &error_message,
                "UCryptoAesGcm::do_decrypt",
            ));
        }

        // Split data into nonce (12 bytes) and ciphertext
        if data_fat.len() < 12 {
            let error_message = format!("Invalid data length: must be at least 12 bytes, got {}", data_fat.len());
            return Err(e_error(
                EnumError::NotValidData,
                &error_message,
                "UCryptoAesGcm::do_decrypt",
            ));
        }

        let (nonce_bytes, ciphertext) = data_fat.split_at(12);

        // Create nonce from slice
        let nonce = Nonce::<U12>::try_from(nonce_bytes).map_err(|e| {
            e_error(
                EnumError::NotValidData,
                &format!("Invalid nonce format: {}", e),
                "UCryptoAesGcm::do_decrypt",
            )
        })?;

      //  let nonce = Nonce::from_slice(nonce_bytes);

        let key = Key::<Aes256Gcm>::try_from(key).map_err(|e| {
            e_error(
                EnumError::NotValidData,
                &format!("Invalid key format: {}", e),
                "UCryptoAesGcm::do_decrypt",
            )
        })?;

        let cipher = Aes256Gcm::new(&key);

        match cipher.decrypt(&nonce, ciphertext) {
            Ok(plaintext) => Ok(plaintext),
            Err(e) => {
                error!("Decryption failed: {}", e);
                Err(e_error(
                    EnumError::NotValidData,
                    &e.to_string(),
                    "UCryptoAesGcm::do_decrypt",
                ))
            }
        }
    }
}
//==================================================================================================