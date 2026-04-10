//#=================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//#=================================================================================================
use crate::UCryptoExt;
use crate::do_hash256_raw;
use evo_core_crypto_dilithium::*;
use evo_core_log::*;
use evo_framework::EnumError;
use std::error::Error;
use zeroize::Zeroize;
//==================================================================================================
pub struct UCryptoDilitium;
//--------------------------------------------------------------------------------------------------
impl UCryptoDilitium {
    pub fn do_create_key_pair() -> Result<(Vec<u8>, Vec<u8>), EnumError> {
        let keys = Keypair::generate();
        let pk = keys.public;
        let sk = keys.expose_secret();
        Ok((pk.to_vec(), sk.to_vec()))
    }

    pub fn do_sign(sk: &[u8], data_hash: &[u8]) -> Result<Vec<u8>, EnumError> {
        // SECURITY FIX: Validate secret key length before use
        if sk.len() != SECRETKEYBYTES {
            error!("UCryptoDilitium invalid sk length: got {}, expected {}", sk.len(), SECRETKEYBYTES);
            return Err(EnumError::NotValidSk);
        }

        let mut sign = [0u8; SIGNBYTES];
        crypto_sign_signature(&mut sign, &data_hash, sk);
        Ok(sign.to_vec())
    }

    pub fn do_verify_sign(pk: &[u8], sig: &[u8], data_hash: &[u8]) -> Result<(), EnumError> {
        // SECURITY FIX: Validate public key and signature lengths before use
        if pk.len() != PUBLICKEYBYTES {
            error!("UCryptoDilitium invalid pk length: got {}, expected {}", pk.len(), PUBLICKEYBYTES);
            return Err(EnumError::NotValidPk);
        }

        if sig.len() != SIGNBYTES {
            error!("UCryptoDilitium invalid signature length: got {}, expected {}", sig.len(), SIGNBYTES);
            return Err(EnumError::NotValidData);
        }

        match crypto_sign_verify(sig, data_hash, pk) {
            Ok(_) => Ok(()),
            Err(_) => {
                error!("EPQB-002: Dilithium signature verification failed");
                Err(EnumError::SignatureInvalid)
            }
        }
    }

    pub fn do_check_pk(pk: &[u8]) -> Result<(), EnumError> {
        if pk.len() != PUBLICKEYBYTES {
            let error_message = format!(
                "UCryptoDilitium pk len not match {:?} != {:?}",
                pk.len(),
                PUBLICKEYBYTES
            );
            error!("{}", error_message);

            return Err(EnumError::NotValidData);
        }

        // Validate by attempting to parse as a Dilithium public key
        let _pk: Result<&[u8; PUBLICKEYBYTES], _> = pk.try_into();
        if _pk.is_err() {
            error!("UCryptoDilitium pk invalid format");
            return Err(EnumError::NotValidData);
        }

        Ok(())
    }

    pub fn do_check_sk(pk: &[u8], sk: &[u8]) -> Result<(), EnumError> {
        Self::do_check_pk(pk)?;
        if sk.len() != SECRETKEYBYTES {
            let error_message = format!(
                "UCryptoDilitium sk len not match {:?} != {:?}",
                sk.len(),
                SECRETKEYBYTES
            );
            error!("{}", error_message);
            return Err(EnumError::NotValidSk);
        }

        // Verify pk/sk pair by deriving pk from sk and comparing
        let pk_derived = Self::get_pk_from_sk(sk)?;
        if pk_derived != pk {
            let error_message = "UCryptoDilitium pk sk not match: derived pk differs from provided pk";
            error!("{}", error_message);
            return Err(EnumError::NotValidPk);
        }

        Ok(())
    }

    /// Derives a public key from a given secret key.
    ///
    /// # Arguments
    /// * `sk` - Secret key bytes to derive from
    pub fn get_pk_from_sk(sk: &[u8]) -> Result<Vec<u8>, EnumError> {
        match get_pk_from_sk(sk) {
            Ok(pk) => Ok(pk.to_vec()),
            Err(_) => {
                error!("UCryptoDilitium sk does not match public key");
                Err(EnumError::NotValidPk)
            }
        }
    }
}
//==================================================================================================
