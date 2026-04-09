//#=================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//#=================================================================================================
use crate::UCryptoShaBlake3;
use crate::{UCryptoExt, do_hash256_raw};
use chacha20poly1305::aead::OsRng;
use evo_core_crypto_kyber::{
    Ake, AkeSendResponse, PublicKey, SecretKey, Uake, UakeSendResponse, decapsulate, encapsulate, keypair,
    public,
};
use evo_core_log::*;
use evo_framework::{EnumError, TypeID};
use std::error::Error;
//==================================================================================================
/// Main struct providing Kyber post-quantum cryptography functionality
pub struct UCryptoKyber;

impl UCryptoKyber {
    /// Generates a new Kyber key pair for post-quantum cryptography.
    ///
    /// Returns a tuple containing the public key and secret key as byte vectors.
    pub fn do_create_key_pair() -> Result<(Vec<u8>, Vec<u8>), EnumError> {
        let keypair_kyber = keypair(&mut OsRng);
        let pk = keypair_kyber.public.to_vec();
        let sk = keypair_kyber.secret.to_vec();
        Ok((pk, sk))
    }

    /// Verifies that a given hash matches the SHA-256 hash of a public key.
    ///
    /// # Arguments
    /// * `hash` - Expected SHA-256 hash value
    /// * `pk` - Public key to verify
    pub fn do_check_pk(pk: &[u8]) -> Result<(), EnumError> {
        let _hash = do_hash256_raw!(&pk);

        let _pk: &PublicKey = pk.try_into().map_err(|_| EnumError::NotValidPk)?;

        Ok(())
    }

    /// Verifies that a hash matches a public key and validates the key pair.
    ///
    /// # Arguments
    /// * `hash` - Expected SHA-256 hash of the public key
    /// * `pk` - Public key to verify
    /// * `sk` - Secret key to verify against the public key
    pub fn do_check_sk(sk: &[u8]) -> Result<(), EnumError> {
        let _sk: &SecretKey = sk.try_into().map_err(|_| EnumError::NotValidSk)?;

        Ok(())
    }

    /// Derives a public key from a given secret key.
    ///
    /// # Arguments
    /// * `sk` - Secret key bytes to derive from
    pub fn get_pk_from_sk(sk: &[u8]) -> Result<Vec<u8>, EnumError> {
        let secret_key: &SecretKey = sk.try_into().map_err(|_| EnumError::NotValidSk)?;
        let pk = public(secret_key);

        Ok(pk.to_vec())
    }

    /// Performs Kyber key encapsulation to generate a shared secret.
    ///
    /// # Arguments
    /// * `pk` - Public key to encapsulate with
    ///
    /// Returns tuple of (ciphertext, shared_secret)
    pub fn do_kem_encapsulate(pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), EnumError> {
        let mut rng = OsRng;

        match encapsulate(&pk, &mut rng) {
            Ok((cipher, shared_secret)) => Ok((cipher.to_vec(), shared_secret.to_vec())),
            Err(e) => {
                error!("do_kem_encapsulate{:?}", e);
                Err(EnumError::NotValidData)
            }
        }
    }

    /// Decapsulates a Kyber ciphertext to recover the shared secret.
    ///
    /// # Arguments
    /// * `sk` - Secret key for decapsulation
    /// * `ciphertext` - Encapsulated ciphertext to decrypt
    pub fn do_kem_decapsulate(sk: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, EnumError> {
        match decapsulate(ciphertext, sk) {
            Ok(shared_secret) => Ok(shared_secret.to_vec()),
            Err(e) => {
                error!("ERROR|do_kem_decapsulate{:?}", e);
                Err(EnumError::NotValidData)
            }
        }
    }
}

/// UAke
impl UCryptoKyber {
    /// Initializes a new unilaterally authenticated key exchange (UAKE) session.
    ///
    /// # Arguments
    /// * `pk` - Public key of the server
    ///
    /// Returns tuple of (UAKE state, client_init message)
    pub fn do_uake_client_init(pk: &[u8]) -> Result<(Uake, Vec<u8>), EnumError> {
        let mut rng = OsRng;

        let mut uake = Uake::new();
        let pk_receiver: &PublicKey = pk.try_into().map_err(|e| EnumError::NotValidPk)?;

        let client_init = uake.client_init(pk_receiver, &mut rng);

        Ok((uake, client_init.to_vec()))
    }

    /// Processes a UAKE client init message on the server side.
    ///
    /// # Arguments
    /// * `client_init` - Client initialization message
    /// * `sk` - Server's secret key
    ///
    /// Returns tuple of (server response, shared secret)
    pub fn do_uake_server_receive(client_init: &[u8], sk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), EnumError> {
        let mut rng = OsRng;
        let mut uake = Uake::new();
        debug!("client init : {:?}", &client_init.to_vec().len());

        let _client_init = client_init.try_into().map_err(|e| EnumError::NotValidData)?;
        let _sk: &SecretKey = sk.try_into().map_err(|e| EnumError::NotValidSk)?;

        match uake.server_receive(_client_init, _sk, &mut rng) {
            Ok(send_response) => Ok((send_response.to_vec(), uake.shared_secret.to_vec())),
            Err(e) => {
                error!("{:?}", e);
                Err(EnumError::NotValidData)
            }
        }
    }

    /// Completes the UAKE handshake on the client side.
    ///
    /// # Arguments
    /// * `uake` - UAKE state from client_init
    /// * `server_response` - Response received from server
    ///
    /// Returns the established shared secret
    pub fn do_uake_client_confirm(uake: &mut Uake, server_response: &[u8]) -> Result<Vec<u8>, EnumError> {
        let _server_response: UakeSendResponse =
            server_response.try_into().map_err(|e| EnumError::NotValidData)?;

        match uake.client_confirm(_server_response) {
            Ok(_) => Ok(uake.shared_secret.to_vec()),
            Err(e) => {
                error!("{:?}", e);
                Err(EnumError::NotValidData)
            }
        }
    }
}
//--------------------------------------------------------------------------------------------------
/// Implementation for Authenticated Key Exchange (AKE) functionality providing mutual authentication
impl UCryptoKyber {
    /// Initializes a new authenticated key exchange session for a client.
    ///
    /// # Arguments
    /// * `pk` - Server's public key used for authentication and key exchange
    ///
    /// # Returns
    /// Returns a tuple containing the AKE state and the client's initialization message
    pub fn do_ake_client_send(pk: &[u8], id_client: TypeID) -> Result<(Ake, Vec<u8>), EnumError> {
        let mut rng = OsRng;

        let mut ake = Ake::new();
        let pk_receiver: &PublicKey = pk.try_into().map_err(|e| EnumError::NotValidData)?;

        let client_init = ake.do_client_send(pk_receiver, id_client, &mut rng);

        Ok((ake, client_init.to_vec()))
    }
    /// Processes a client's initialization message on the server side.
    ///
    /// # Arguments
    /// * `client_init` - Client's initialization message bytes
    /// * `pk_client` - Client's public key for authentication
    ///  `` - Server's secret key
    /// * `sk` - Server's secret key
    ///
    /// # Returns
    /// * id_client,
    /// * temp_shared_secret
    pub fn on_ake_server_receive(client_init: &[u8], sk: &[u8]) -> Result<(TypeID, Vec<u8>), EnumError> {
        let mut rng = OsRng;
        let mut ake = Ake::new();
        debug!("client init : {:?}", &client_init.to_vec().len());

        let _client_init = client_init.try_into().map_err(|e| EnumError::NotValidData)?;

        let _sk: &SecretKey = sk.try_into().map_err(|e| EnumError::NotValidData)?;

        match ake.on_server_receive(_client_init, _sk) {
            Ok((id_client, temp_key)) => Ok((id_client, temp_key)),
            Err(e) => {
                error!("{:?}", e);

                Err(EnumError::NotValidData)
            }
        }
    }

    /// Processes a client's initialization message on the server side.
    ///
    /// # Arguments
    /// * `client_init` - Client's initialization message bytes
    /// * `pk_client` - Client's public key for authentication
    ///  `` - Server's secret key
    /// * `sk` - Server's secret key
    ///
    /// # Returns
    /// * id_client,
    /// * send_response
    /// * temp_shared_secret
    /// * shared_secret
    pub fn do_ake_server_send(
        client_init: &[u8],
        pk_client: &[u8],
        sk: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), EnumError> {
        let mut rng = OsRng;
        let mut ake = Ake::new();
        debug!("client init : {:?}", &client_init.to_vec().len());

        let _client_init = client_init.try_into().map_err(|e| EnumError::NotValidData)?;
        let _pk: &PublicKey = pk_client.try_into().map_err(|e| EnumError::NotValidData)?;
        let _sk: &SecretKey = sk.try_into().map_err(|e| EnumError::NotValidData)?;

        match ake.do_server_send(_client_init, _pk, _sk, &mut rng) {
            Ok(send_response) => Ok((send_response.to_vec(), ake.shared_secret.to_vec())),
            Err(e) => {
                error!("{:?}", e);
                Err(EnumError::NotValidData)
            }
        }
    }

    /// Completes the key exchange by confirming the server's response.
    ///
    /// # Arguments
    /// * `ake` - AKE state from client initialization
    /// * `server_response` - Server's authentication response message
    /// * `sk` - Client's secret key for authentication
    ///
    /// # Returns
    /// Returns the established shared secret on successful confirmation
    pub fn do_ake_client_confirm(
        ake: &mut Ake,
        server_response: &[u8],
        sk: &[u8],
    ) -> Result<Vec<u8>, EnumError> {
        let _server_response: AkeSendResponse =
            server_response.try_into().map_err(|e| EnumError::NotValidData)?;
        let _sk: &SecretKey = sk.try_into().map_err(|e| EnumError::NotValidData)?;

        match ake.do_client_confirm(_server_response, _sk) {
            Ok(_) => Ok(ake.shared_secret.to_vec()),
            Err(e) => {
                error!("{:?}", e);
                Err(EnumError::NotValidData)
            }
        }
    }
}
//==================================================================================================
