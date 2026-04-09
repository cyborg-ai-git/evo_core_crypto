//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use evo_core_crypto_rust::UCryptoKyber;
use evo_core_crypto_rust::do_hash256_raw;
use evo_framework::*;
use std::collections::HashMap;
//==================================================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use evo_core_crypto_rust::{UCryptoChacha20Poly1305, UCryptoShaBlake3};
 
    use evo_core_crypto_kyber::{keypair, Ake, KyberError};
    use evo_core_entity::UId;
    use evo_core_crypto_rust::{UCryptoDilitium, UCryptoExt, UCryptoKyber, do_hash256_raw};
    use evo_core_log::*;

    #[test]
    fn test_ake() -> Result<(), KyberError> {
        do_init_logger(Some(LevelFilter::Debug));
        let mut alice_rng = chacha20poly1305::aead::OsRng;
        let mut bob_rng = chacha20poly1305::aead::OsRng;

        //id => hash(kyber,dilitium)
        let id_alice = UId::id();
        let id_bob = UId::id();

        let mut alice_ake = Ake::new();
        let mut bob_ake = Ake::new();

        let alice_keys = keypair(&mut alice_rng);
        let bob_keys = keypair(&mut alice_rng);

        // Alice initiates key exchange with bob
        let client_send = alice_ake.do_client_send(&bob_keys.public, id_alice, &mut alice_rng);

        // Bob receives the request and authenticates Alice, sends
        // encapsulated shared secret back
        let (id_alice_tmp,temp_secret_key) =
            bob_ake.on_server_receive(&client_send,&bob_keys.secret)?;

        let server_send = bob_ake.do_server_send(&client_send, &alice_keys.public, &bob_keys.secret,&mut bob_rng)?;

        // Alice autheticates and decapsulates
        alice_ake.do_client_confirm(server_send, &alice_keys.secret)?;

        assert_eq!(id_alice,id_alice_tmp);
        assert_eq!(alice_ake.temp_key.to_vec(), temp_secret_key);

        // Both structs now have the shared secret
        assert_eq!(alice_ake.shared_secret, bob_ake.shared_secret);


        Ok(())
    }
}
