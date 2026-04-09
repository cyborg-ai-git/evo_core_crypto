//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
#[cfg(test)]
mod tests {
    use super::*;

    use evo_core_log::*;
    use std::env;
    use std::sync::Once;
    use evo_core_log::do_init_logger;
    use evo_framework::*;
    use evo_core_crypto_rust::{UCryptoExt, UCryptoKyber};
    
    #[test]
    fn test_u_crypto_kyber_uake() -> Result<(), EnumError> {
        do_init_logger(Some(log::LevelFilter::Debug));

        let (pk_alice, sk_alice) = UCryptoKyber::do_create_key_pair()?;
        let (pk_bob, sk_bob) = UCryptoKyber::do_create_key_pair()?;

        let (mut uake_alice, client_init) = UCryptoKyber::do_uake_client_init(&pk_bob)?;

        debug!("client init length: {:?}", client_init.len());

        let (server_response, shared_secret_b) = UCryptoKyber::do_uake_server_receive(&client_init, &sk_bob)?;

        debug!("server response length: {:?}", server_response.len());
        debug!("Bob's shared secret: {:?}", shared_secret_b.to_hex());

        let shared_secret_a = UCryptoKyber::do_uake_client_confirm(&mut uake_alice, &server_response)?;

        debug!("Alice's shared secret: {:?}", shared_secret_a.to_hex());

        assert_eq!(shared_secret_a, shared_secret_b);
        Ok(())
    }
}
//==================================================================================================