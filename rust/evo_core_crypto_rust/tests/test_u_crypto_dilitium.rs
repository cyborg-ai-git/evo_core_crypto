//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use evo_core_crypto_rust::UCryptoExt;
    use evo_core_crypto_rust::*;
    use evo_core_log::*;
    use std::env;
    use std::sync::Once;
    use evo_core_entity::UIdExt;
    use evo_framework::*;

    #[test]
    fn test_u_crypto_dilithium() -> Result<(),EnumError> {
        do_init_logger(Some(LevelFilter::Debug));
        
        let test_message = b"Hello World";
        
        let hash_message = do_hash256_raw!(test_message);
        debug!("hash_message: {:?}", hash_message.to_hex());
        
        let (pk,sk) = UCryptoDilitium::do_create_key_pair()?;
        debug!("pk: {} sk{}", pk.len(), sk.len());

        let sign = UCryptoDilitium::do_sign(&sk, &hash_message)?;
        debug!("sign: {:?}", sign.len());
        
      //  debug!("sign:[{}] {:?}", sign.len(), sign.to_hex());
        UCryptoDilitium::do_verify_sign(&pk, &sign, &hash_message)?;
        
        Ok(())
    }


    #[test]
    fn test_u_crypto_dilithium_pk_from_sk() -> Result<(),EnumError> {
        do_init_logger(Some(LevelFilter::Debug));
        
        let (pk,sk) = UCryptoDilitium::do_create_key_pair()?;
        debug!("pk: {} sk{}", pk.len(), sk.len());

        let pk_1 = UCryptoDilitium::get_pk_from_sk(&sk)?;

        assert_eq!(pk, pk_1);

        Ok(())
    }
}
//==================================================================================================