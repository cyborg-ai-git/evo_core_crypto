//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
use evo_core_crypto_rust::do_hash256_raw;
//==================================================================================================
const TEST_COUNT: usize = 1e6 as usize;
#[cfg(test)]
mod tests {
    use super::*;
    use evo_core_crypto_rust::UCryptoShaBlake3;
    use evo_core_crypto_rust::{UCryptoExt, do_hash256_raw, do_hash512_raw};
    use evo_framework::*;
    use evo_core_log::*;

    //too slow :(
    /*  #[test]
        fn test_crypto_sha3() -> Result<(), Box<dyn std::error::Error>> {
            do_init_logger();
            let start_time = std::time::Instant::now();

            for _ in 0..TEST_COUNT {
                let hash = do_sha256_raw!(b"hello world");
                assert_eq!(hash.len(), 32);
            }

            debug!("test_crypto_sha3: {:?}", start_time.elapsed());

            Ok(())
        }
    */
    #[test]
    fn test_crypto_blake3() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let hash = do_hash512_raw!(b"hello world");
        debug!("hash_bytes: {:?}", hash.to_hex());

        for _ in 0..TEST_COUNT {
            let hash = do_hash256_raw!(b"hello world");
            assert_eq!(hash.len(), 32);
        }
        debug!(
            "test_crypto_blake3: {:?}",
            std::time::Instant::now().elapsed()
        );

        Ok(())
    }
}
//==================================================================================================
