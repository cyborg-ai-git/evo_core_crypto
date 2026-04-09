#[cfg(test)]
mod tests {
    use super::*;
    use evo_core_log::*;
    use evo_framework::*;
    use evo_core_crypto_rust::*;

    #[test]
    fn test_u_chacha20poly1305() -> Result<(), EnumError> {
        do_init_logger(Some(LevelFilter::Debug));

        let key = [0u8; 32]; // 32-byte key
        let plaintext = b"secret message";
        let encrypted = UCryptoChacha20Poly1305::do_encrypt(&key, plaintext)?;
        let decrypted = UCryptoChacha20Poly1305::do_decrypt(&key, &encrypted)?;

        assert_eq!(decrypted, plaintext);

        Ok(())
    }
}
