//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
//see issue 111137 <https://github.com/rust-lang/rust/issues/111137>
//stdarch_x86_avx512 stabilized since 1.89.0 - no longer needs feature gate

#![allow(unused_imports)]
#![allow(dead_code)]
#![allow(unused_assignments)]

/// # Cryptographic Implementation Module (Rust)
/// 
/// This module provides native Rust implementations of cryptographic primitives and 
/// operations used throughout the Evo Framework. It serves as the foundation for 
/// security and privacy features, offering standardized interfaces for both classical 
/// and post-quantum cryptographic operations.
///
/// ## Core Functionality
///
/// * **Hash Functions**: Secure hash functions (SHA-256, SHA-512) for data integrity verification
/// * **Message Authentication**: HMAC implementations for data authentication
/// * **Post-Quantum Cryptography**: Implementation of quantum-resistant algorithms
///   - Kyber: Key encapsulation mechanism resistant to quantum attacks
///   - Dilithium: Digital signature scheme resistant to quantum attacks
/// * **Symmetric Encryption**: ChaCha20-Poly1305 for authenticated encryption
/// * **Random Number Generation**: Cryptographically secure random number generation
/// * **Authenticated Key Exchange**: Protocols for secure key establishment
///
/// ## Security Considerations
///
/// This module implements cryptographic algorithms according to industry standards 
/// and best practices. The inclusion of post-quantum algorithms provides forward 
/// security against potential future threats from quantum computing.
///
/// ## Version Information
///
/// Current version: 20251191054
//==================================================================================================
pub const EVO_VERSION: u64 = 202507250144;
//==================================================================================================
mod utility;
/// Unauthenticated Key Exchange protocol implementation from the Kyber post-quantum library
pub use evo_core_crypto_kyber::Uake;
/// Authenticated Key Exchange protocol implementation from the Kyber post-quantum library
pub use evo_core_crypto_kyber::Ake;
/// Cryptographic extension utilities providing common higher-level operations
pub use utility::u_crypto_ext::UCryptoExt;
/// SHA hash function implementations (SHA-256, SHA-512)
//pub use utility::u_crypto_sha::UCryptoSha;
/// SHA hash function implementations (SHA-256, SHA-512)
pub use utility::u_crypto_blake3::UCryptoShaBlake3;
/// HMAC (Hash-based Message Authentication Code) implementation
//pub use utility::u_crypto_hmac::UCryptoHmac;
/// Kyber post-quantum key encapsulation mechanism implementation
pub use utility::u_crypto_kyber::UCryptoKyber;
// aes_gcm 256 authenticated encryption implementation
//pub use utility::u_crypto_aes_gcm::UCryptoAesGcm;
/// chacha20poly1305 authenticated encryption implementation
pub use utility::u_crypto_chacha20poly1305::UCryptoChacha20Poly1305;
/// Dilithium post-quantum digital signature scheme implementation
pub use utility::u_crypto_dilitium::UCryptoDilitium;
/// Cryptographically secure random number generation utilities
pub use utility::u_crypto_random::UCryptoRandom;
/// Argon2id password hashing and key derivation function implementation
pub use utility::u_crypto_argon2::UCryptoArgon2;
/// HKDF (HMAC-based Extract-and-Expand Key Derivation Function) using Blake3
pub use utility::u_crypto_hkdf::UCryptoHkdf;
//==================================================================================================
