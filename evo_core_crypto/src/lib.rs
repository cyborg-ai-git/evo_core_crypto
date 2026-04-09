//==================================================================================================
// CyborgAI
// CC BY-NC-ND 4.0 Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International
// github: https://github.com/cyborg-ai-git
//==================================================================================================
//! # Cryptographic Services Module
//! 
//! This module provides cryptographic primitives and services for the Evo Framework.
//! It offers a comprehensive set of cryptographic operations with implementations
//! optimized for both native Rust and WebAssembly environments.
//!
//! ## Features
//!
//! - Hash functions (SHA-256, SHA-512)
//! - HMAC authentication
//! - Post-quantum cryptography (Kyber, Dilithium)
//! - Symmetric encryption (ChaCha20-Poly1305)
//! - Authenticated Key Exchange (AKE)
//! - Secure random number generation
//!
//! ## Architecture
//!
//! The module uses conditional compilation to provide platform-specific 
//! implementations while maintaining a consistent API across all platforms.
//! This allows applications to use cryptographic services without concern
//! for the underlying platform details.
//!
//! ## Security Considerations
//!
//! This module implements cryptographic algorithms that are designed to be
//! resistant to various attacks, including quantum computing threats through
//! the inclusion of post-quantum algorithms.
#![doc(html_logo_url = "https://avatars.githubusercontent.com/u/129898917?v=4")]
#![doc(html_no_source)]
//--------------------------------------------------------------------------------------------------
//RUST
#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
pub use evo_core_crypto_rust::*;
//--------------------------------------------------------------------------------------------------
//WASM
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
pub use evo_core_crypto_wasm::*;
//--------------------------------------------------------------------------------------------------