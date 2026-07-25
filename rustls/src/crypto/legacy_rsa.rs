//! Static RSA key transport helpers for TLS 1.2 (`legacy-tls12` feature).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Debug;

use crate::error::Error;

/// Decrypts a TLS 1.2 RSA-encrypted premaster secret (RSAES-PKCS1-v1_5).
///
/// On any failure, implementations **must** return a random-looking 48-byte
/// value (classic Bleichenbacher mitigation) rather than an error that
/// distinguishes padding failures.
pub trait RsaPremasterDecrypt: Send + Sync + Debug {
    /// Decrypt `ciphertext` to a 48-byte premaster secret.
    fn decrypt_premaster(&self, ciphertext: &[u8]) -> [u8; 48];
}

/// Shared handle for optional static-RSA decryption on a credential.
pub type RsaPremasterDecryptor = Arc<dyn RsaPremasterDecrypt>;

/// Generate a fake premaster (TLS 1.2 client_version 0x0303 + random).
#[allow(dead_code)] // available for providers that don't handle fakes themselves
pub(crate) fn fake_premaster(rng: &dyn crate::crypto::SecureRandom) -> [u8; 48] {
    let mut fake = [0u8; 48];
    let _ = rng.fill(&mut fake);
    fake[0] = 0x03;
    fake[1] = 0x03;
    fake
}

/// Placeholder KX group used when a static-RSA suite is selected (no ephemeral KX).
///
/// `start()` always fails; the TLS 1.2 server path must not call it for RSA suites.
#[derive(Debug)]
pub(crate) struct StaticRsaKxPlaceholder;

impl crate::crypto::kx::SupportedKxGroup for StaticRsaKxPlaceholder {
    fn start(&self) -> Result<crate::crypto::kx::StartedKeyExchange, Error> {
        Err(Error::General(
            "static RSA suites have no ephemeral key exchange".into(),
        ))
    }

    fn name(&self) -> crate::crypto::kx::NamedGroup {
        // Not used on the wire for static RSA; only satisfies the suite-selection API.
        crate::crypto::kx::NamedGroup(0xFE00)
    }
}

pub(crate) static STATIC_RSA_KX_PLACEHOLDER: &dyn crate::crypto::kx::SupportedKxGroup =
    &StaticRsaKxPlaceholder;

/// Parse TLS 1.2 ClientKeyExchange body for static RSA (length-prefixed ciphertext).
pub(crate) fn parse_rsa_encrypted_premaster(body: &[u8]) -> Result<Vec<u8>, Error> {
    if body.len() < 2 {
        return Err(Error::DecryptError);
    }
    let n = u16::from_be_bytes([body[0], body[1]]) as usize;
    if body.len() == 2 + n {
        return Ok(body[2..].to_vec());
    }
    // Some stacks omit the length prefix.
    if body.len() >= 48 {
        return Ok(body.to_vec());
    }
    Err(Error::DecryptError)
}
