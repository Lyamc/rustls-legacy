//! TLS 1.2 CBC + HMAC record protection (MAC-then-encrypt).
//!
//! Enabled only with the `legacy-tls12` feature. Not part of stock rustls.
//! See repository `FORK.md` for security context.

use alloc::boxed::Box;

use pki_types::FipsStatus;

use super::{KeyBlockShape, MessageDecrypter, MessageEncrypter};
use crate::error::Error;

/// Factory for TLS 1.2 CBC+HMAC `MessageEncrypter` / `MessageDecrypter`.
///
/// Key material layout follows RFC 5246 A.6:
/// `client_write_MAC | server_write_MAC | client_write_key | server_write_key |
///  client_IV | server_IV`.
pub trait Tls12CbcMacAlgorithm: Send + Sync + 'static {
    /// Build a message encrypter from the write-side MAC key, encryption key, and IV.
    fn encrypter(
        &self,
        mac_key: &[u8],
        enc_key: &[u8],
        iv: &[u8],
    ) -> Result<Box<dyn MessageEncrypter>, Error>;

    /// Build a message decrypter from the read-side MAC key, encryption key, and IV.
    fn decrypter(
        &self,
        mac_key: &[u8],
        enc_key: &[u8],
        iv: &[u8],
    ) -> Result<Box<dyn MessageDecrypter>, Error>;

    /// Key-block partition for this suite (must set non-zero [`KeyBlockShape::mac_key_len`]).
    fn key_block_shape(&self) -> KeyBlockShape;

    /// FIPS validation status of this implementation.
    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}
