//! TLS 1.2 CBC + HMAC record protection (MAC-then-encrypt).
//!
//! Enabled only with the `legacy-tls12` feature. Not part of stock rustls.
//! See repository `FORK.md` for security context.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use pki_types::FipsStatus;
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::{
    EncodedMessage, EncryptBuffer, InboundOpaque, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, OutboundPlain,
};
use crate::enums::{ContentType, ProtocolVersion};
use crate::error::Error;
use crate::msgs::MAX_FRAGMENT_LEN;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Factory for TLS 1.2 CBC+HMAC `MessageEncrypter` / `MessageDecrypter`.
///
/// Key material layout follows RFC 5246 A.6:
/// `client_write_MAC | server_write_MAC | client_write_key | server_write_key |
///  client_IV | server_IV`.
pub trait Tls12CbcMacAlgorithm: Send + Sync + 'static {
    /// Build a message encrypter from the write-side MAC key, encryption key, and fixed IV.
    ///
    /// For TLS 1.2 CBC, the fixed IV from the key block is unused for the per-record
    /// explicit IV (TLS 1.1+); a fresh random IV is generated each record.
    fn encrypter(
        &self,
        mac_key: &[u8],
        enc_key: &[u8],
        fixed_iv: &[u8],
    ) -> Result<Box<dyn MessageEncrypter>, Error>;

    /// Build a message decrypter from the read-side MAC key, encryption key, and fixed IV.
    fn decrypter(
        &self,
        mac_key: &[u8],
        enc_key: &[u8],
        fixed_iv: &[u8],
    ) -> Result<Box<dyn MessageDecrypter>, Error>;

    /// Key-block partition for this suite (must set non-zero [`KeyBlockShape::mac_key_len`]).
    fn key_block_shape(&self) -> KeyBlockShape;

    /// FIPS validation status of this implementation.
    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}

#[derive(Clone, Copy)]
enum AesKind {
    Aes128,
    Aes256,
}

#[derive(Clone, Copy)]
enum MacKind {
    Sha1,
    Sha256,
}

impl MacKind {
    fn tag_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// Concrete CBC+HMAC algorithm parameters and factory.
#[derive(Clone, Copy)]
pub struct AesCbcHmac {
    aes: AesKind,
    mac: MacKind,
}

/// `TLS_RSA_WITH_AES_128_CBC_SHA` bulk algorithm (AES-128-CBC + HMAC-SHA1).
pub static AES_128_CBC_SHA: AesCbcHmac = AesCbcHmac {
    aes: AesKind::Aes128,
    mac: MacKind::Sha1,
};

/// `TLS_RSA_WITH_AES_256_CBC_SHA` bulk algorithm (AES-256-CBC + HMAC-SHA1).
pub static AES_256_CBC_SHA: AesCbcHmac = AesCbcHmac {
    aes: AesKind::Aes256,
    mac: MacKind::Sha1,
};

/// `TLS_RSA_WITH_AES_128_CBC_SHA256` bulk algorithm (AES-128-CBC + HMAC-SHA256).
pub static AES_128_CBC_SHA256: AesCbcHmac = AesCbcHmac {
    aes: AesKind::Aes128,
    mac: MacKind::Sha256,
};

/// `TLS_RSA_WITH_AES_256_CBC_SHA256` bulk algorithm (AES-256-CBC + HMAC-SHA256).
pub static AES_256_CBC_SHA256: AesCbcHmac = AesCbcHmac {
    aes: AesKind::Aes256,
    mac: MacKind::Sha256,
};

impl AesCbcHmac {
    fn enc_key_len(&self) -> usize {
        match self.aes {
            AesKind::Aes128 => 16,
            AesKind::Aes256 => 32,
        }
    }

    fn block_len(&self) -> usize {
        16
    }

    fn iv_len(&self) -> usize {
        16
    }

    fn mac_len(&self) -> usize {
        self.mac.tag_len()
    }

    fn compute_mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
        match self.mac {
            MacKind::Sha1 => {
                let mut m = Hmac::<Sha1>::new_from_slice(key).map_err(|_| Error::General(
                    "invalid HMAC-SHA1 key".into(),
                ))?;
                m.update(data);
                Ok(m.finalize().into_bytes().to_vec())
            }
            MacKind::Sha256 => {
                let mut m = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::General(
                    "invalid HMAC-SHA256 key".into(),
                ))?;
                m.update(data);
                Ok(m.finalize().into_bytes().to_vec())
            }
        }
    }

    fn cbc_encrypt(&self, key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        // plaintext is already PKCS#7 padded to a multiple of the block size.
        match self.aes {
            AesKind::Aes128 => {
                let enc = Aes128CbcEnc::new_from_slices(key, iv)
                    .map_err(|_| Error::General("AES-128-CBC encrypt key/iv".into()))?;
                Ok(enc.encrypt_padded_vec_mut::<cipher::block_padding::NoPadding>(plaintext))
            }
            AesKind::Aes256 => {
                let enc = Aes256CbcEnc::new_from_slices(key, iv)
                    .map_err(|_| Error::General("AES-256-CBC encrypt key/iv".into()))?;
                Ok(enc.encrypt_padded_vec_mut::<cipher::block_padding::NoPadding>(plaintext))
            }
        }
    }

    fn cbc_decrypt(&self, key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        match self.aes {
            AesKind::Aes128 => {
                let dec = Aes128CbcDec::new_from_slices(key, iv)
                    .map_err(|_| Error::General("AES-128-CBC decrypt key/iv".into()))?;
                dec.decrypt_padded_vec_mut::<cipher::block_padding::NoPadding>(ciphertext)
                    .map_err(|_| Error::DecryptError)
            }
            AesKind::Aes256 => {
                let dec = Aes256CbcDec::new_from_slices(key, iv)
                    .map_err(|_| Error::General("AES-256-CBC decrypt key/iv".into()))?;
                dec.decrypt_padded_vec_mut::<cipher::block_padding::NoPadding>(ciphertext)
                    .map_err(|_| Error::DecryptError)
            }
        }
    }
}

impl Tls12CbcMacAlgorithm for AesCbcHmac {
    fn encrypter(
        &self,
        mac_key: &[u8],
        enc_key: &[u8],
        _fixed_iv: &[u8],
    ) -> Result<Box<dyn MessageEncrypter>, Error> {
        if mac_key.len() != self.mac_len() || enc_key.len() != self.enc_key_len() {
            return Err(Error::General("CBC key lengths mismatch".into()));
        }
        Ok(Box::new(CbcMacEncrypter {
            alg: *self,
            mac_key: mac_key.to_vec(),
            enc_key: enc_key.to_vec(),
        }))
    }

    fn decrypter(
        &self,
        mac_key: &[u8],
        enc_key: &[u8],
        _fixed_iv: &[u8],
    ) -> Result<Box<dyn MessageDecrypter>, Error> {
        if mac_key.len() != self.mac_len() || enc_key.len() != self.enc_key_len() {
            return Err(Error::General("CBC key lengths mismatch".into()));
        }
        Ok(Box::new(CbcMacDecrypter {
            alg: *self,
            mac_key: mac_key.to_vec(),
            enc_key: enc_key.to_vec(),
        }))
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            mac_key_len: self.mac_len(),
            enc_key_len: self.enc_key_len(),
            fixed_iv_len: self.iv_len(),
            explicit_nonce_len: 0,
        }
    }
}

struct CbcMacEncrypter {
    alg: AesCbcHmac,
    mac_key: Vec<u8>,
    enc_key: Vec<u8>,
}

struct CbcMacDecrypter {
    alg: AesCbcHmac,
    mac_key: Vec<u8>,
    enc_key: Vec<u8>,
}

impl Drop for CbcMacEncrypter {
    fn drop(&mut self) {
        self.mac_key.zeroize();
        self.enc_key.zeroize();
    }
}

impl Drop for CbcMacDecrypter {
    fn drop(&mut self) {
        self.mac_key.zeroize();
        self.enc_key.zeroize();
    }
}

fn mac_header(seq: u64, typ: ContentType, version: ProtocolVersion, content_len: usize) -> [u8; 13] {
    let mut h = [0u8; 13];
    h[0..8].copy_from_slice(&seq.to_be_bytes());
    h[8] = typ.into();
    let [vh, vl] = version.to_array();
    h[9] = vh;
    h[10] = vl;
    let [lh, ll] = (content_len as u16).to_be_bytes();
    h[11] = lh;
    h[12] = ll;
    h
}

fn pkcs7_pad(data: &mut Vec<u8>, block_len: usize) {
    let pad = block_len - (data.len() % block_len);
    let b = (pad - 1) as u8;
    data.extend(core::iter::repeat_n(b, pad));
}

fn pkcs7_unpad(data: &[u8], block_len: usize) -> Result<&[u8], Error> {
    if data.is_empty() || data.len() % block_len != 0 {
        return Err(Error::DecryptError);
    }
    let pad = data[data.len() - 1] as usize;
    if pad + 1 > data.len() {
        return Err(Error::DecryptError);
    }
    let start = data.len() - pad - 1;
    // Constant-time-ish pad check (full validation).
    let mut bad = 0u8;
    for &b in &data[start..] {
        bad |= b ^ (pad as u8);
    }
    if bad != 0 {
        return Err(Error::DecryptError);
    }
    Ok(&data[..start])
}

impl MessageEncrypter for CbcMacEncrypter {
    fn encrypt<'a>(
        &mut self,
        msg: EncodedMessage<OutboundPlain<'_>>,
        seq: u64,
        out: &'a mut [u8],
    ) -> Result<EncodedMessage<&'a [u8]>, Error> {
        let plain = msg.payload.to_vec();
        let total_len = self.encrypted_payload_len(plain.len());
        let mut payload = EncryptBuffer::new(out, total_len)?;

        let hdr = mac_header(seq, msg.typ, msg.version, plain.len());
        let mut mac_data = Vec::with_capacity(13 + plain.len());
        mac_data.extend_from_slice(&hdr);
        mac_data.extend_from_slice(&plain);
        let mac = self.alg.compute_mac(&self.mac_key, &mac_data)?;

        let block = self.alg.block_len();
        let mut to_encrypt = Vec::with_capacity(plain.len() + mac.len() + block);
        to_encrypt.extend_from_slice(&plain);
        to_encrypt.extend_from_slice(&mac);
        pkcs7_pad(&mut to_encrypt, block);

        let mut iv = vec![0u8; self.alg.iv_len()];
        getrandom::getrandom(&mut iv).map_err(|_| Error::General("getrandom failed".into()))?;

        let ct = self.alg.cbc_encrypt(&self.enc_key, &iv, &to_encrypt)?;
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&ct);

        Ok(EncodedMessage {
            typ: msg.typ,
            version: msg.version,
            payload: payload.into_written(),
        })
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        let block = self.alg.block_len();
        let mac = self.alg.mac_len();
        let inner = payload_len + mac;
        let pad = block - (inner % block);
        self.alg.iv_len() + inner + pad
    }
}

impl MessageDecrypter for CbcMacDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: EncodedMessage<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<EncodedMessage<&'a [u8]>, Error> {
        let iv_len = self.alg.iv_len();
        let block = self.alg.block_len();
        let mac_len = self.alg.mac_len();

        if msg.payload.len() < iv_len + block {
            return Err(Error::DecryptError);
        }

        let payload: &mut [u8] = &mut msg.payload;
        if payload.len() < iv_len + block {
            return Err(Error::DecryptError);
        }
        let (iv, ct) = payload.split_at(iv_len);
        let plain = self.alg.cbc_decrypt(&self.enc_key, iv, ct)?;
        let unpadded = pkcs7_unpad(&plain, block)?;
        if unpadded.len() < mac_len {
            return Err(Error::DecryptError);
        }
        let (content, mac_got) = unpadded.split_at(unpadded.len() - mac_len);

        let hdr = mac_header(seq, msg.typ, msg.version, content.len());
        let mut mac_data = Vec::with_capacity(13 + content.len());
        mac_data.extend_from_slice(&hdr);
        mac_data.extend_from_slice(content);
        let mac_exp = self.alg.compute_mac(&self.mac_key, &mac_data)?;

        if bool::from(mac_got.ct_ne(mac_exp.as_slice())) {
            return Err(Error::DecryptError);
        }

        if content.len() > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        // Write plaintext to the front of the inbound buffer and shrink.
        let content_len = content.len();
        let content_owned = content.to_vec();
        let payload: &mut [u8] = &mut msg.payload;
        payload[..content_len].copy_from_slice(&content_owned);
        msg.payload.truncate(content_len);
        Ok(msg.into_plain_message())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enums::{ContentType, ProtocolVersion};

    fn roundtrip(alg: &AesCbcHmac, plain: &[u8]) {
        let mac_key = vec![0x11u8; alg.mac_len()];
        let enc_key = vec![0x22u8; alg.enc_key_len()];
        let fixed_iv = vec![0x33u8; alg.iv_len()];

        let mut enc = alg
            .encrypter(&mac_key, &enc_key, &fixed_iv)
            .expect("encrypter");
        let mut dec = alg
            .decrypter(&mac_key, &enc_key, &fixed_iv)
            .expect("decrypter");

        let msg = EncodedMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: OutboundPlain::from(plain),
        };
        let mut out = vec![0u8; enc.encrypted_payload_len(plain.len())];
        let sealed = enc.encrypt(msg, 7, &mut out).expect("encrypt");
        assert_eq!(sealed.payload.len(), enc.encrypted_payload_len(plain.len()));

        let mut wire = sealed.payload.to_vec();
        let inbound = EncodedMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: InboundOpaque(&mut wire),
        };
        let opened = dec.decrypt(inbound, 7).expect("decrypt");
        assert_eq!(opened.payload, plain);
    }

    #[test]
    fn aes256_cbc_sha256_roundtrip() {
        roundtrip(&AES_256_CBC_SHA256, b"hello legacy record");
        roundtrip(&AES_256_CBC_SHA256, b"");
        roundtrip(&AES_256_CBC_SHA256, &[0xabu8; 100]);
    }

    #[test]
    fn aes128_cbc_sha_roundtrip() {
        roundtrip(&AES_128_CBC_SHA, b"short");
    }

    #[test]
    fn aes256_cbc_sha_roundtrip() {
        roundtrip(&AES_256_CBC_SHA, b"data");
    }

    #[test]
    fn aes128_cbc_sha256_roundtrip() {
        roundtrip(&AES_128_CBC_SHA256, b"more data");
    }

    #[test]
    fn key_block_shape_nonzero_mac() {
        let s = AES_256_CBC_SHA256.key_block_shape();
        assert_eq!(s.mac_key_len, 32);
        assert_eq!(s.enc_key_len, 32);
        assert_eq!(s.fixed_iv_len, 16);
        assert_eq!(s.explicit_nonce_len, 0);
    }

    #[test]
    fn wrong_seq_fails_mac() {
        let alg = &AES_256_CBC_SHA256;
        let mac_key = vec![0x11u8; alg.mac_len()];
        let enc_key = vec![0x22u8; alg.enc_key_len()];
        let fixed_iv = vec![0x33u8; alg.iv_len()];
        let mut enc = alg.encrypter(&mac_key, &enc_key, &fixed_iv).unwrap();
        let mut dec = alg.decrypter(&mac_key, &enc_key, &fixed_iv).unwrap();
        let plain = b"seq sensitive";
        let msg = EncodedMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: OutboundPlain::from(plain.as_slice()),
        };
        let mut out = vec![0u8; enc.encrypted_payload_len(plain.len())];
        let sealed = enc.encrypt(msg, 1, &mut out).unwrap();
        let mut wire = sealed.payload.to_vec();
        let inbound = EncodedMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: InboundOpaque(&mut wire),
        };
        assert!(dec.decrypt(inbound, 2).is_err());
    }
}
