//! Minimal TLS 1.2 **static RSA + CBC** server (fork feature `legacy-tls12`).
//!
//! Listens for **one** connection, completes the handshake, then echoes app data (`PONG`).
//!
//! ```text
//! cargo build -p rustls-examples --features legacy-tls12 --bin legacy_tls12_server
//! cargo run -p rustls-examples --features legacy-tls12 --bin legacy_tls12_server -- \
//!   test-ca/rsa-2048/end.fullchain test-ca/rsa-2048/end.key 127.0.0.1:4443
//!
//! # Multi-cipher OpenSSL interop (preferred — avoids shell quoting of @SECLEVEL):
//! python examples/legacy_tls12_interop.py
//!
//! # Single-cipher smoke (set cipher inside Python only):
//! python -c "
//! import socket,ssl
//! ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
//! ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
//! ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_2
//! ctx.set_ciphers('AES256-SHA256:@SECLEVEL=0')
//! s=ctx.wrap_socket(socket.create_connection(('127.0.0.1',4443)), server_hostname='localhost')
//! print(s.version(), s.cipher()); s.sendall(b'ping'); print(s.recv(64))
//! "
//! ```

use core::error::Error as StdError;
use std::env;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use rustls::crypto::Identity;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{Connection, ServerConfig, VecInput};
use rustls_ring::legacy_tls12_provider;
use rustls_util::Stream;

fn main() -> Result<(), Box<dyn StdError>> {
    let mut args = env::args().skip(1);
    let cert_file = args
        .next()
        .unwrap_or_else(|| "test-ca/rsa-2048/end.fullchain".into());
    let key_file = args
        .next()
        .unwrap_or_else(|| "test-ca/rsa-2048/end.key".into());
    let bind = args
        .next()
        .unwrap_or_else(|| "127.0.0.1:4443".into());

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_file)?
        .map(|c| c.map_err(|e| std::io::Error::other(format!("cert: {e}"))))
        .collect::<Result<_, _>>()?;
    let private_key = PrivateKeyDer::from_pem_file(&key_file)
        .map_err(|e| std::io::Error::other(format!("key: {e}")))?;

    let provider = Arc::new(legacy_tls12_provider());
    let mut config = ServerConfig::builder(provider)
        .with_no_client_auth()
        .with_single_cert(Arc::new(Identity::from_cert_chain(certs)?), private_key)?;
    // Older embedded clients often omit EMS; do not require it for this demo.
    config.require_ems = false;

    eprintln!(
        "legacy_tls12_server listening on {bind} (static RSA + CBC suites only) cert={cert_file}"
    );
    let listener = TcpListener::bind(&bind)?;
    let (mut tcp_stream, peer) = listener.accept()?;
    eprintln!("accepted {peer}");

    let mut conn = Connection::new(Arc::new(config))?;
    let mut input = VecInput::default();
    let mut received_plaintext = Vec::new();
    let mut output = Vec::new();
    let mut tls = Stream::new(
        &mut input,
        &mut received_plaintext,
        &mut output,
        &mut conn,
        &mut tcp_stream,
    );

    // Completes handshake while reading first app data.
    let mut buf = [0u8; 256];
    let n = tls.read(&mut buf)?;
    drop(tls);
    eprintln!(
        "handshake ok; negotiated={:?} read {n} bytes: {:?}",
        conn.negotiated_cipher_suite()
            .map(|s| format!("{s:?}")),
        &buf[..n]
    );
    let mut tls = Stream::new(
        &mut input,
        &mut received_plaintext,
        &mut output,
        &mut conn,
        &mut tcp_stream,
    );
    tls.write_all(b"PONG")?;
    tls.flush()?;
    eprintln!("done");
    Ok(())
}
