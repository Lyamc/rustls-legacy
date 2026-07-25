# rustls fork: legacy TLS 1.2 (static RSA + CBC)

This is a **fork** of [rustls/rustls](https://github.com/rustls/rustls) for interoperability with
**older embedded TLS clients** that only speak static RSA key exchange and CBC record protection
(e.g. `TLS_RSA_WITH_AES_256_CBC_SHA256`).

It is **not** stock rustls. Upstream deliberately rejects these suites
(see `rustls/src/manual/tlsvulns.rs`).

## Security warning

Static RSA has **no forward secrecy**. CBC MAC-then-encrypt has a long history of
implementation vulnerabilities. Enable legacy support only on dedicated listeners for
devices that cannot use modern ECDHE + AEAD. Prefer stock rustls for everything else.

## Feature flag

```toml
rustls = { path = "...", features = ["legacy-tls12"] }
```

- **Off (default):** behaviour should match upstream defaults.
- **On:** compiles RSA key-exchange and CBC+HMAC record paths. Suites are still
  **opt-in** via an explicit provider cipher list (not injected into safe defaults).

## Status

Experimental.

| Phase | Status |
|-------|--------|
| Feature skeleton (`legacy-tls12`, RSA KX enum, key-block MAC slots) | Done |
| CBC+HMAC record crypto (`Tls12CbcMacAlgorithm`, AES-CBC+SHA) | Done (unit tested) |
| Static RSA server handshake + suite constants | Done (compile; interop TBD) |
| ids-rs / tokio-rustls cutover + full interop | Later |

### Using legacy suites (ring provider)

```rust,ignore
use rustls_ring::{legacy_tls12_provider, LEGACY_TLS12_CIPHER_SUITES};
// Or: CryptoProvider { tls12_cipher_suites: LEGACY_TLS12_CIPHER_SUITES.into(), ..DEFAULT_PROVIDER }

let provider = legacy_tls12_provider();
let config = rustls::ServerConfig::builder_with_provider(provider.into())
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
```

Suites (not in default lists):

- `TLS_RSA_WITH_AES_256_CBC_SHA256` (`0x003d`) — primary controller target
- `TLS_RSA_WITH_AES_128_CBC_SHA256`, `AES_256_CBC_SHA`, `AES_128_CBC_SHA`

## Relationship to ids-rs

The standalone crate `rustls-legacy-tls` (in the ids-rs workspace) is a parallel
server stack used until this fork reaches parity. Long-term intent: serve legacy
ports via **tokio-rustls + this fork**, then retire the standalone handshake.
