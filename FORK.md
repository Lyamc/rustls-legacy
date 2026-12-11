# rustls fork: legacy TLS 1.2 (static RSA + CBC)

This is a **fork** of [rustls/rustls](https://github.com/rustls/rustls) for interoperability with
**older embedded TLS clients** that only speak static RSA key exchange and CBC record protection
(e.g. `TLS_RSA_WITH_AES_256_CBC_SHA256`).

It is **not** stock rustls. Upstream deliberately rejects these suites
(see `rustls/src/manual/tlsvulns.rs`).

## Upstream sync

Merged upstream `rustls/rustls` `main` through **2026-12-11** (641 commits since
`dev.1`), including the 0.24 external-buffering/`Connection` API and the
`RecordEncrypter`/`RecordDecrypter` refactor.

Upstream dropped the in-tree `rustls-ring` provider; this fork keeps its own copy
in `rustls-ring/` because the legacy suites and static-RSA key-decryption hook
live there. All other provider changes follow upstream.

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

| Phase | Status |
|-------|--------|
| Feature skeleton (`legacy-tls12`, RSA KX enum, key-block MAC slots) | Done |
| CBC+HMAC record crypto (`Tls12CbcMacAlgorithm`, AES-CBC+SHA) | Done (unit tested) |
| Static RSA server handshake + suite constants | Done |
| OpenSSL interop (4 RSA-CBC suites) | **Done** (see below) |
| ids-rs dual-stack feature `legacy-tls-fork` | **Phase 1–3 complete** — **default** `ids-rs` backend; live controller OK; companion for catalog |
| Full ids-rs workspace 0.24 (drop companion) | Later (Phase 4; ecosystem) |
| Encrypt-then-MAC, 3DES, GCM-static-RSA, DHE, … | Not in this fork (companion crate covers catalog) |

### OpenSSL interop (2026-07-24)

Server: `legacy_tls12_server` + ring `legacy_tls12_provider()`.  
Client: Python 3 + OpenSSL 3.0 (`ssl` module), TLS 1.2 only, `@SECLEVEL=0`.

| OpenSSL cipher | IANA | Result |
|----------------|------|--------|
| `AES256-SHA256` | `TLS_RSA_WITH_AES_256_CBC_SHA256` (`0x003d`) | PASS (handshake + app data `PONG`) |
| `AES128-SHA256` | `TLS_RSA_WITH_AES_128_CBC_SHA256` (`0x003c`) | PASS |
| `AES256-SHA` | `TLS_RSA_WITH_AES_256_CBC_SHA` (`0x0035`) | PASS |
| `AES128-SHA` | `TLS_RSA_WITH_AES_128_CBC_SHA` (`0x002f`) | PASS |

Reproduce (from repo root, after building the example):

```text
cargo build -p rustls-examples --features legacy-tls12 --bin legacy_tls12_server
python examples/legacy_tls12_interop.py
```

Single-cipher manual check:

```text
cargo run -p rustls-examples --features legacy-tls12 --bin legacy_tls12_server -- \
  test-ca/rsa-2048/end.fullchain test-ca/rsa-2048/end.key 127.0.0.1:4443
```

```python
import socket, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.set_ciphers("AES256-SHA256:@SECLEVEL=0")  # set in Python only — avoid shell `$` expansion
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 4443)), server_hostname="localhost")
print(s.version(), s.cipher())
s.sendall(b"ping")
print(s.recv(64))
```

### Using legacy suites (ring provider)

```rust,ignore
use rustls_ring::{legacy_tls12_provider, LEGACY_TLS12_CIPHER_SUITES};
// Or: CryptoProvider { tls12_cipher_suites: LEGACY_TLS12_CIPHER_SUITES.into(), ..DEFAULT_PROVIDER }

let provider = legacy_tls12_provider();
let config = rustls::ServerConfig::builder(provider.into())
    .with_no_client_auth()
    .with_single_cert(identity, key)?;
// Older embedded clients often omit EMS:
// config.require_ems = false;
```

Suites (not in default lists):

- `TLS_RSA_WITH_AES_256_CBC_SHA256` (`0x003d`) — primary controller target
- `TLS_RSA_WITH_AES_128_CBC_SHA256`, `AES_256_CBC_SHA`, `AES_128_CBC_SHA`

## Relationship to ids-rs

The standalone crate `rustls-legacy-tls` (in the ids-rs workspace) is a **parallel
server stack** used in production for the IDS binary port until a full cutover is viable.

| Layer | ids-rs today | This fork |
|-------|--------------|-----------|
| rustls crate | **0.23** (crates.io) + Graviola | **0.24.0-dev** (path) |
| IDS binary port | `rustls-legacy-tls` companion | `legacy_tls12_provider` + tokio-rustls (planned) |
| Modern HTTPS / weather | tokio-rustls + Graviola | same (stock path) |
| Suite breadth | Full spreadsheet (CBC, 3DES, GCM, DHE, CCM, EtM, …) | Four RSA-CBC suites only |

### Why ids-rs is not path-dep on this fork yet

1. **Semver / API**: fork is rustls **0.24-dev**; ids-rs, `tokio-rustls` 0.26, `rustls-graviola` 0.4, and `reqwest` are on the **0.23** line (`CryptoProvider` field layout, builder APIs, `Identity`, etc. differ).
2. **Provider surface**: modern stack uses **Graviola**; legacy suites are implemented on **ring** in this fork. Dual providers in one process is doable but needs careful wiring (not a drop-in path replace).
3. **Catalog parity**: controller primary suite (`0x003d`) works here; spreadsheet extras (3DES, EtM, DHE, …) remain only in `rustls-legacy-tls`.
4. **Risk**: production dual-stack already works with the companion crate. Cutover should be a deliberate 0.24 workspace migration, not a half-patched path dep.

### Recommended cutover path (later)

1. Wait for or pin a coherent **rustls 0.24** ecosystem (tokio-rustls, graviola or ring-only modern, reqwest).
2. Point ids-rs workspace `rustls` at this fork with `features = ["legacy-tls12"]` (or a git rev).
3. Implement `IdsTlsAcceptor` via `tokio_rustls::TlsAcceptor` + `legacy_tls12_provider()` + RSA cert; keep modern listeners on AEAD suites.
4. Run `e2e_legacy_tls` + live controller against the fork path.
5. Retire handshake code in `rustls-legacy-tls` once parity is proven (or keep it for suites the fork never grows).

Until then: **keep dual-stack** — companion for IDS port, stock 0.23 + Graviola for modern TLS.
