#!/usr/bin/env python3
"""Multi-cipher interop: OpenSSL (Python ssl) client vs legacy_tls12_server.

Avoids shell quoting of cipher strings like AES256-SHA256:@SECLEVEL=0.
Run from rustls repo root:
  python examples/legacy_tls12_interop.py
"""

from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER_EXE = ROOT / "target" / "debug" / "legacy_tls12_server.exe"
if not SERVER_EXE.exists():
    SERVER_EXE = ROOT / "target" / "debug" / "legacy_tls12_server"

CERT = ROOT / "test-ca" / "rsa-2048" / "end.fullchain"
KEY = ROOT / "test-ca" / "rsa-2048" / "end.key"
HOST, PORT = "127.0.0.1", 4443

# OpenSSL cipher name -> expected suite label fragment (for logging)
CIPHERS = [
    "AES256-SHA256",  # TLS_RSA_WITH_AES_256_CBC_SHA256  0x003d
    "AES128-SHA256",  # TLS_RSA_WITH_AES_128_CBC_SHA256  0x003c
    "AES256-SHA",     # TLS_RSA_WITH_AES_256_CBC_SHA     0x0035
    "AES128-SHA",     # TLS_RSA_WITH_AES_128_CBC_SHA     0x002f
]


def port_in_use(host: str, port: int) -> bool:
    """True if bind fails (something is listening). Do NOT connect —
    the demo server accepts only one connection."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def wait_listening(proc: subprocess.Popen, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=1)
            raise RuntimeError(
                f"server exited early: rc={proc.returncode}\n"
                f"stdout={out.decode(errors='replace')}\n"
                f"stderr={err.decode(errors='replace')}"
            )
        if port_in_use(HOST, PORT):
            # Give accept() a moment to be ready after bind.
            time.sleep(0.05)
            return
        time.sleep(0.05)
    raise RuntimeError("server did not bind within timeout")


def start_server() -> subprocess.Popen:
    # Free the port if a previous server is stuck.
    if port_in_use(HOST, PORT):
        time.sleep(0.5)
    env = os.environ.copy()
    env["RUST_LOG"] = env.get("RUST_LOG", "info")
    proc = subprocess.Popen(
        [str(SERVER_EXE), str(CERT), str(KEY), f"{HOST}:{PORT}"],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    wait_listening(proc)
    return proc


def client_once(cipher: str) -> tuple[str, str, bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    # Pass cipher only via Python API — never via shell expansion.
    ctx.set_ciphers(f"{cipher}:@SECLEVEL=0")
    with socket.create_connection((HOST, PORT), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname="localhost") as ssock:
            version = ssock.version()
            negotiated = ssock.cipher()
            ssock.sendall(b"ping")
            data = ssock.recv(64)
            return version or "?", str(negotiated), data


def main() -> int:
    if not SERVER_EXE.exists():
        print(f"FAIL: server binary missing: {SERVER_EXE}", file=sys.stderr)
        print(
            "Build with:\n"
            "  cargo build -p rustls-examples --features legacy-tls12 --bin legacy_tls12_server",
            file=sys.stderr,
        )
        return 2

    print(f"OpenSSL: {ssl.OPENSSL_VERSION}")
    print(f"Server:  {SERVER_EXE}")
    print(f"Target:  {HOST}:{PORT}")
    print("-" * 60)

    results: list[tuple[str, bool, str]] = []
    for cipher in CIPHERS:
        proc = None
        try:
            proc = start_server()
            version, negotiated, data = client_once(cipher)
            ok = data == b"PONG" and "TLSv1.2" in (version or "")
            # Brief settle so server can exit cleanly
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            status = "PASS" if ok else "FAIL"
            detail = f"{version} {negotiated} recv={data!r}"
            print(f"{status}  {cipher:16}  {detail}")
            results.append((cipher, ok, detail))
        except Exception as e:
            if proc is not None:
                proc.kill()
                try:
                    _, err = proc.communicate(timeout=2)
                    err_s = err.decode(errors="replace")[-500:]
                except Exception:
                    err_s = ""
            else:
                err_s = ""
            print(f"FAIL  {cipher:16}  {e}")
            if err_s:
                print(f"      server stderr: {err_s}")
            results.append((cipher, False, str(e)))
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()

    print("-" * 60)
    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"{passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
