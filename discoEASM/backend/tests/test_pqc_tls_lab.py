from __future__ import annotations

import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes import public_pqc
from app.scanning import ciphers, http, post_quantum, tls


def _run(*args: str) -> str:
    result = subprocess.run(args, check=True, capture_output=True, text=True, timeout=30)
    return result.stdout + result.stderr


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_listener(process: subprocess.Popen, port: int) -> None:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("openssl s_server exited before accepting connections")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("openssl s_server did not start listening")


def _make_lab(p: Path) -> dict[str, Path]:
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("OpenSSL CLI is required for the local TLS interoperability lab")
    version = _run(openssl, "version")
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version)
    if not match or tuple(map(int, match.groups())) < (3, 5, 0):
        pytest.skip(f"OpenSSL 3.5+ is required for ML-KEM and ML-DSA scenarios; found {version.strip()}")

    groups = _run(openssl, "list", "-tls-groups")
    signatures = _run(openssl, "list", "-signature-algorithms")
    if "X25519MLKEM768" not in groups or "ML-DSA-65" not in signatures.upper():
        pytest.skip("OpenSSL runtime does not expose X25519MLKEM768 and ML-DSA-65")

    p.mkdir(parents=True, exist_ok=True)
    root_key, root_cert = p / "classical-root.key", p / "classical-root.crt"
    _run(
        openssl, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(root_key), "-out", str(root_cert), "-days", "5",
        "-sha256", "-subj", "/CN=PQC TLS Lab Classical Root",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )

    ext = p / "leaf.ext"
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="ascii",
    )

    def issue_leaf(prefix: str, algorithm: str) -> tuple[Path, Path]:
        key, csr, cert = p / f"{prefix}.key", p / f"{prefix}.csr", p / f"{prefix}.crt"
        if algorithm == "rsa":
            _run(openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key))
        else:
            _run(openssl, "genpkey", "-algorithm", "ML-DSA-65", "-out", str(key))
        _run(openssl, "req", "-new", "-key", str(key), "-out", str(csr), "-subj", "/CN=localhost")
        _run(
            openssl, "x509", "-req", "-in", str(csr), "-CA", str(root_cert),
            "-CAkey", str(root_key), "-CAcreateserial", "-out", str(cert),
            "-days", "4", "-sha256", "-extfile", str(ext),
        )
        return key, cert

    classical_key, classical_cert = issue_leaf("classical-leaf", "rsa")
    mixed_key, mixed_cert = issue_leaf("mldsa-leaf-classical-ca", "mldsa")

    pq_key, pq_cert = p / "mldsa-self-signed.key", p / "mldsa-self-signed.crt"
    _run(openssl, "genpkey", "-algorithm", "ML-DSA-65", "-out", str(pq_key))
    _run(
        openssl, "req", "-new", "-x509", "-key", str(pq_key), "-out", str(pq_cert),
        "-days", "4", "-subj", "/CN=localhost",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    )
    return {
        "openssl": Path(openssl),
        "root": root_cert,
        "classical_key": classical_key,
        "classical_cert": classical_cert,
        "mixed_key": mixed_key,
        "mixed_cert": mixed_cert,
        "pq_key": pq_key,
        "pq_cert": pq_cert,
    }


@pytest.fixture(scope="module")
def tls_lab(tmp_path_factory):
    return _make_lab(tmp_path_factory.mktemp("pqc-tls-lab"))


class _TlsEndpoint:
    def __init__(self, openssl: Path, cert: Path, key: Path, group: str, sigalg: str, chain: Path | None = None):
        self.port = _free_port()
        command = [
            str(openssl), "s_server", "-accept", f"127.0.0.1:{self.port}",
            "-tls1_3", "-groups", group, "-sigalgs", sigalg,
            "-cert", str(cert), "-key", str(key), "-www",
        ]
        if chain is not None:
            command.extend(["-cert_chain", str(chain)])
        self.process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        _wait_for_listener(self.process, self.port)

    def close(self):
        self.process.terminate()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=3)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _patch_test_only_loopback_resolution(monkeypatch):
    # The production portal rejects private/loopback targets. This test-only
    # patch substitutes the DNS boundary after the target has been parsed;
    # every socket and OpenSSL connection still reaches only 127.0.0.1.
    for module in (public_pqc, tls, ciphers, http, post_quantum):
        monkeypatch.setattr(module, "resolve_public_addresses", lambda *a, **k: ["127.0.0.1"])


@pytest.mark.parametrize(
    ("scenario", "expected_verdict", "expected_kex", "expected_pq_sig"),
    [
        ("classical", "far", False, False),
        ("hybrid_classical_pki", "near", True, False),
        ("mixed_pqc_leaf_classical_ca", "near", True, True),
        ("full_pqc", "ready", True, True),
    ],
)
def test_real_tls_endpoints_produce_expected_readiness(
    tls_lab, tmp_path, monkeypatch, scenario, expected_verdict, expected_kex, expected_pq_sig
):
    _patch_test_only_loopback_resolution(monkeypatch)
    if scenario == "classical":
        cert, key, chain = tls_lab["classical_cert"], tls_lab["classical_key"], tls_lab["root"]
        group, sigalg, trust_file = "X25519", "rsa_pss_rsae_sha256", tls_lab["root"]
    elif scenario == "hybrid_classical_pki":
        cert, key, chain = tls_lab["classical_cert"], tls_lab["classical_key"], tls_lab["root"]
        group, sigalg, trust_file = "X25519MLKEM768:X25519", "rsa_pss_rsae_sha256", tls_lab["root"]
    elif scenario == "mixed_pqc_leaf_classical_ca":
        cert, key, chain = tls_lab["mixed_cert"], tls_lab["mixed_key"], tls_lab["root"]
        group, sigalg, trust_file = "X25519MLKEM768:X25519", "mldsa65", tls_lab["root"]
    else:
        cert, key, chain = tls_lab["pq_cert"], tls_lab["pq_key"], None
        group, sigalg, trust_file = "X25519MLKEM768", "mldsa65", tls_lab["pq_cert"]

    monkeypatch.setenv("SSL_CERT_FILE", str(trust_file))
    with _TlsEndpoint(tls_lab["openssl"], cert, key, group, sigalg, chain) as endpoint:
        app = FastAPI()
        app.include_router(public_pqc.router)
        response = TestClient(app).post(
            "/api/public/pqc-readiness",
            json={"target": f"https://localhost:{endpoint.port}"},
        )

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["verdict"] == expected_verdict, result.get("verdict_reasons")
    assert result["summary"]["tls13"] is True
    assert result["summary"]["certificate_trust"] == "valid"
    assert result["summary"]["pqc_hybrid_key_exchange"] is expected_kex
    assert result["summary"]["pqc_signature_scheme_accepted"] is expected_pq_sig

    profiles = result["readiness_profiles"]["profiles"]
    assert profiles["external_endpoint"]["status"] == expected_verdict.upper()
    if scenario == "mixed_pqc_leaf_classical_ca":
        assert result["post_quantum"]["certificate_public_keys"]["verdict"] == "mixed_pq_and_classical_observed"
        assert result["readiness_profiles"]["dimensions"]["pki_public_keys"]["status"] == "mixed_observed"
        assert profiles["strict_full_pqc"]["status"] == "NEAR"
    if scenario == "full_pqc":
        assert result["post_quantum"]["certificate_signatures"]["verdict"] == "pq_signature_observed"
        assert result["post_quantum"]["certificate_public_keys"]["verdict"] == "pq_public_key_observed"
        assert profiles["strict_full_pqc"]["status"] == "READY"
