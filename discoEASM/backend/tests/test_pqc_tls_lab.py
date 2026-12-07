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
        "root_key": root_key,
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
    def __init__(self, openssl: Path, cert: Path, key: Path, group: str, sigalg: str, chain: Path | None = None, tls_version: str = "tls1_3"):
        self.port = _free_port()
        command = [
            str(openssl), "s_server", "-accept", f"127.0.0.1:{self.port}",
            f"-{tls_version}", "-groups", group, "-sigalgs", sigalg,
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
    tls_lab, monkeypatch, scenario, expected_verdict, expected_kex, expected_pq_sig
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
        group, sigalg, trust_file = "X25519MLKEM768:X25519", "mldsa65", tls_lab["pq_cert"]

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



def _make_signed_leaf(tls_lab: dict[str, Path], directory: Path, *, cn: str, expired: bool = False, issuer_key: Path | None = None, issuer_cert: Path | None = None) -> tuple[Path, Path]:
    """Create a real RSA leaf with selectable SAN/CN and validity, signed by the chosen CA."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_key_path = issuer_key or tls_lab["root_key"]
    ca_cert_path = issuer_cert or tls_lab["root"]
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(days=20) if expired else now - timedelta(minutes=5)
    not_after = now - timedelta(days=10) if expired else now + timedelta(days=5)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = ca_cert.subject
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before.replace(tzinfo=None))
        .not_valid_after(not_after.replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=None, decipher_only=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key_path, cert_path = directory / f"{cn.replace('.', '-')}-leaf.key", directory / f"{cn.replace('.', '-')}-leaf.crt"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path


def _make_intermediate(tls_lab: dict[str, Path], directory: Path) -> tuple[Path, Path]:
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    root_key = serialization.load_pem_private_key(tls_lab["root_key"].read_bytes(), password=None)
    root = x509.load_pem_x509_certificate(tls_lab["root"].read_bytes())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PQC Lab Intermediate")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(root.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(minutes=5)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(days=5)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    key_path, cert_path = directory / "intermediate.key", directory / "intermediate.crt"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path


@pytest.mark.parametrize(
    ("scenario", "expected_trust", "expected_finding", "expected_verdict"),
    [
        ("expired", "invalid_observed", "tls-certificate-expired-trust", "far"),
        ("untrusted_ca", "invalid_observed", "tls-certificate-chain-untrusted", "far"),
        ("hostname_mismatch", "invalid_observed", "tls-certificate-hostname-mismatch", "far"),
        ("missing_intermediate", "invalid_observed", "tls-certificate-chain-untrusted", "far"),
    ],
)
def test_negative_certificate_validation_scenarios(tls_lab, monkeypatch, tmp_path, scenario, expected_trust, expected_finding, expected_verdict):
    _patch_test_only_loopback_resolution(monkeypatch)
    trust_file = tls_lab["root"]
    if scenario == "expired":
        key, cert = _make_signed_leaf(tls_lab, tmp_path, cn="localhost", expired=True)
    elif scenario == "hostname_mismatch":
        key, cert = _make_signed_leaf(tls_lab, tmp_path, cn="wrong-host.example")
    elif scenario == "untrusted_ca":
        untrusted_key = tmp_path / "untrusted-root.key"
        untrusted_cert = tmp_path / "untrusted-root.crt"
        _run(str(tls_lab["openssl"]), "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(untrusted_key), "-out", str(untrusted_cert), "-days", "5", "-sha256", "-subj", "/CN=Untrusted Lab Root", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        key, cert = _make_signed_leaf(tls_lab, tmp_path, cn="localhost", issuer_key=untrusted_key, issuer_cert=untrusted_cert)
    else:
        intermediate_key, intermediate_cert = _make_intermediate(tls_lab, tmp_path)
        key, cert = _make_signed_leaf(tls_lab, tmp_path, cn="localhost", issuer_key=intermediate_key, issuer_cert=intermediate_cert)

    monkeypatch.setenv("SSL_CERT_FILE", str(trust_file))
    with _TlsEndpoint(tls_lab["openssl"], cert, key, "X25519", "rsa_pss_rsae_sha256") as endpoint:
        app = FastAPI()
        app.include_router(public_pqc.router)
        response = TestClient(app).post("/api/public/pqc-readiness", json={"target": f"https://localhost:{endpoint.port}"})

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["summary"]["certificate_trust"] == expected_trust, result["tls"]["certificate_trust"]
    assert result["verdict"] == expected_verdict
    finding_ids = {item["id"] for item in result["findings"]}
    assert expected_finding in finding_ids
    if scenario == "missing_intermediate":
        # The server intentionally sends only the leaf; the scanner must not
        # fetch AIA or silently reconstruct the omitted intermediate.
        assert result["tls"]["certificate"]["chain_cert_count"] == 1


def test_tls13_classical_only_is_not_pqc_and_mlkem_without_pq_authentication_is_near(tls_lab, monkeypatch):
    _patch_test_only_loopback_resolution(monkeypatch)
    monkeypatch.setenv("SSL_CERT_FILE", str(tls_lab["root"]))
    app = FastAPI()
    app.include_router(public_pqc.router)

    with _TlsEndpoint(tls_lab["openssl"], tls_lab["classical_cert"], tls_lab["classical_key"], "X25519", "rsa_pss_rsae_sha256", tls_lab["root"]) as endpoint:
        classical = TestClient(app).post("/api/public/pqc-readiness", json={"target": f"https://localhost:{endpoint.port}"}).json()
    assert classical["summary"]["tls13"] is True
    assert classical["summary"]["pqc_hybrid_key_exchange"] is False
    assert classical["verdict"] == "far"

    with _TlsEndpoint(tls_lab["openssl"], tls_lab["classical_cert"], tls_lab["classical_key"], "X25519MLKEM768:X25519", "rsa_pss_rsae_sha256", tls_lab["root"]) as endpoint:
        hybrid_only = TestClient(app).post("/api/public/pqc-readiness", json={"target": f"https://localhost:{endpoint.port}"}).json()
    assert hybrid_only["summary"]["tls13"] is True
    assert hybrid_only["summary"]["pqc_hybrid_key_exchange"] is True
    assert hybrid_only["summary"]["pqc_signature_scheme_accepted"] is False
    assert hybrid_only["verdict"] == "near"


def test_tls12_only_downgrade_is_far_and_never_reported_as_tls13(tls_lab, monkeypatch):
    _patch_test_only_loopback_resolution(monkeypatch)
    monkeypatch.setenv("SSL_CERT_FILE", str(tls_lab["root"]))
    with _TlsEndpoint(tls_lab["openssl"], tls_lab["classical_cert"], tls_lab["classical_key"], "X25519MLKEM768:X25519", "rsa_pkcs1_sha256", tls_lab["root"], tls_version="tls1_2") as endpoint:
        app = FastAPI()
        app.include_router(public_pqc.router)
        response = TestClient(app).post("/api/public/pqc-readiness", json={"target": f"https://localhost:{endpoint.port}"})

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["summary"]["tls13"] is False
    assert result["verdict"] == "far"
    protocols = {item["version"]: item for item in result["tls"]["protocols"]}
    assert protocols["TLSv1.2"]["supported"] is True
    assert protocols["TLSv1.3"]["supported"] is None
