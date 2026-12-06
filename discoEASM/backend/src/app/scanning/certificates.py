"""Certificate metadata extraction; trust validation is reported separately."""
from __future__ import annotations
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

def _name(cert: x509.Certificate, oid, issuer: bool = False) -> str | None:
    values = (cert.issuer if issuer else cert.subject).get_attributes_for_oid(oid)
    return values[0].value if values else None

def parse_certificate_chain(der_chain: list[bytes]) -> dict:
    parsed = []
    now = datetime.now(timezone.utc)
    for index, der in enumerate(der_chain):
        cert = x509.load_der_x509_certificate(der)
        not_before = getattr(cert, "not_valid_before_utc", cert.not_valid_before.replace(tzinfo=timezone.utc))
        not_after = getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=timezone.utc))
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            dns_names = san.get_values_for_type(x509.DNSName)
            ip_names = [str(v) for v in san.get_values_for_type(x509.IPAddress)]
        except x509.ExtensionNotFound:
            dns_names, ip_names = [], []
        parsed.append({"chain_index": index, "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(), "subject_cn": _name(cert, NameOID.COMMON_NAME), "issuer_cn": _name(cert, NameOID.COMMON_NAME, issuer=True), "serial_number": format(cert.serial_number, "x"), "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(), "not_before": not_before.isoformat(), "not_after": not_after.isoformat(), "expired": not_after < now, "not_yet_valid": not_before > now, "dns_sans": dns_names, "ip_sans": ip_names})
    return {"certificates": parsed, "chain_cert_count": len(parsed), "chain_source": ("peer_chain" if len(parsed) > 1 else "peer_leaf_only") if parsed else "unavailable", "trust_validation": "not_performed"}
