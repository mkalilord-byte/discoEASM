"""Certificate metadata extraction and evidence-based cryptographic hygiene checks."""
from __future__ import annotations
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

def _name(cert: x509.Certificate, oid, issuer: bool = False) -> str | None:
    values = (cert.issuer if issuer else cert.subject).get_attributes_for_oid(oid)
    return values[0].value if values else None

def parse_certificate_chain(der_chain: list[bytes]) -> dict:
    parsed = []
    now = datetime.now(timezone.utc)
    for index, der in enumerate(der_chain):
        cert = x509.load_der_x509_certificate(der)
        not_before = (
            cert.not_valid_before_utc
            if hasattr(cert, "not_valid_before_utc")
            else cert.not_valid_before.replace(tzinfo=timezone.utc)
        )
        not_after = (
            cert.not_valid_after_utc
            if hasattr(cert, "not_valid_after_utc")
            else cert.not_valid_after.replace(tzinfo=timezone.utc)
        )
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            dns_names = san.get_values_for_type(x509.DNSName)
            ip_names = [str(v) for v in san.get_values_for_type(x509.IPAddress)]
            uri_names = san.get_values_for_type(x509.UniformResourceIdentifier)
            email_names = san.get_values_for_type(x509.RFC822Name)
        except x509.ExtensionNotFound:
            dns_names, ip_names, uri_names, email_names = [], [], [], []

        def extension(oid):
            try:
                return cert.extensions.get_extension_for_oid(oid)
            except x509.ExtensionNotFound:
                return None

        basic_constraints = extension(ExtensionOID.BASIC_CONSTRAINTS)
        key_usage = extension(ExtensionOID.KEY_USAGE)
        extended_key_usage = extension(ExtensionOID.EXTENDED_KEY_USAGE)
        subject_key_id = extension(ExtensionOID.SUBJECT_KEY_IDENTIFIER)
        authority_key_id = extension(ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
        authority_info = extension(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
        crl_points = extension(ExtensionOID.CRL_DISTRIBUTION_POINTS)
        policies = extension(ExtensionOID.CERTIFICATE_POLICIES)
        try:
            public_key = cert.public_key()
        except Exception:
            public_key = None
        try:
            public_key_oid = cert.public_key_algorithm_oid.dotted_string
        except (AttributeError, ValueError):
            public_key_oid = None
        try:
            signature_oid = cert.signature_algorithm_oid.dotted_string
        except (AttributeError, ValueError):
            signature_oid = None
        key_curve = None
        public_exponent = None
        if isinstance(public_key, rsa.RSAPublicKey):
            key_type, key_size = "RSA", public_key.key_size
            public_exponent = public_key.public_numbers().e
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            key_type, key_size = "EC", public_key.key_size
            key_curve = public_key.curve.name
        elif isinstance(public_key, dsa.DSAPublicKey):
            key_type, key_size = "DSA", public_key.key_size
        elif isinstance(public_key, ed25519.Ed25519PublicKey):
            key_type, key_size = "Ed25519", 256
        elif isinstance(public_key, ed448.Ed448PublicKey):
            key_type, key_size = "Ed448", 448
        elif public_key is None:
            key_type, key_size = "unknown", None
        else:
            key_type, key_size = type(public_key).__name__, None
        try:
            signature_hash = cert.signature_hash_algorithm.name
        except Exception:
            signature_hash = "unknown"
        def general_name_value(name):
            if isinstance(name, x509.DirectoryName):
                return name.value.rfc4514_string()
            return str(getattr(name, "value", name))

        key_usage_data = None
        if key_usage:
            usage = key_usage.value
            def safe_usage(name):
                try:
                    return bool(getattr(usage, name))
                except ValueError:
                    return None
            key_usage_data = {name: safe_usage(name) for name in (
                "digital_signature", "content_commitment", "key_encipherment",
                "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
                "encipher_only", "decipher_only",
            )}
        aia_data = []
        if authority_info:
            aia_data = [{
                "method_oid": item.access_method.dotted_string,
                "location": general_name_value(item.access_location),
            } for item in authority_info.value]
        crl_urls = []
        if crl_points:
            for point in crl_points.value:
                crl_urls.extend(
                    general_name_value(name) for name in (point.full_name or [])
                    if isinstance(name, (x509.UniformResourceIdentifier, x509.DirectoryName))
                )
        parsed.append({
            "chain_index": index,
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "subject_cn": _name(cert, NameOID.COMMON_NAME),
            "issuer_cn": _name(cert, NameOID.COMMON_NAME, issuer=True),
            "serial_number": format(cert.serial_number, "x"),
            "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "expired": not_after < now,
            "not_yet_valid": not_before > now,
            "dns_sans": dns_names,
            "ip_sans": ip_names,
            "uri_sans": uri_names,
            "email_sans": email_names,
            "basic_constraints": ({
                "ca": basic_constraints.value.ca,
                "path_length": basic_constraints.value.path_length,
            } if basic_constraints else None),
            "key_usage": key_usage_data,
            "extended_key_usage_oids": (
                [oid.dotted_string for oid in extended_key_usage.value]
                if extended_key_usage else []
            ),
            "subject_key_identifier": (
                subject_key_id.value.digest.hex() if subject_key_id else None
            ),
            "authority_key_identifier": (
                authority_key_id.value.key_identifier.hex()
                if authority_key_id and authority_key_id.value.key_identifier else None
            ),
            "authority_information_access": aia_data,
            "crl_distribution_points": crl_urls,
            "certificate_policy_oids": (
                [policy.policy_identifier.dotted_string for policy in policies.value]
                if policies else []
            ),
            "critical_extension_oids": [
                item.oid.dotted_string for item in cert.extensions if item.critical
            ],
            "public_key_type": key_type,
            "public_key_bits": key_size,
            "public_key_curve": key_curve,
            "public_key_exponent": public_exponent,
            "public_key_oid": public_key_oid,
            "signature_oid": signature_oid,
            "signature_hash": signature_hash,
        })
    chain_linkage = [{
        "child_index": index,
        "issuer_matches_next_subject": parsed[index]["issuer"] == parsed[index + 1]["subject"],
        "signature_verified": False,
        "note": "Name linkage only; this field does not cryptographically verify the certificate signature.",
    } for index in range(max(0, len(parsed) - 1))]
    return {
        "certificates": parsed,
        "chain_cert_count": len(parsed),
        "chain_source": ("peer_chain" if len(parsed) > 1 else "peer_leaf_only") if parsed else "unavailable",
        "chain_linkage": chain_linkage,
        "trust_validation": "not_performed",
        "limitations": [
            "The peer may omit root or intermediate certificates.",
            "Chain linkage compares issuer and subject names only; trust validation is a separate operation.",
            "AIA and CRL URLs are inventoried but are not fetched by this scanner.",
        ],
    }

def certificate_security_findings(certificate_info: dict) -> list[dict]:
    """Emit only directly observed weak-key/signature findings, with certificate evidence."""
    findings = []
    for cert in certificate_info.get("certificates", []):
        evidence = {"chain_index": cert["chain_index"], "sha256_fingerprint": cert["sha256_fingerprint"], "public_key_type": cert["public_key_type"], "public_key_bits": cert["public_key_bits"], "signature_hash": cert["signature_hash"]}
        key_type, bits = cert["public_key_type"], cert["public_key_bits"]
        if (key_type == "RSA" and bits is not None and bits < 2048) or (key_type == "DSA" and bits is not None and bits < 2048) or (key_type == "EC" and bits is not None and bits < 224):
            findings.append({"id": "tls-certificate-weak-public-key", "title": "TLS certificate uses a weak public key", "severity": "high" if key_type in ("RSA", "DSA") and bits is not None and bits < 1024 else "medium", "confidence": "confirmed", "evidence": evidence, "description": f"The presented certificate contains a {key_type} public key of {bits} bits, below the configured minimum for this key type."})
        if cert["signature_hash"].lower() in ("md5", "sha1"):
            findings.append({"id": "tls-certificate-weak-signature", "title": "TLS certificate uses a weak signature hash", "severity": "high" if cert["signature_hash"].lower() == "md5" else "medium", "confidence": "confirmed", "evidence": evidence, "description": f"The presented certificate is signed using {cert['signature_hash']}, which is no longer considered an appropriate certificate signature hash."})
    return findings
