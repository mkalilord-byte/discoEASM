import ipaddress
import json
import os
import socket
import ssl
import tempfile
import time
import warnings
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from .models import ScanResult

MAX_HOSTS = 32
DEFAULT_PORTS = "80,443"
SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Server",
)
REQUIRED_SECURITY_HEADERS = tuple(
    header for header in SECURITY_HEADERS if header != "Server"
)
TLS_VERSIONS = ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")
OBSOLETE_TLS_VERSIONS = ("TLSv1.0", "TLSv1.1")
HTTPS_PORTS = (443, 8443, 9443)
TLS13_CIPHERS = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
)
CIPHER_ENUM_TIMEOUT = 1.5
CRITICAL_SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
)


def _target_value(target, name, default=None):
    if isinstance(target, dict):
        return target.get(name, default)
    return getattr(target, name, default)


def parse_ports(ports):
    if isinstance(ports, int):
        items = [str(ports)]
    elif isinstance(ports, (list, tuple, set)):
        items = [str(item) for item in ports]
    else:
        items = str(ports or "").replace(";", ",").split(",")

    parsed = set()
    for item in items:
        token = item.strip()
        if not token:
            continue
        if "-" in token:
            start_text, end_text = token.split("-", 1)
            try:
                start = int(start_text)
                end = int(end_text)
            except ValueError:
                continue
            if start > end:
                start, end = end, start
            for port in range(max(1, start), min(65535, end) + 1):
                parsed.add(port)
            continue
        try:
            port = int(token)
        except ValueError:
            continue
        if 1 <= port <= 65535:
            parsed.add(port)

    if not parsed:
        parsed = {80, 443}
    return sorted(parsed)


def expand_targets(address):
    raw = str(address or "").strip()
    if not raw:
        return []

    if "/" in raw and "://" not in raw:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            pass
        else:
            hosts = []
            for host in network.hosts():
                hosts.append(str(host))
                if len(hosts) >= MAX_HOSTS:
                    break
            return hosts

    direct_ip = raw.strip("[]")
    try:
        ipaddress.ip_address(direct_ip)
    except ValueError:
        pass
    else:
        return [direct_ip]

    candidate = raw if "://" in raw or raw.startswith("//") else f"//{raw}"
    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
    except ValueError:
        hostname = None

    if not hostname:
        return []
    return [hostname.strip("[]")]


def _tls_version_values():
    return {
        "TLSv1.0": getattr(ssl.TLSVersion, "TLSv1", None),
        "TLSv1.1": getattr(ssl.TLSVersion, "TLSv1_1", None),
        "TLSv1.2": getattr(ssl.TLSVersion, "TLSv1_2", None),
        "TLSv1.3": getattr(ssl.TLSVersion, "TLSv1_3", None),
    }


def _tls_context(minimum, maximum):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = minimum
    context.maximum_version = maximum
    try:
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return context


def _cipher_rating(cipher_name, bit_strength=None, version=None):
    name = (cipher_name or "").upper()
    if not name:
        return "Male"
    if isinstance(bit_strength, int) and bit_strength < 128:
        return "Male"
    if version == "TLSv1.3" or name.startswith("TLS_"):
        if any(token in name for token in ("GCM", "CHACHA20", "POLY1305", "CCM")):
            return "Buono"
        return "Neutro"
    if any(
        token in name
        for token in (
            "NULL",
            "EXPORT",
            "RC4",
            "RC2",
            "DES",
            "MD5",
            "ANON",
            "ADH",
            "IDEA",
            "SEED",
        )
    ):
        return "Male"
    if "CBC" in name:
        return "Male"
    if name.endswith("-SHA") or name.endswith("_SHA") or "SHA1" in name:
        return "Male"
    pfs = "ECDHE" in name or "DHE" in name
    aead = any(token in name for token in ("GCM", "CHACHA20", "POLY1305", "CCM"))
    if pfs and aead:
        return "Buono"
    if aead:
        return "Neutro"
    return "Male"


def _cipher_candidates():
    candidates = []
    try:
        context = ssl.create_default_context()
        for item in context.get_ciphers():
            name = item.get("name")
            if name and name not in candidates:
                candidates.append(name)
    except (ssl.SSLError, ValueError):
        pass
    for name in TLS13_CIPHERS:
        if name not in candidates:
            candidates.append(name)
    return candidates


def _enumerate_ciphers(host, port, version, candidates, timeout):
    version_value = _tls_version_values().get(version)
    if version_value is None:
        return []

    if version == "TLSv1.3":
        context = _tls_context(version_value, version_value)
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                raw.settimeout(timeout)
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    cipher = tls.cipher() or (None, None, None)
                    if cipher[0]:
                        return [
                            {
                                "name": cipher[0],
                                "rating": _cipher_rating(
                                    cipher[0], cipher[2], version
                                ),
                                "bit_strength": cipher[2],
                                "protocol": version,
                            }
                        ]
        except (OSError, ValueError, ssl.SSLError):
            return []
        return []

    supported = {}
    for cipher_name in candidates:
        if cipher_name.startswith("TLS_"):
            continue
        context = _tls_context(version_value, version_value)
        try:
            context.set_ciphers(cipher_name)
        except (ssl.SSLError, ValueError):
            try:
                context.set_ciphers(f"{cipher_name}:@SECLEVEL=0")
            except (ssl.SSLError, ValueError):
                continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                raw.settimeout(timeout)
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    cipher = tls.cipher() or (None, None, None)
                    negotiated = cipher[0] or cipher_name
                    supported[negotiated] = {
                        "name": negotiated,
                        "rating": _cipher_rating(negotiated, cipher[2], version),
                        "bit_strength": cipher[2],
                        "protocol": version,
                    }
        except (OSError, ValueError, ssl.SSLError):
            continue
    return list(supported.values())


def check_tls_vulnerabilities(protocols, ciphers, host, port):
    protocol_records = []
    for item in protocols or []:
        if isinstance(item, dict):
            if item.get("supported", True):
                protocol_records.append(item)
        else:
            protocol_records.append({"version": str(item), "ciphers": []})

    versions = {str(record.get("version")) for record in protocol_records}
    cipher_items = []
    seen = set()
    for record in protocol_records:
        version = str(record.get("version")) if record.get("version") else None
        for cipher in record.get("ciphers") or []:
            name = cipher.get("name") if isinstance(cipher, dict) else str(cipher)
            if not name:
                continue
            key = (name.upper(), version)
            if key in seen:
                continue
            seen.add(key)
            cipher_items.append(
                {
                    "name": name.upper(),
                    "version": version,
                    "bit_strength": cipher.get("bit_strength") if isinstance(cipher, dict) else None,
                }
            )
    for cipher in ciphers or []:
        if isinstance(cipher, dict):
            name = cipher.get("name")
            version = cipher.get("protocol") or cipher.get("version")
            bits = cipher.get("bit_strength")
        else:
            name = str(cipher)
            version = None
            bits = None
        if not name:
            continue
        key = (name.upper(), str(version) if version else None)
        if key in seen:
            continue
        seen.add(key)
        cipher_items.append(
            {
                "name": name.upper(),
                "version": str(version) if version else None,
                "bit_strength": bits,
            }
        )

    cbc_ciphers = [item for item in cipher_items if "CBC" in item["name"]]
    des_ciphers = [
        item
        for item in cipher_items
        if "3DES" in item["name"] or "DES" in item["name"]
    ]
    rc4_ciphers = [item for item in cipher_items if "RC4" in item["name"]]
    export_ciphers = [
        item
        for item in cipher_items
        if any(token in item["name"] for token in ("EXP", "NULL", "ANON"))
        or (isinstance(item["bit_strength"], int) and 0 < item["bit_strength"] < 1024)
    ]
    static_rsa_ciphers = []
    for item in cipher_items:
        name = item["name"]
        if name.startswith("TLS_RSA_"):
            static_rsa_ciphers.append(item)
            continue
        if name.startswith("TLS_"):
            continue
        if "ECDHE" in name or "DHE" in name or "ADH" in name or "AECDH" in name:
            continue
        if name.startswith(("AES", "DES", "3DES", "RC4", "CAMELLIA", "IDEA", "SEED")):
            static_rsa_ciphers.append(item)

    poodle = "SSLv3" in versions or (
        "TLSv1.0" in versions and bool(cbc_ciphers)
    )
    beast = "TLSv1.0" in versions and bool(cbc_ciphers)
    sweet32 = bool(des_ciphers)
    lucky13 = any(
        item["version"] in ("TLSv1.1", "TLSv1.2") for item in cbc_ciphers
    )
    rc4 = bool(rc4_ciphers)
    logjam = bool(export_ciphers)
    robot = bool(static_rsa_ciphers)

    downgrade = any(version in ("TLSv1.0", "TLSv1.1") for version in versions)
    if not downgrade and host and port:
        for version in OBSOLETE_TLS_VERSIONS:
            version_value = _tls_version_values().get(version)
            if version_value is None:
                continue
            context = _tls_context(version_value, version_value)
            try:
                with socket.create_connection((host, port), timeout=2.0) as raw:
                    raw.settimeout(2.0)
                    with context.wrap_socket(raw, server_hostname=host):
                        downgrade = True
                        break
            except (OSError, ValueError, ssl.SSLError):
                continue
    if "TLSv1.0" in versions or "TLSv1.1" in versions:
        downgrade = True

    return [
        {
            "name": "POODLE",
            "cve": "CVE-2014-3566",
            "severity": "Alta",
            "vulnerable": poodle,
            "description": "SSLv3 o TLS 1.0 con cipher CBC attivi consentono attacchi di padding oracle.",
        },
        {
            "name": "BEAST",
            "cve": "CVE-2011-3389",
            "severity": "Media",
            "vulnerable": beast,
            "description": "TLS 1.0 con cipher CBC supporta attacchi di tipo chosen-plaintext.",
        },
        {
            "name": "SWEET32",
            "cve": "CVE-2016-2183",
            "severity": "Media",
            "vulnerable": sweet32,
            "description": "Cipher a blocco 64-bit (3DES/DES) attive consentono attacchi di collisione.",
        },
        {
            "name": "LUCKY13",
            "cve": "CVE-2013-0169",
            "severity": "Media",
            "vulnerable": lucky13,
            "description": "Cipher CBC abilitate su TLS 1.1/1.2 espongono a timing attack.",
        },
        {
            "name": "RC4 / Bar Mitzvah",
            "cve": "CVE-2015-2808",
            "severity": "Alta",
            "vulnerable": rc4,
            "description": "Cipher RC4 supportate presentano debolezze crittografiche note.",
        },
        {
            "name": "Logjam / Export Ciphers",
            "cve": "CVE-2015-4000",
            "severity": "Critica",
            "vulnerable": logjam,
            "description": "Cipher EXP/NULL/ANON o DH inferiore a 1024 bit consentono downgrade della crittografia.",
        },
        {
            "name": "ROBOT / RSA Key Exchange",
            "cve": "CVE-2017-13099",
            "severity": "Media",
            "vulnerable": robot,
            "description": "Cipher statiche TLS_RSA_ senza PFS possono essere esposte ad attacchi ROBOT.",
        },
        {
            "name": "TLS Downgrade (Missing TLS_FALLBACK_SCSV)",
            "cve": "CVE-2014-3566",
            "severity": "Media",
            "vulnerable": downgrade,
            "description": "Il server accetta protocolli deprecati (TLS 1.0/1.1) o downgrade di versione.",
        },
    ]


def _port_open(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _decode_certificate(der):
    if not der:
        return {}
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
    except (ValueError, TypeError):
        return {}

    path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".pem", delete=False, encoding="ascii"
        ) as handle:
            handle.write(pem)
            path = handle.name
        return decoder(path)
    except (OSError, ValueError, ssl.SSLError):
        return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _distinguished_name(name):
    values = {}
    for relative_name in name or ():
        for key, value in relative_name:
            values.setdefault(key, []).append(str(value))
    return {key: ", ".join(items) for key, items in values.items()}


def _format_distinguished_name(name):
    return ", ".join(f"{key}={value}" for key, value in name.items())


def _certificate_details(certificate):
    if not certificate:
        return {"available": False}

    not_after = certificate.get("notAfter")
    not_before = certificate.get("notBefore")
    try:
        not_after_epoch = ssl.cert_time_to_seconds(not_after) if not_after else None
    except (ValueError, TypeError):
        not_after_epoch = None
    try:
        not_before_epoch = ssl.cert_time_to_seconds(not_before) if not_before else None
    except (ValueError, TypeError):
        not_before_epoch = None

    expires_in_days = None
    if not_after_epoch is not None:
        expires_in_days = round((not_after_epoch - time.time()) / 86400, 2)

    issuer = _distinguished_name(certificate.get("issuer"))
    subject = _distinguished_name(certificate.get("subject"))
    subject_alt_names = [
        {"type": name_type, "value": value}
        for name_type, value in certificate.get("subjectAltName", ())
    ]

    return {
        "available": True,
        "subject": subject,
        "subject_text": _format_distinguished_name(subject),
        "issuer": issuer,
        "issuer_text": _format_distinguished_name(issuer),
        "subject_alt_names": subject_alt_names,
        "not_before": not_before,
        "not_after": not_after,
        "expires_at": (
            datetime.fromtimestamp(not_after_epoch, timezone.utc).isoformat()
            if not_after_epoch is not None
            else None
        ),
        "expires_in_days": expires_in_days,
        "expired": expires_in_days is not None and expires_in_days < 0,
        "serial_number": certificate.get("serialNumber"),
    }


def _encryption_algorithm(cipher_name):
    if not cipher_name:
        return None
    if cipher_name.startswith("TLS_"):
        parts = cipher_name.split("_")
        if len(parts) > 1:
            return parts[1]
    return cipher_name.split("-", 1)[0]


def _probe_tls_version(host, port, version, timeout):
    version_value = _tls_version_values().get(version)
    if version_value is None:
        return {"version": version, "supported": False, "locally_available": False}

    context = _tls_context(version_value, version_value)
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cipher = tls.cipher() or (None, None, None)
                certificate = _decode_certificate(tls.getpeercert(binary_form=True))
                return {
                    "version": version,
                    "supported": True,
                    "negotiated_version": tls.version(),
                    "cipher_suite": cipher[0],
                    "encryption_algorithm": _encryption_algorithm(cipher[0]),
                    "bit_strength": cipher[2],
                    "certificate": _certificate_details(certificate),
                }
    except (OSError, ValueError, ssl.SSLError) as exc:
        return {"version": version, "supported": False, "error": str(exc)}


def scan_tls(host, port, timeout=5.0):
    result = {
        "host": host,
        "port": port,
        "open": False,
        "tls": False,
        "supported_protocols": [],
        "obsolete_protocols": [],
        "protocols": [],
        "certificate": {"available": False},
    }

    if not _port_open(host, port, timeout):
        return result

    result["open"] = True
    supported = []
    for version in TLS_VERSIONS:
        record = _probe_tls_version(host, port, version, timeout)
        if record.get("supported"):
            supported.append(record)

    candidates = _cipher_candidates()
    cipher_timeout = min(CIPHER_ENUM_TIMEOUT, timeout) if timeout else CIPHER_ENUM_TIMEOUT
    all_ciphers = []
    for record in supported:
        ciphers = _enumerate_ciphers(
            host, port, record["version"], candidates, cipher_timeout
        )
        record["ciphers"] = ciphers
        record["cipher_suites"] = [item["name"] for item in ciphers]
        all_ciphers.extend(ciphers)

    result["protocols"] = supported
    result["supported_protocols"] = [record["version"] for record in supported]
    result["obsolete_protocols"] = [
        record["version"]
        for record in supported
        if record["version"] in OBSOLETE_TLS_VERSIONS
    ]
    result["cipher_suites"] = all_ciphers
    result["cipher_counts"] = {
        "Buono": sum(1 for item in all_ciphers if item["rating"] == "Buono"),
        "Neutro": sum(1 for item in all_ciphers if item["rating"] == "Neutro"),
        "Male": sum(1 for item in all_ciphers if item["rating"] == "Male"),
    }
    result["tls"] = bool(supported)
    result["vulnerabilities"] = (
        check_tls_vulnerabilities(supported, all_ciphers, host, port)
        if supported
        else []
    )

    if supported:
        selected = supported[-1]
        result["negotiated"] = {
            "version": selected["negotiated_version"],
            "cipher_suite": selected["cipher_suite"],
            "encryption_algorithm": selected["encryption_algorithm"],
            "bit_strength": selected["bit_strength"],
        }
        result["certificate"] = selected["certificate"]

    return result


def _url_host(host):
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def scan_http(host, port, tls_supported=False, timeout=5.0):
    result = {
        "host": host,
        "port": port,
        "reachable": False,
        "status_code": None,
        "scheme": None,
        "url": None,
        "final_url": None,
        "redirect_count": 0,
        "headers": {},
        "present_headers": [],
        "missing_security_headers": [],
        "server": None,
        "error": None,
    }

    schemes = ["https", "http"] if tls_supported or port in HTTPS_PORTS else ["http", "https"]
    last_error = None

    for scheme in schemes:
        url = f"{scheme}://{_url_host(host)}:{port}/"
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with httpx.Client(
                    verify=False,
                    follow_redirects=True,
                    trust_env=False,
                    timeout=timeout,
                    headers={"User-Agent": "discoASM/1.0"},
                ) as client:
                    response = client.get(url)

            normalized_headers = {
                key.lower(): value for key, value in response.headers.items()
            }
            header_details = {}
            present_headers = []
            missing_headers = []

            for header in SECURITY_HEADERS:
                value = normalized_headers.get(header.lower())
                present = value is not None
                header_details[header] = {"present": present, "value": value}
                if present:
                    present_headers.append(header)
                elif header in REQUIRED_SECURITY_HEADERS:
                    missing_headers.append(header)

            result.update(
                {
                    "reachable": True,
                    "status_code": response.status_code,
                    "scheme": scheme,
                    "url": url,
                    "final_url": str(response.url),
                    "redirect_count": len(response.history),
                    "headers": header_details,
                    "present_headers": present_headers,
                    "missing_security_headers": missing_headers,
                    "server": normalized_headers.get("server"),
                    "error": None,
                }
            )
            return result
        except (httpx.HTTPError, OSError, ValueError) as exc:
            last_error = str(exc)

    result["error"] = last_error
    return result


def _grade_assessment(findings):
    reasons = []
    score = 100.0
    protocols = set()
    cipher_ratings = {}
    certificates = []
    missing_headers = Counter()
    tls_found = False
    vulnerabilities = []
    seen_vulnerabilities = set()

    for finding in findings:
        tls_result = finding.get("tls") or {}
        http_result = finding.get("http") or {}

        if tls_result.get("tls"):
            tls_found = True
        for vulnerability in tls_result.get("vulnerabilities") or []:
            if not vulnerability.get("vulnerable"):
                continue
            name = vulnerability.get("name")
            if name and name not in seen_vulnerabilities:
                seen_vulnerabilities.add(name)
                vulnerabilities.append(vulnerability)
        for record in tls_result.get("protocols") or []:
            if not record.get("supported"):
                continue
            protocols.add(record.get("version"))
            for cipher in record.get("ciphers") or []:
                name = cipher.get("name")
                if name:
                    cipher_ratings[name] = cipher.get("rating") or _cipher_rating(
                        name, cipher.get("bit_strength"), record.get("version")
                    )

        certificate = tls_result.get("certificate") or {}
        if certificate.get("available"):
            certificates.append(certificate)

        if http_result.get("reachable"):
            for header in http_result.get("missing_security_headers") or []:
                missing_headers[header] += 1

    if not tls_found:
        return {
            "grade": "Z",
            "score": 0,
            "grade_reasons": ["Nessun servizio TLS rilevato"],
        }

    if not any(version in protocols for version in ("TLSv1.2", "TLSv1.3")):
        score -= 30
        reasons.append("Nessun protocollo TLS 1.2/1.3 supportato")

    obsolete = sorted(protocols.intersection(OBSOLETE_TLS_VERSIONS))
    if obsolete:
        score -= 25
        reasons.append("Protocolli obsoleti accettati: " + ", ".join(obsolete))

    bad_ciphers = sorted(
        name for name, rating in cipher_ratings.items() if rating == "Male"
    )
    neutral_ciphers = sorted(
        name for name, rating in cipher_ratings.items() if rating == "Neutro"
    )
    if bad_ciphers:
        score -= min(32, 8 * len(bad_ciphers))
        reasons.append(f"{len(bad_ciphers)} cipher non sicure supportate")
    if neutral_ciphers:
        score -= min(10, 2 * len(neutral_ciphers))
        reasons.append(f"{len(neutral_ciphers)} cipher senza PFS o con rating neutro")
    if not cipher_ratings:
        score -= 8
        reasons.append("Enumerazione delle cipher non disponibile")

    if vulnerabilities:
        severity_penalty = {"Critica": 20, "Alta": 15, "Media": 8, "Bassa": 4}
        penalty = sum(
            severity_penalty.get(item.get("severity"), 5) for item in vulnerabilities
        )
        score -= min(50, penalty)
        reasons.append(
            "Vulnerabilità TLS note: "
            + ", ".join(sorted(str(item.get("name")) for item in vulnerabilities))
        )

    expired = [item for item in certificates if item.get("expired")]
    expiring = [
        item
        for item in certificates
        if not item.get("expired")
        and isinstance(item.get("expires_in_days"), (int, float))
        and item["expires_in_days"] <= 30
    ]
    if expired:
        score -= 40
        reasons.append("Certificato scaduto")
    elif expiring:
        score -= 10
        reasons.append("Certificato in scadenza entro 30 giorni")
    if not certificates:
        score -= 15
        reasons.append("Certificato non disponibile")

    critical_missing = sum(
        count
        for header, count in missing_headers.items()
        if header in CRITICAL_SECURITY_HEADERS
    )
    other_missing = sum(
        count
        for header, count in missing_headers.items()
        if header not in CRITICAL_SECURITY_HEADERS
    )
    if critical_missing:
        score -= min(30, 4 * critical_missing)
        reasons.append(f"{critical_missing} header di sicurezza critici assenti")
    if other_missing:
        score -= min(10, 2 * other_missing)
        reasons.append(f"{other_missing} header di sicurezza secondari assenti")

    score = int(round(max(0.0, min(100.0, score))))
    grade_index = min(25, int((100 - score) / 4.0 + 0.5))
    grade = chr(ord("A") + grade_index)
    if not reasons:
        reasons.append("Configurazione TLS, certificato e header conformi alle best practice")
    return {"grade": grade, "score": score, "grade_reasons": reasons}


def _build_summary(hosts, ports, findings):
    open_ports = 0
    tls_services = 0
    http_services = 0
    weak_protocols = []
    expired_certificates = 0
    certificates_expiring_soon = 0
    missing_header_counts = Counter()
    cipher_suites = []
    seen_ciphers = set()
    protocol_versions = set()

    for finding in findings:
        tls_result = finding["tls"]
        http_result = finding["http"]

        if tls_result.get("open") or http_result.get("reachable"):
            open_ports += 1
        if tls_result.get("tls"):
            tls_services += 1
        if http_result.get("reachable"):
            http_services += 1

        if tls_result.get("obsolete_protocols"):
            weak_protocols.append(
                {
                    "host": finding["host"],
                    "port": finding["port"],
                    "protocols": tls_result["obsolete_protocols"],
                }
            )

        for record in tls_result.get("protocols") or []:
            if record.get("supported"):
                protocol_versions.add(record.get("version"))
            for cipher in record.get("ciphers") or []:
                key = (record.get("version"), cipher.get("name"))
                if key in seen_ciphers:
                    continue
                seen_ciphers.add(key)
                cipher_suites.append(
                    {
                        "protocol": record.get("version"),
                        "name": cipher.get("name"),
                        "rating": cipher.get("rating"),
                        "bit_strength": cipher.get("bit_strength"),
                    }
                )

        for header in http_result.get("missing_security_headers", []):
            missing_header_counts[header] += 1

        certificate = tls_result.get("certificate") or {}
        expires_in_days = certificate.get("expires_in_days")
        if certificate.get("expired"):
            expired_certificates += 1
        elif isinstance(expires_in_days, (int, float)) and expires_in_days <= 30:
            certificates_expiring_soon += 1

    assessment = _grade_assessment(findings)
    rating_counts = Counter(item["rating"] for item in cipher_suites)

    return {
        "total_hosts": len(hosts),
        "total_ports": len(ports),
        "total_services_scanned": len(hosts) * len(ports),
        "open_ports": open_ports,
        "tls_services": tls_services,
        "http_services": http_services,
        "weak_protocols_found": len(weak_protocols),
        "weak_protocol_details": weak_protocols,
        "missing_headers_total": sum(missing_header_counts.values()),
        "missing_headers_counts": dict(missing_header_counts),
        "expired_certificates": expired_certificates,
        "certificates_expiring_soon": certificates_expiring_soon,
        "protocols_supported": sorted(version for version in protocol_versions if version),
        "cipher_suites": cipher_suites,
        "cipher_counts": {
            "Buono": rating_counts.get("Buono", 0),
            "Neutro": rating_counts.get("Neutro", 0),
            "Male": rating_counts.get("Male", 0),
        },
        "grade": assessment["grade"],
        "score": assessment["score"],
        "grade_reasons": assessment["grade_reasons"],
    }


def scan_target(target, timeout=5.0):
    address = _target_value(target, "address", "")
    ports_value = _target_value(target, "ports", DEFAULT_PORTS)
    hosts = expand_targets(address)
    ports = parse_ports(ports_value)

    tls_results = []
    http_results = []
    findings = []

    for host in hosts:
        for port in ports:
            tls_result = scan_tls(host, port, timeout=timeout)
            http_result = scan_http(
                host,
                port,
                tls_supported=bool(tls_result.get("tls")),
                timeout=timeout,
            )
            tls_results.append(tls_result)
            http_results.append(http_result)
            findings.append({"host": host, "port": port, "tls": tls_result, "http": http_result})

    return {
        "status": "completed",
        "target": address,
        "hosts": hosts,
        "ports": ports,
        "tls": tls_results,
        "http_headers": http_results,
        "findings": findings,
        "summary": _build_summary(hosts, ports, findings),
    }


def save_scan_result(db, target, result):
    scan = ScanResult(
        target_id=target.id,
        status=result.get("status", "completed"),
        tls_info_json=json.dumps(result.get("tls", []), default=str),
        http_headers_json=json.dumps(result.get("http_headers", []), default=str),
        summary_stats_json=json.dumps(result.get("summary", {}), default=str),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def run_scan(db, target, timeout=5.0):
    try:
        result = scan_target(target, timeout=timeout)
    except Exception as exc:
        result = {
            "status": "failed",
            "error": str(exc),
            "tls": [],
            "http_headers": [],
            "summary": {"error": str(exc)},
        }
    return save_scan_result(db, target, result)
