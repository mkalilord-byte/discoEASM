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

    result["protocols"] = supported
    result["supported_protocols"] = [record["version"] for record in supported]
    result["obsolete_protocols"] = [
        record["version"]
        for record in supported
        if record["version"] in OBSOLETE_TLS_VERSIONS
    ]
    result["tls"] = bool(supported)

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


def _build_summary(hosts, ports, findings):
    open_ports = 0
    tls_services = 0
    http_services = 0
    weak_protocols = []
    expired_certificates = 0
    certificates_expiring_soon = 0
    missing_header_counts = Counter()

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

        for header in http_result.get("missing_security_headers", []):
            missing_header_counts[header] += 1

        certificate = tls_result.get("certificate") or {}
        expires_in_days = certificate.get("expires_in_days")
        if certificate.get("expired"):
            expired_certificates += 1
        elif isinstance(expires_in_days, (int, float)) and expires_in_days <= 30:
            certificates_expiring_soon += 1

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
