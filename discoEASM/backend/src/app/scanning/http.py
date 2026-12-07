"""HTTP security-header probe with redirects disabled and pinned DNS destination."""
from __future__ import annotations
import socket
import ssl
from http.client import HTTPException, HTTPResponse
from app.scanning.scope import resolve_public_addresses

SECURITY_HEADERS = {"strict-transport-security": "HSTS", "content-security-policy": "CSP", "x-content-type-options": "X-Content-Type-Options", "x-frame-options": "X-Frame-Options", "referrer-policy": "Referrer-Policy", "permissions-policy": "Permissions-Policy"}

def _probe(address: str, host: str, port: int, timeout: float, verify: bool, method: str = "HEAD"):
    raw = socket.create_connection((address, port), timeout=timeout); raw.settimeout(timeout)
    context = ssl.create_default_context() if verify else ssl._create_unverified_context()
    try:
        # Passing an IP literal enables IP-SAN verification; OpenSSL omits SNI for IPs.
        tls = context.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise
    try:
        request = f"{method} / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: discoEASM/1.0\r\nConnection: close\r\n\r\n".encode("ascii")
        tls.sendall(request); response = HTTPResponse(tls); response.begin()
        return {"status_code": response.status, "headers": {k.lower(): v for k, v in response.getheaders()}, "tls_version": tls.version(), "method": method}
    finally: tls.close()

def scan_https_headers(host: str, port: int = 443, timeout: float = 4.0, allow_private_addresses: bool = False, max_addresses: int | None = None) -> dict:
    addresses = (
        resolve_public_addresses(host, allow_private_addresses)
        if max_addresses is None
        else resolve_public_addresses(host, allow_private_addresses, max_addresses=max_addresses)
    )
    if max_addresses is not None:
        addresses = addresses[:2]
    observation = None; trust_error = None
    for address in addresses:
        try:
            observation = _probe(address, host, port, timeout, verify=True)
            if observation["status_code"] in (405, 501): observation = _probe(address, host, port, timeout, verify=True, method="GET")
            break
        except ssl.SSLCertVerificationError as exc:
            trust_error = type(exc).__name__
            try:
                observation = _probe(address, host, port, timeout, verify=False)
                if observation["status_code"] in (405, 501): observation = _probe(address, host, port, timeout, verify=False, method="GET")
                break
            except (OSError, ssl.SSLError, TimeoutError, HTTPException): continue
        except (OSError, ssl.SSLError, TimeoutError): continue
    if observation is None: return {"host": host, "port": port, "reachable": False, "certificate_trust_error": trust_error, "findings": [], "limitations": ["HTTP response could not be collected."]}
    headers = observation["headers"]; findings = []
    if trust_error:
        findings.append({"id": "tls-certificate-trust-invalid", "title": "TLS certificate validation failed", "severity": "high", "confidence": "potential", "evidence": {"verification_error": trust_error}, "description": "The scanner could not validate the endpoint certificate using the system trust store and requested hostname."})
    for key, label in SECURITY_HEADERS.items():
        if key not in headers:
            findings.append({"id": "http-header-missing-" + key.replace("-", "_"), "title": f"Missing {label} header", "severity": "low", "confidence": "potential" if observation.get("method") == "HEAD" or observation["status_code"] in (405, 501) or 300 <= observation["status_code"] < 400 else "confirmed", "evidence": {"header": key, "status_code": observation["status_code"]}, "description": f"The HEAD response did not include {label}."})
    return {"host": host, "port": port, "reachable": True, "status_code": observation["status_code"], "tls_version": observation["tls_version"], "headers": headers, "certificate_trust_error": trust_error, "findings": findings, "redirects_followed": False, "limitations": ["HEAD behavior may differ from GET responses.", "Header presence does not prove correct policy semantics.", "Certificate trust error is not equivalent to certificate metadata retrieval."]}


def scan_http_headers(host: str, port: int = 80, timeout: float = 4.0, allow_private_addresses: bool = False) -> dict:
    """Plain HTTP header probe; redirects are never followed and HSTS is not assessed."""
    addresses = resolve_public_addresses(host, allow_private_addresses)
    observation = None
    for address in addresses:
        raw = None
        try:
            raw = socket.create_connection((address, port), timeout=timeout); raw.settimeout(timeout)
            request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: discoEASM/1.0\r\nConnection: close\r\n\r\n".encode("ascii")
            raw.sendall(request); response = HTTPResponse(raw); response.begin()
            if response.status in (405, 501):
                raw.close(); raw = socket.create_connection((address, port), timeout=timeout); raw.settimeout(timeout)
                request = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: discoEASM/1.0\r\nRange: bytes=0-0\r\nConnection: close\r\n\r\n".encode("ascii")
                raw.sendall(request); response = HTTPResponse(raw); response.begin()
            observation = {"status_code": response.status, "headers": {k.lower(): v for k, v in response.getheaders()}, "method": request.split(b" ", 1)[0].decode("ascii")}
            raw.close()
            break
        except (OSError, TimeoutError, HTTPException):
            if raw: raw.close()
    if observation is None: return {"host": host, "port": port, "reachable": False, "findings": []}
    headers = observation["headers"]; findings = []
    for key, label in SECURITY_HEADERS.items():
        if key == "strict-transport-security": continue
        if key not in headers:
            findings.append({"id": "http-header-missing-" + key.replace("-", "_"), "title": f"Missing {label} header", "severity": "low", "confidence": "potential" if observation.get("method") == "HEAD" or 300 <= observation["status_code"] < 400 else "confirmed", "evidence": {"header": key, "status_code": observation["status_code"]}, "description": f"The HTTP response did not include {label}."})
    return {"host": host, "port": port, "reachable": True, "status_code": observation["status_code"], "headers": headers, "findings": findings, "redirects_followed": False, "limitations": ["HSTS is meaningful only over HTTPS.", "HEAD behavior may differ from GET responses.", "Header presence does not prove correct policy semantics."]}
