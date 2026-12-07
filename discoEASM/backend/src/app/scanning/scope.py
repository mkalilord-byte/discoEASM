"""Target validation and authorization boundaries for active scans."""
from __future__ import annotations
import ipaddress
import socket
from dataclasses import dataclass

class ScopeError(ValueError):
    """Raised when a scan target is malformed or outside the approved scope."""

def normalize_host(value: str) -> str:
    raw = value.strip().rstrip(".")
    if not raw or any(ch in raw for ch in "/\\@?#"):
        raise ScopeError("Target must be a hostname or IP address, not a URL/path")
    candidate = raw.strip("[]")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    try:
        ascii_host = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeError("Invalid internationalized hostname") from exc
    if len(ascii_host) > 253 or not ascii_host:
        raise ScopeError("Invalid hostname length")
    labels = ascii_host.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") or not all(c.isalnum() or c == "-" for c in label) for label in labels):
        raise ScopeError("Invalid hostname syntax")
    return ascii_host

@dataclass(frozen=True)
class ScanScope:
    """Explicit allowlist. Empty allowlists deny every active scan."""
    approved_targets: tuple[str, ...]
    allow_private_addresses: bool = False

    @classmethod
    def from_csv(cls, value: str, allow_private_addresses: bool = False) -> "ScanScope":
        targets_list = []
        for item in value.split(","):
            item = item.strip()
            if not item:
                continue
            if "/" in item:
                try:
                    targets_list.append(str(ipaddress.ip_network(item, strict=False)))
                except ValueError as exc:
                    raise ScopeError("Invalid CIDR entry in scan allowlist") from exc
            else:
                targets_list.append(normalize_host(item))
        targets = tuple(targets_list)
        return cls(targets, allow_private_addresses)

    def authorize(self, target: str) -> str:
        host = normalize_host(target)
        if not self.approved_targets:
            raise ScopeError("No scan targets are configured; active scanning is disabled")
        approved = False
        for entry in self.approved_targets:
            try:
                network = ipaddress.ip_network(entry, strict=False)
                address = ipaddress.ip_address(host)
                approved = address in network
            except ValueError:
                approved = host == entry or host.endswith("." + entry)
            if approved:
                break
        if not approved:
            raise ScopeError("Target is outside the configured scan allowlist")
        return host

def resolve_public_addresses(host: str, allow_private_addresses: bool = False, max_addresses: int | None = None) -> list[str]:
    """Resolve once and reject unsafe address classes before connecting."""
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError("Target DNS resolution failed") from exc
    addresses = sorted({record[4][0] for record in records})
    if not addresses:
        raise ScopeError("Target did not resolve to an address")
    if max_addresses is not None and (max_addresses < 1 or len(addresses) > max_addresses):
        raise ScopeError("Target resolves to too many addresses for this scan")
    for raw in addresses:
        address = ipaddress.ip_address(raw)
        private_lab_address = (allow_private_addresses and address.is_private and not address.is_loopback and not address.is_link_local and not address.is_multicast and not address.is_reserved and not address.is_unspecified)
        if not address.is_global and not private_lab_address:
            raise ScopeError("Target resolves to a non-public, reserved, or special-use address")
    return addresses
