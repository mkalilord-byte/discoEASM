# Security policy and authorized scanning

## Scope and authorization

discoEASM performs active network connections. Only scan systems for which you have explicit authorization. Configure ALLOWED_SCAN_TARGETS before enabling any scan workflow. An empty allowlist denies active scans. Private RFC1918/ULA addresses are denied by default; private lab mode still rejects loopback, link-local, multicast, reserved and unspecified addresses. All resolved addresses are screened and the scanner connects to the screened IPs rather than resolving the hostname again for each probe.

## Finding confidence

A successful protocol handshake is evidence that a protocol is enabled. It is not, by itself, proof of a named exploit (for example POODLE, BEAST, LUCKY13, ROBOT, or Logjam). Findings include evidence and confidence. HTTP header absences observed only on HEAD responses or redirects are classified as potential. Exploit-specific checks without a dedicated validated probe are explicitly marked not_tested and never emitted as confirmed findings.

## TLS and certificate measurement boundaries

The TLS protocol probe intentionally retrieves peer certificate metadata without trusting the certificate, so expired or mismatched certificates remain observable. It extracts leaf metadata and the peer chain only when the Python/OpenSSL runtime exposes it. It does not validate the chain or hostname itself. The HTTPS HTTP-header probe separately performs system trust-store and hostname validation; if validation fails, it retries only to collect response metadata and reports the trust failure as potential because private trust stores can differ.

TLS 1.2 cipher probing tests a bounded candidate set from the scanner's local OpenSSL build. Reports disclose candidate count and incomplete coverage. TLS 1.3 cipher-suite enumeration is not implemented. A failed handshake is not definitive proof that a cipher is disabled. POODLE, BEAST, LUCKY13, ROBOT, Logjam and TLS downgrade exploit-specific tests remain not implemented.

## Authentication and operations

Passwords are Argon2-hashed; access tokens are short-lived. Public registration creates viewer accounts only. The first administrator must be bootstrapped from explicit environment credentials, and role changes are administrator-only. Configure a unique JWT_SECRET of at least 32 characters. Production deployments also require rate limiting at the ingress/API gateway, TLS termination, secret management, backups, audit logging, monitoring and NetworkPolicies.

## Reporting a vulnerability

Do not include credentials, private keys, session cookies, or unnecessary personal data in reports. Provide reproducible steps against an authorized test target.
