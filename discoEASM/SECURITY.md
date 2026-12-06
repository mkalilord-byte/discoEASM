# Security policy and authorized scanning

## Scope and authorization

discoEASM performs active network connections. Only scan systems for which you have explicit authorization. Configure ALLOWED_SCAN_TARGETS before enabling any scan workflow. An empty allowlist denies active scans. Private, loopback, link-local, multicast, and other non-global destinations are denied by default; enable private address scanning only in a controlled lab and only with explicit authorization.

## Finding confidence

A successful protocol handshake is evidence that a protocol is enabled. It is not, by itself, proof of a named exploit (for example POODLE, BEAST, LUCKY13, ROBOT, or Logjam). Findings must include evidence, confidence, scanner limitations, and the specific observation that supports the conclusion. Unverified conditions must be reported as potential or informational, never as confirmed vulnerabilities.

## TLS measurement boundaries

Protocol capability probes intentionally retrieve TLS metadata without trusting the certificate, because expired or mismatched certificates must remain observable. This is separate from certificate-chain and hostname validation. Reports must never represent metadata retrieval as successful certificate validation. Cipher-suite enumeration and exploit-specific tests are not currently implemented in the new backend scanner module.

## Reporting a vulnerability

Do not include credentials, private keys, session cookies, or unnecessary personal data in reports. Provide reproducible steps against an authorized test target.
