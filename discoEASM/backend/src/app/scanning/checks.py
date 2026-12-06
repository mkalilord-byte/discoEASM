"""Named TLS vulnerability labels are withheld unless a dedicated test exists."""
UNIMPLEMENTED_EXPLOIT_CHECKS = ("POODLE", "BEAST", "LUCKY13", "ROBOT", "Logjam", "TLS downgrade")
def tls_check_coverage() -> list[dict]:
    return [{"check": name, "status": "not_tested", "finding": None, "reason": "No dedicated validated exploit-specific probe is implemented; configuration heuristics are insufficient."} for name in UNIMPLEMENTED_EXPLOIT_CHECKS]
