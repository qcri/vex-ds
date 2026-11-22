"""OWASP dep-scan VEX generator: rule-based reachability (atom slices for Python).

'reached' (the target CVE's VDR entry carries the Reachable insight) -> affected;
found but not reached -> not_affected with no justification (dep-scan never states
not_affected itself)."""
