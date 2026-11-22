"""Trivy VEX generator: package-presence baseline (Aqua's scanner, `trivy fs`).

Says 'affected' iff Trivy reports the target CVE for the pinned dependency; blind to
the code, never justifies. VEX-Bench used it as its scanner baseline."""
