"""OSV-Scanner VEX generator: a package-presence baseline (Google's scanner).

Looks up the pinned dependency in the OSV database and says 'affected' iff the
target CVE is known for that (package, version) — blind to the consumer code, so
it gives one seed's affected and not_affected variants the same verdict and never
emits a CISA justification. The scanner class the paper surveys (Trivy/Grype/OSV)."""
