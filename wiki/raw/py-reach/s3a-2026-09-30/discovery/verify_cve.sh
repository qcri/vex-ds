#!/usr/bin/env bash
# Confirm a CVE's pip package / CWE / vulnerable range / first patched version
# against the GitHub Advisory Database (the source of record for this sweep).
gh api -X GET /advisories -f cve_id="$1" -f ecosystem=pip \
  --jq '.[0] | [.cve_id, .ghsa_id, ([.cwes[]?.cwe_id]|join(",")), .severity,
    ([.vulnerabilities[]?|select(.package.ecosystem=="pip")|.package.name]|join("|")),
    ([.vulnerabilities[]?|select(.package.ecosystem=="pip")|.vulnerable_version_range]|join("|")),
    ([.vulnerabilities[]?|select(.package.ecosystem=="pip")|(.first_patched_version//"-")]|join("|"))
    ]|@tsv' 2>/dev/null
