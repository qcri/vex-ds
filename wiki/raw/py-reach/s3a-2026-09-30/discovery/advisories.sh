#!/usr/bin/env bash
# Pull GitHub Security Advisories for PyPI restricted to the CWEs that
# vexds maps to taint_style / deserialization (cwe_categories.yaml).
# Usage: advisories.sh <cwe-number> [per_page]
set -euo pipefail
CWE="$1"; PER="${2:-100}"
gh api -X GET /advisories \
  -f ecosystem=pip -f cwes="$CWE" -f type=reviewed \
  -f severity=critical -f per_page="$PER" \
  --jq '.[] | [.cve_id // .ghsa_id, (.cwes[0].cwe_id // "-"),
        (.vulnerabilities[0].package.name // "-"),
        (.vulnerabilities[0].vulnerable_version_range // "-"),
        (.vulnerabilities[0].first_patched_version // "-"),
        (.published_at[0:10]),
        (.summary[0:70])] | @tsv'
