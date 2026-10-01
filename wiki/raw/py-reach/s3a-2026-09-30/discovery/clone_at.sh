#!/usr/bin/env bash
# Clone <repo> at the EXACT pre-bump ref and record provenance.
# The bump commit is the evidence the vulnerability was addressed; its first
# parent is the last ref at which the app still carries the vulnerable version.
# Usage: clone_at.sh <owner/repo> <sha-or-abbrev> <case-id>
set -euo pipefail
REPO="$1"; SHA="$2"; CASE="$3"
W="$(cd "$(dirname "$0")/.." && pwd)"
DST="$W/clones/$CASE"
rm -rf "$DST"; mkdir -p "$(dirname "$DST")"
git -c advice.detachedHead=false clone --quiet --filter=blob:none "https://github.com/$REPO.git" "$DST"
git -C "$DST" checkout --quiet "$SHA"
{
  echo "repo:      https://github.com/$REPO"
  echo "commit:    $(git -C "$DST" rev-parse HEAD)"
  echo "committed: $(git -C "$DST" show -s --format=%cI HEAD)"
  echo "subject:   $(git -C "$DST" show -s --format=%s HEAD)"
  echo "tree_sha:  $(git -C "$DST" rev-parse HEAD^{tree})"
} > "$W/cases/$CASE.provenance.txt"
cat "$W/cases/$CASE.provenance.txt"
