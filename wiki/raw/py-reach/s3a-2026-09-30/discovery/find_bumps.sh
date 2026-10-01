#!/usr/bin/env bash
# Find GitHub repos whose history contains a commit bumping <lib> TO <fixed_version>.
# That commit is the "evidence the vulnerability was addressed"; its FIRST PARENT is
# the exact ref at which the app still carries the vulnerable version.
#
# Usage: find_bumps.sh <lib> <fixed_version> [max_pages]
# Output TSV: stars  repo  bump_sha  parent_sha  date  subject
set -uo pipefail
LIB="$1"; FIX="$2"; PAGES="${3:-2}"
Q="\"bump ${LIB}\" \"to ${FIX}\""
TMP=$(mktemp)
for p in $(seq 1 "$PAGES"); do
  gh api -H "Accept: application/vnd.github.cloak-preview+json" \
    -X GET search/commits -f q="$Q" -f per_page=100 -f page="$p" \
    --jq '.items[]? | [.repository.full_name, .sha, (.commit.committer.date[0:10]),
          (.commit.message|split("\n")[0]|gsub("\t";" "))] | @tsv' 2>/dev/null >> "$TMP"
  sleep 2
done
sort -u "$TMP" | awk -F'\t' '!seen[$1]++' > "$TMP.u"
while IFS=$'\t' read -r repo sha date subj; do
  meta=$(gh api "repos/$repo" --jq '[.stargazers_count,.archived,.fork,(.description//"-")]|@tsv' 2>/dev/null) || continue
  stars=$(cut -f1 <<<"$meta"); arch=$(cut -f2 <<<"$meta"); fork=$(cut -f3 <<<"$meta")
  [ "$fork" = "true" ] && continue
  [ "${stars:-0}" -lt "${MIN_STARS:-50}" ] && continue
  parent=$(gh api "repos/$repo/commits/$sha" --jq '.parents[0].sha' 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$stars" "$repo" "${sha:0:12}" "${parent:0:12}" "$date" "$subj"
done < <(head -60 "$TMP.u") | sort -rn
rm -f "$TMP" "$TMP.u"
