#!/usr/bin/env bash
# Clone each app hit for <lib> at its pre-bump ref and report (pin, sink call sites).
# Usage: screen.sh <lib> <pin-regex> <sink-regex>
W="$(cd "$(dirname "$0")/.." && pwd)"
LIB="$1"; PIN="$2"; SINK="$3"
awk -F'\t' -v l="$LIB" '$3==l{print $5"\t"$7"\t"$1}' "$W/raw/apps.tsv" | while IFS=$'\t' read -r repo parent cve; do
  id=$(echo "$repo" | tr '/' '-')
  [ -d "$W/clones/$id" ] || "$W/bin/clone_at.sh" "$repo" "$parent" "$id" >/dev/null 2>&1 || { echo "### $repo CLONE-FAIL"; continue; }
  pin=$(grep -rhniE "$PIN" "$W/clones/$id"/requirements*.txt "$W/clones/$id"/setup.py \
        "$W/clones/$id"/pyproject.toml "$W/clones/$id"/setup.cfg 2>/dev/null | head -2)
  sink=$(grep -rnE "$SINK" --include='*.py' "$W/clones/$id" 2>/dev/null | grep -v '/tests\?/' | head -3 | sed "s|$W/clones/$id/||")
  printf '\n### %s (%s)\n  pin : %s\n  sink: %s\n' "$repo" "$cve" "${pin:-<none>}" "${sink:-<none outside tests>}"
done
