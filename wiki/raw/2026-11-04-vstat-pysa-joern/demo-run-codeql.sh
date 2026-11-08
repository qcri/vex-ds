#!/bin/bash
# Runs inside vexds-harness: the same three checks V_stat / the re-labeler run, per app.
set -u
SEMGREP=/opt/vexds-venv/bin/semgrep
CODEQL=$(command -v codeql || echo /opt/codeql/codeql)
W=/tmp/w && rm -rf $W && mkdir -p $W && cp -r /demo/rules $W/rules

cat > $W/presence.yaml <<'EOF'
rules:
  - id: vexds-vstat-presence
    languages: [python]
    message: seed sink call site present
    severity: INFO
    patterns:
      - pattern-either:
          - pattern: yaml.load(...)
          - pattern: load(...)
EOF
echo '"yaml.load"' > $W/sink.csv

count() { python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("results",[])))'; }

for d in /demo/apps/*/; do
  name=$(basename "$d")
  pres=$($SEMGREP scan --config $W/presence.yaml --json --quiet --metrics=off --disable-version-check --no-git-ignore "$d" | count)
  taint=$($SEMGREP scan --config $W/rules/taint-yaml-load.yaml --json --quiet --metrics=off --disable-version-check --no-git-ignore "$d" | count)
  $CODEQL database create $W/db-$name --language=python --source-root="$d" --overwrite >/dev/null 2>$W/create-$name.err \
    || { echo "$name codeql create FAILED: $(tail -2 $W/create-$name.err)"; continue; }
  $CODEQL query run $W/rules/VstatTaint.ql --database=$W/db-$name --external=seedSink=$W/sink.csv --output=$W/$name.bqrs >/dev/null 2>$W/run-$name.err \
    || { echo "$name codeql query FAILED: $(tail -3 $W/run-$name.err)"; continue; }
  cq=$($CODEQL bqrs info --format=json $W/$name.bqrs | python3 -c 'import json,sys; rs=json.load(sys.stdin)["result-sets"]; print(rs[0]["rows"] if rs else 0)')
  printf '%-12s semgrep_presence=%s  semgrep_taint=%s  codeql_paths=%s\n' "$name" "$pres" "$taint" "$cq"
done

# One CodeQL path in full, to show what a "path" is.
echo; echo "--- CodeQL path for b_helper (source -> ... -> sink) ---"
$CODEQL bqrs decode --format=csv --result-set=edges $W/b_helper.bqrs 2>/dev/null | head -12
