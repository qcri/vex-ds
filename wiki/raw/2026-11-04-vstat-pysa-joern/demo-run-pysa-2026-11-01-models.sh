#!/bin/bash
# Runs inside vexds-exp-pysa:0.9.25 (as root: pyre.bin needs a passwd entry, cf. PR #85).
set -u
SITE=/usr/local/lib/python3.11/site-packages
# Search path with only what the models name: Pyre resolves yaml.load by its real definition,
# and verifies every model (sources.pysa names werkzeug, so it must be there too).
mkdir -p /tmp/sp && cp -r $SITE/yaml $SITE/werkzeug /tmp/sp/

for d in /demo/apps/*/; do
  name=$(basename "$d"); proj=/tmp/proj-$name
  rm -rf $proj && mkdir -p $proj/models && cp "$d"app.py $proj/
  cp /models/common/sources.pysa /models/pyyaml/sinks.pysa /pysa/taint.config $proj/models/
  cat > $proj/.pyre_configuration <<EOF
{"source_directories": ["."], "search_path": ["/tmp/sp"], "taint_models_path": ["models"]}
EOF
  start=$(date +%s)
  out=$(cd $proj && pyre --noninteractive analyze 2>/tmp/err-$name)
  n=$(echo "${out:-[]}" | python3 -c 'import json,sys; print(sum(1 for i in json.load(sys.stdin) if i.get("code")==5001))' 2>/dev/null || echo "ERR: $(tail -2 /tmp/err-$name)")
  printf '%-12s pysa_issues=%s  (%ss)\n' "$name" "$n" "$(( $(date +%s) - start ))"
  [ "$name" = b_helper ] && echo "$out" > /tmp/b_helper.json
done

echo; echo "--- Pysa issue for b_helper ---"
python3 -c '
import json; i=json.load(open("/tmp/b_helper.json"))[0]
print({k: i[k] for k in ("code","line","column","define","description")})'
