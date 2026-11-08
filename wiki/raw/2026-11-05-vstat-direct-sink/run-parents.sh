set -u
cd /w
count(){ codeql bqrs info --format=json "$1" 2>/dev/null | python -c 'import json,sys;d=json.load(sys.stdin);r=d.get("result-sets",[]);print(r[0]["rows"] if r else 0)' 2>/dev/null || echo ERR; }
for d in apps/*/; do sid=$(basename $d)
  rm -rf /tmp/db; codeql database create /tmp/db --language=python --source-root=$d --overwrite >/dev/null 2>&1 || { echo "$sid DBFAIL"; continue; }
  out="$sid"
  :
  for v in v4; do
    if codeql query run q/$sid/$v.ql --database=/tmp/db --output=/tmp/$v.bqrs >/dev/null 2>/tmp/e_$v; then out="$out $v=$(count /tmp/$v.bqrs)"; else out="$out $v=QERR($(tail -c 150 /tmp/e_$v | tr '\n' ' '))"; fi
  done
  echo "$out"
done
