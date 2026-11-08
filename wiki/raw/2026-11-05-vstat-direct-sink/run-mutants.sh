set -u
cd /w
count(){ codeql bqrs info --format=json "$1" 2>/dev/null | python -c 'import json,sys;d=json.load(sys.stdin);r=d.get("result-sets",[]);print(r[0]["rows"] if r else 0)' 2>/dev/null || echo ERR; }
for d in mapps/*/; do name=$(basename $d); sid=${name%%__*}
  rm -rf /tmp/db; codeql database create /tmp/db --language=python --source-root=$d --overwrite >/dev/null 2>&1 || { echo "$name DBFAIL"; continue; }
  out="$name [$(cat $d/just.txt)]"
  for v in v1 v4; do
    if codeql query run q/$sid/$v.ql --database=/tmp/db --output=/tmp/$v.bqrs >/dev/null 2>&1; then out="$out $v=$(count /tmp/$v.bqrs)"; else out="$out $v=QERR"; fi
  done
  echo "$out"
done
