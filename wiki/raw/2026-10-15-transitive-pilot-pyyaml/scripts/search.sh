#!/bin/bash
# search.sh <tag> <query> <pages>: GitHub code search, 100 per page, 7 s apart (limit 10/min)
tag=$1; q=$2; pages=${3:-3}; out=$(dirname $0)/search
for p in $(seq 1 $pages); do
  ~/.local/bin/gh api -X GET search/code -f q="$q" -f per_page=100 -f page=$p > $out/$tag.p$p.json 2>$out/$tag.p$p.err
  n=$(python3 -c "import json,sys;d=json.load(open('$out/$tag.p$p.json'));print(d.get('total_count'),len(d.get('items',[])))" 2>/dev/null)
  echo "$tag page $p: $n"; sleep 7
done
