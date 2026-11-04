#!/bin/bash
# Inside the container: copy the read-only backend to a writable dir, run the driver twice
# (cold start, then restart with the parse tables cached), list what abjad wrote under $HOME.
set -e
cp -r /app/backend /work/backend
cd /work/backend
echo "--- run 1 (cold: empty HOME)"; ls -A ~
timeout 300 python /drv/drv_peddie.py /out/run1.jsonl > /out/run1.stdout 2>&1 || echo "exit $?"
echo "--- files under HOME after run 1"; find ~ -type f -exec ls -l {} \;
P=$(find ~ -name 'parse_tables_*.pkl' | head -1); echo "pickle: $P"
python -c 'import sys,pickle;f=open(sys.argv[1],"rb");print([repr(pickle.load(f))[:40] for _ in range(2)])' "$P"
echo "--- run 2 (restart, tables cached)"
timeout 300 python /drv/drv_peddie.py /out/run2.jsonl > /out/run2.stdout 2>&1 || echo "exit $?"
python -c 'import sys;print(sys.version)'
