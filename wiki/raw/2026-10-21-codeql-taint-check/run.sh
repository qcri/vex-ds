#!/bin/sh
# Run the four queries on one app, inside the vexds harness image (CodeQL bundle at /opt/codeql):
#
#   python3 make_qll.py --sink <dotted> [--route <route.json>] > generated.qll
#   docker run --rm --network none -v <app source>:/src:ro -v "$PWD":/q -v <out dir>:/w \
#       --entrypoint sh vexds-harness:base-py3.11-v0-2-0 /q/run.sh
#
# Writes /w/<query>.csv (sink location, then the source or route parameter).
set -u
export PATH=/opt/codeql:$PATH
codeql database create /w/db --language=python --source-root /src --overwrite --ram 6000 --threads 4 \
  > /w/create.log 2>&1 || { echo "database create failed"; tail -5 /w/create.log; exit 1; }
for q in Sinks Remote AnyInput Route; do
  codeql query run --database /w/db --ram 6000 --threads 4 --output /w/$q.bqrs /q/$q.ql > /w/$q.log 2>&1 \
    && codeql bqrs decode --format=csv --entities=url,string /w/$q.bqrs | sed 's#file:///src/##g' > /w/$q.csv \
    || { echo "$q failed"; grep -i error /w/$q.log | head -5; }
done
rm -rf /w/db /w/*.bqrs
echo "done: $(ls /w/*.csv | wc -l) result files in /w"
