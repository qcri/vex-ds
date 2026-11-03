#!/bin/bash
# Slow suite on fresh images for two branches one after the other (they share the image tag):
# #93 (../VEXDS-fast) then #94 (../VEXDS-xreq), after their Copilot-review fixes (2026-11-02).
# Results: #93 96a3fb0 1588 passed, 4 skipped (5 min 07 s); #94 34cdb21 1586 passed, 4 skipped (8 min).
# (Recreated 2026-11-03 from the session record.)
for wt in VEXDS-fast VEXDS-xreq; do
  docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi >/dev/null 2>&1
  cd /export/home/cshalby/$wt || exit 1
  s=$(date +%s)
  PYTHONPATH=/export/home/cshalby/$wt/src /export/home/cshalby/VEXDS/.venv-host/bin/python -m pytest -p no:cacheprovider -rfE > /local/cshalby-vexds/slow-$wt-review.txt 2>&1
  echo "$wt $(git log --oneline -1 | cut -c1-7): pytest exit=$? wall=$(( $(date +%s) - s ))s" | tee -a /local/cshalby-vexds/slow-$wt-review.txt
done
