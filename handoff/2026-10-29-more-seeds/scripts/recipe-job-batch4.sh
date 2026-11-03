#!/bin/bash
# Recipe checks for the 8 batch-4 seeds whose sink was set by hand. Code: ../VEXDS-fast (main 58b1539 + 7d93a3f).
H=$HOME/vexds-work/harvest-b4-2026-11-01
cd $HOME/VEXDS-fast || exit 1
set -a; . $HOME/VEXDS/.env >/dev/null 2>&1; set +a
export PYTHONPATH=$HOME/VEXDS-fast/src
mkdir -p $H/recipe
for n in langgraph-checkpoint-cve-2026-27794 langgraph-checkpoint-cve-2026-48775 transmute-core-cve-2023-47204 jw.util-cve-2020-13388 epyt-flow-cve-2026-25632 linuxfabrik-lib-cve-2026-55426 pygments-cve-2015-8557 nbgitpuller-cve-2021-39160; do
  ( timeout 1800 $HOME/VEXDS/.venv-host/bin/python -c "import sys; from vexds.harvest.cli import recipe_main; sys.exit(recipe_main(sys.argv[1:]))" \
      $H/out/v2/$n --retries 4 --out $H/recipe/$n.json > $H/recipe/$n.yaml 2> $H/recipe/$n.log
    echo "$n rc=$?" >> $H/recipe/done.txt ) &
done
wait
echo all done
