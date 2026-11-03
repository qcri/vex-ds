#!/bin/bash
# Recipe checks for the 20 path-traversal seeds whose sink was set by hand (2026-11-03).
# Code: ../VEXDS-runb4 = taint-param + #93 + #94 + #95 + the source-in-prompt EXPERIMENT commits.
H=$HOME/vexds-work/harvest-b5-path-2026-11-02
cd $HOME/VEXDS-runb4 || exit 1
set -a; . $HOME/VEXDS/.env >/dev/null 2>&1; set +a
export PYTHONPATH=$HOME/VEXDS-runb4/src
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi >/dev/null 2>&1
mkdir -p $H/recipe
one() {
  n=$1
  timeout 3600 $HOME/VEXDS/.venv-host/bin/python -c "import sys; from vexds.harvest.cli import recipe_main; sys.exit(recipe_main(sys.argv[1:]))" \
      $H/out/v2/$n --retries 4 --no-cache --out $H/recipe/$n.json > $H/recipe/$n.yaml 2> $H/recipe/$n.log
  echo "$(date +%H:%M:%S) $n rc=$?" >> $H/recipe/done.txt
}
export -f one; export H
xargs -P 8 -I{} bash -c 'one {}' < $H/seeds-to-check.txt
echo all done
