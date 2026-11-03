#!/bin/bash
# Waits for the new-code benign check to finish, then runs the same check on main's code (monai skipped).
while pgrep -f "benign_check.py /local/cshalby-vexds/parity-fast /local/cshalby-vexds/benign-new" >/dev/null; do python3 -c "import time; time.sleep(30)"; done
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi >/dev/null 2>&1
cd /export/home/cshalby/VEXDS-mainAB || exit 1
export PYTHONPATH=/export/home/cshalby/VEXDS-mainAB/src
/export/home/cshalby/VEXDS/.venv-host/bin/python $(dirname "$0")/benign_check.py /local/cshalby-vexds/parity-fast /local/cshalby-vexds/benign-main 6 "e2e-2026-10-28_direct-rerun__monai-cve-2025-58757__synth,e2e-2026-10-28_direct-rerun__monai-cve-2025-58757__synth.obf-rename_locals,e2e-2026-10-28_direct-rerun__snorkel-cve-2026-31223__synth,e2e-2026-10-28_direct-rerun__snorkel-cve-2026-31223__synth.obf-alias_imports,e2e-2026-10-28_direct-rerun__snorkel-cve-2026-31223__synth.obf-rename_locals" > /local/cshalby-vexds/benign-main.jsonl 2> /local/cshalby-vexds/benign-main.err
/export/home/cshalby/VEXDS/.venv-host/bin/python $(dirname "$0")/benign_check.py /local/cshalby-vexds/parity-port /local/cshalby-vexds/benign-main 6 >> /local/cshalby-vexds/benign-main.jsonl 2>> /local/cshalby-vexds/benign-main.err
echo done
