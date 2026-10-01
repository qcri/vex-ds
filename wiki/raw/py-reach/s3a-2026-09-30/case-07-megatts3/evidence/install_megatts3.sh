#!/bin/bash
# Lab install for case 07. Same integrity discipline as clone_lab.sh; MegaTTS3 has no
# setup.py (it runs from the checkout with PYTHONPATH=.), so the code that executes IS the
# clone. Deviation, recorded: torch/torchaudio 2.3.0 from the CPU wheel index instead of the
# default CUDA wheels -- torch.serialization.load is identical pure-Python in both builds.
set -e
SRC=/home/lab/src/megatts3; V=/home/lab/v_megatts3; REF=8d4831e65a199ca8586fc01d5d3364496db90f0e
rm -rf $SRC; mkdir -p /home/lab/src
git clone --quiet --no-checkout https://github.com/bytedance/MegaTTS3 $SRC && cd $SRC && git checkout --quiet $REF
echo "HEAD $(git rev-parse HEAD)"
git ls-files -z '*.py' | xargs -0 sha256sum | sort -k2 > /home/lab/megatts3.sha256-before.txt
/opt/py310/bin/python3.10 -m venv $V && $V/bin/pip -q install --upgrade pip
$V/bin/pip install torch==2.3.0 torchaudio==2.3.0 --index-url https://download.pytorch.org/whl/cpu 2>&1 | tail -1
$V/bin/pip install -r requirements.txt 2>&1 | tail -3
$V/bin/pip freeze > /home/lab/megatts3.pip-freeze.txt
git ls-files -z '*.py' | xargs -0 sha256sum | sort -k2 > /home/lab/megatts3.sha256-after.txt
cmp -s /home/lab/megatts3.sha256-before.txt /home/lab/megatts3.sha256-after.txt && echo "UNMODIFIED" || echo "!! SOURCE CHANGED"
echo "git status: [$(git status --porcelain)]"
echo INSTALL-DONE
