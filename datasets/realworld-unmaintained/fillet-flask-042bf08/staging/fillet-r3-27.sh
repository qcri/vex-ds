#!/bin/bash
# 2026-12-03, on 10.4.64.27: build the 2-hop real app fillet-flask 042bf08 (POST /train/ -> pandas.read_parquet
# -> pyarrow 0.17.1, CVE-2023-47248) from its new v2 seed (~/vexds-work/realapps/fillet-flask-042bf08/seeds, outside
# the repo for now), on PR #179 head (main + the code the paper dataset was built with).
# Run 3: v_dyn.library_reach_function read_table -> _open_dataset_file (pandas 1.0.4 opens the file through
# ParquetDataset and the payload fires there; run 2 fired the effect but failed library_reach). Run 2: app/app.py is the glue
# done locally 2026-12-03 (lock installs on py3.8, runpy app.py starts it, /train/ reads the upload).
#   code: wt-r179 890a439b (PR #179, approved 12-03)
#   build: SYNTH writes the PoC, a first PoC and up to 8 retries (--retry-poc 8), as for the other real apps;
#   fresh vexds images first (listed in realapps/rmi-log.txt before removal); then `vexds report rq1`.
# Start it with:
#   ssh cshalby@10.4.64.27 'nohup bash ~/vexds-work/fillet-r3-27.sh > ~/vexds-work/fillet-r3-27.out 2>&1 &'
BUILD_COMMIT=890a439b258dba2da971d25bde30dfa8b3d88384
WB=/export/home/cshalby/vexds-work/wt-r179
R=/export/home/cshalby/vexds-work/fillet-2026-12-03-r3
OUT=$R/build
SEEDS=/export/home/cshalby/vexds-work/realapps/fillet-flask-042bf08/seeds
LOG=/export/home/cshalby/vexds-work/realapps/rmi-log.txt
PY=/export/home/cshalby/VEXDS/.venv-host/bin/python
SEED=fillet-flask-042bf08-ghsa-5wvp-7f3h-6wmm-transitive
mkdir -p $R; rm -f $R/status
fail() { echo "rc=$1 $2 $(date -Is)" | tee $R/status; exit 1; }

fresh_images() {   # only our vexds images of this version, listed before removal
  local why=$1
  local ours=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^vexds-' | grep -E '[-_]v0-2-0$')
  { echo "== $(date -Is) $(hostname): rmi before $why"
    docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedAt}} {{.Size}}' | grep -E '^vexds-' | grep -E '[-_]v0-2-0 '
    [ -n "$ours" ] && echo "$ours" | xargs -r docker rmi 2>&1
    echo "vexds v0-2-0 images left: $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^vexds-' | grep -cE '[-_]v0-2-0$')"
  } >> $LOG 2>&1
  tail -1 $LOG
}

# ── pre-flight ────────────────────────────────────────────────────────────────
hostname; df -h /var/lib/docker | tail -1
free=$(df --output=avail -BG /var/lib/docker | tail -1 | tr -dc 0-9)
[ "$free" -lt 60 ] && fail 99 "only ${free}G free"
[ -e $OUT ] && fail 96 "$OUT exists"
docker info >/dev/null 2>&1 || fail 92 "docker not usable by $(id -un) on $(hostname): $(docker info 2>&1 | tail -1)"
docker ps --format '{{.Names}} {{.Image}}' | grep -E 'vexds' && fail 95 "vexds containers running"
pgrep -af "vexds build" && fail 90 "a vexds build is still running"
[ -r /export/home/cshalby/VEXDS/.env ] || fail 91 "no ~/VEXDS/.env (SYNTH credentials)"
cd $WB && [ "$(git rev-parse HEAD)" = $BUILD_COMMIT ] || fail 94 "build tree not at $BUILD_COMMIT"
DIRTY_B=$(git status --porcelain | wc -l); [ "$DIRTY_B" -ne 0 ] && fail 93 "build tree dirty ($DIRTY_B)"

# disk guard
( while [ ! -f $R/status ]; do
    f=$(df --output=avail -BG /var/lib/docker | tail -1 | tr -dc 0-9)
    [ "$f" -lt 30 ] && { echo "$(date -Is) guard: ${f}G free, stopping" >> $R/guard.log
                         pkill -f "vexds build --out $OUT"; break; }
    sleep 30; done ) &

# ── build ───────────────────────────────────────────────────────────────────
FRESH=$(fresh_images "fillet-flask build ($BUILD_COMMIT)")
START=$(date -Is); echo "build $BUILD_COMMIT start $START ($FRESH)"
cd $WB
( set -a; . /export/home/cshalby/VEXDS/.env; set +a
  nice -n 10 env PYTHONPATH=src timeout 10800 $PY -m vexds build --out $OUT \
    --seeds-dir $SEEDS --seeds $SEED --retry-poc 8 ) > $R/build.log 2>&1
RC=$?; END=$(date -Is)
mkdir -p $OUT
cat > $OUT/RUN.txt <<EOF
part: fillet-flask 042bf08 (app -> pandas 1.0.4 -> pyarrow 0.17.1, 2 hops; first build; seed outside the repo)
run commit: $BUILD_COMMIT (PR #179 head)
run tree: $WB
dirty files: $DIRTY_B
fresh images: $FRESH
host: $(hostname)
command: vexds build --out $OUT --seeds-dir $SEEDS --seeds $SEED --retry-poc 8
earlier runs: fillet-2026-12-03 (app.py was the app, not the glue), fillet-2026-12-03-r2 (effect fired; library_reach on read_table, which pandas 1.0.4 never calls)
start: $START
end: $END
exit code: $RC
EOF
env PYTHONPATH=src $PY -m vexds report rq1 --dataset $OUT > $R/rq1.log 2>&1; RQ=$?
echo "build rc=$RC rq1=$RQ $(date -Is)"; tail -5 $R/rq1.log
echo "build=$RC rq1=$RQ $(date -Is)" | tee $R/status
