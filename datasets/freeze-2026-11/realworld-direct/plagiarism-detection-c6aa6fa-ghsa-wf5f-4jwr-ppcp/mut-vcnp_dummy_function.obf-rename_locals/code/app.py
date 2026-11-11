"""Deployment glue for meshackbahati/plagiarism-detection at c6aa6fa (backend/), local sandbox only.

Stands up what the app's docker-compose provides, inside this one container and on 127.0.0.1 only:
  - PostgreSQL + pgvector (compose: ankane/pgvector), initialised in a fresh temp dir;
  - Redis (compose: redis:7), the Celery broker that POST /api/v1/analyze enqueues to;
then runs the app's own seeding step (python -m app.core.database_seed, as backend/startup.sh does:
Base.metadata.create_all + admin user) and serves app.main:app with uvicorn on 127.0.0.1:8000
(startup.sh uses gunicorn + UvicornWorker on 0.0.0.0:8000). No Celery worker is started: /analyze
saves and parses the upload inline and only enqueues the plagiarism/AI step. Storage is local
(STORAGE_TYPE=local -> <this dir>/uploads/<batch_id>/<filename>); no MinIO, no LLM keys, no model
download. The app's code is unchanged.
"""
import atexit
import os
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from glob import glob

HERE = os.path.dirname(os.path.abspath(__file__))
HOST, PORT = "127.0.0.1", 8000
PG_PORT, REDIS_PORT = 5432, 6379
DB_NAME = "plagiarism_db"

os.chdir(HERE)  # StorageService writes to the relative dir "uploads"
os.environ.update({
    "ENVIRONMENT": "development",
    "DATABASE_URL": f"postgresql+asyncpg://postgres@{HOST}:{PG_PORT}/{DB_NAME}",
    "STORAGE_TYPE": "local",
    "REDIS_URL": f"redis://{HOST}:{REDIS_PORT}/0",
    "CELERY_BROKER_URL": f"redis://{HOST}:{REDIS_PORT}/0",
    "CELERY_RESULT_BACKEND": f"redis://{HOST}:{REDIS_PORT}/0",
    "USE_EXTERNAL_AI_DETECTION": "false",
    "LIGHTWEIGHT_MODE": "true",
    "HF_HUB_OFFLINE": "1",
    "TRANSFORMERS_OFFLINE": "1",
})
for k in ("OPENAI_API_KEY", "TOGETHER_API_KEY", "S3_ENDPOINT_URL", "S3_ACCESS_KEY", "S3_SECRET_KEY"):
    os.environ.pop(k, None)

_procs = []


def _cleanup():
    for p_8b39af in reversed(_procs):
        if p_8b39af.poll() is None:
            p_8b39af.terminate()
            try:
                p_8b39af.wait(10)
            except subprocess.TimeoutExpired:
                p_8b39af.kill()


atexit.register(_cleanup)
signal.signal(signal.SIGTERM, lambda *__1556d2: sys.exit(0))


def _wait_port(port_dbe055, what_caadb0, timeout_69e1b4=60):
    end_0e92f5 = time.time() + timeout_69e1b4
    while time.time() < end_0e92f5:
        try:
            socket.create_connection((HOST, port_dbe055), 1).close()
            return
        except OSError:
            time.sleep(0.2)
    sys.exit(f"app.py: {what_caadb0} did not come up on {HOST}:{port_dbe055}")


def start_postgres():
    bindir_dc1e72 = sorted(glob("/usr/lib/postgresql/*/bin"))[-1]
    as_user_242397 = {}
    datadir_6b1ee5 = tempfile.mkdtemp(prefix="pg-")
    if os.geteuid() == 0:  # postgres refuses to run as root
        pw_a32ccb = pwd.getpwnam("postgres")
        os.chown(datadir_6b1ee5, pw_a32ccb.pw_uid, pw_a32ccb.pw_gid)
        as_user_242397 = {"user": pw_a32ccb.pw_uid, "group": pw_a32ccb.pw_gid, "extra_groups": []}
    pgdata_e1ceae = os.path.join(datadir_6b1ee5, "data")
    env_9ec89f = dict(os.environ, HOME=datadir_6b1ee5)
    try:
        pwd.getpwuid(os.geteuid())
    except KeyError:
        # The sandbox runs as the host's uid, which has no passwd entry in the image, and initdb /
        # postgres look their own user up. nss_wrapper (Debian libnss-wrapper, a system_dep) gives
        # these two processes one, without root; nothing else sees it.
        uid, gid = os.geteuid(), os.getegid()
        with open(os.path.join(datadir_6b1ee5, "passwd"), "w") as f:
            f.write(f"postgres:x:{uid}:{gid}:postgres:{datadir_6b1ee5}:/bin/sh\n")
        with open(os.path.join(datadir_6b1ee5, "group"), "w") as f:
            f.write(f"postgres:x:{gid}:\n")
        env_9ec89f.update(LD_PRELOAD=sorted(glob("/usr/lib/*/libnss_wrapper.so"))[-1],
                   NSS_WRAPPER_PASSWD=os.path.join(datadir_6b1ee5, "passwd"),
                   NSS_WRAPPER_GROUP=os.path.join(datadir_6b1ee5, "group"))
    subprocess.run([f"{bindir_dc1e72}/initdb", "-D", pgdata_e1ceae, "-U", "postgres", "--auth=trust",
                    "--encoding=UTF8", "--no-locale", "--wal-segsize=1", "--no-sync"],
                   check=True, stdout=subprocess.DEVNULL, env=env_9ec89f, **as_user_242397)
    p_8b39af = subprocess.Popen([f"{bindir_dc1e72}/postgres", "-D", pgdata_e1ceae, "-h", HOST, "-p", str(PG_PORT),
                          "-k", datadir_6b1ee5, "-c", "fsync=off", "-c", "synchronous_commit=off",
                          "-c", "full_page_writes=off", "-c", "shared_buffers=16MB",
                          "-c", "max_wal_size=32MB", "-c", "min_wal_size=2MB"],
                         env=env_9ec89f, stdout=subprocess.DEVNULL, **as_user_242397)
    _procs.append(p_8b39af)
    _wait_port(PG_PORT, "postgres")
    import psycopg2  # in the app's lockfile (psycopg2-binary)
    for __1556d2 in range(50):
        try:
            conn_d59bc5 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname="postgres")
            break
        except psycopg2.OperationalError:
            time.sleep(0.2)
    conn_d59bc5.autocommit = True
    conn_d59bc5.cursor().execute(f"CREATE DATABASE {DB_NAME}")
    conn_d59bc5.close()
    conn_d59bc5 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    conn_d59bc5.autocommit = True
    conn_d59bc5.cursor().execute("CREATE EXTENSION IF NOT EXISTS vector")  # compose image ships it enabled-able
    conn_d59bc5.close()


def start_redis():
    p_8b39af = subprocess.Popen([shutil.which("redis-server") or "/usr/bin/redis-server",
                          "--bind", HOST, "--port", str(REDIS_PORT), "--save", "",
                          "--appendonly", "no", "--protected-mode", "yes", "--dir", tempfile.gettempdir()],
                         stdout=subprocess.DEVNULL)
    _procs.append(p_8b39af)
    _wait_port(REDIS_PORT, "redis")


def seed():
    # The app's own init step (startup.sh: python -m app.core.database_seed). It swallows its own
    # errors, so check the schema afterwards.
    subprocess.run([sys.executable, "-m", "app.core.database_seed"], check=True, cwd=HERE)
    import psycopg2
    conn_d59bc5 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    cur_b30251 = conn_d59bc5.cursor()
    cur_b30251.execute("SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                "('users','batches','documents')")
    n_d3313e = cur_b30251.fetchone()[0]
    conn_d59bc5.close()
    if n_d3313e != 3:
        sys.exit("app.py: database_seed did not create the schema")


if __name__ == "__main__":
    start_postgres()
    start_redis()
    seed()
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, workers=1, log_level="warning")
