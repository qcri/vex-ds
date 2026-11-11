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
    for p_02ed51 in reversed(_procs):
        if p_02ed51.poll() is None:
            p_02ed51.terminate()
            try:
                p_02ed51.wait(10)
            except subprocess.TimeoutExpired:
                p_02ed51.kill()


atexit.register(_cleanup)
signal.signal(signal.SIGTERM, lambda *__969f1e: sys.exit(0))


def _wait_port(port_8c4e06, what_6aa9a3, timeout_faf4d7=60):
    end_fd8f8d = time.time() + timeout_faf4d7
    while time.time() < end_fd8f8d:
        try:
            socket.create_connection((HOST, port_8c4e06), 1).close()
            return
        except OSError:
            time.sleep(0.2)
    sys.exit(f"app.py: {what_6aa9a3} did not come up on {HOST}:{port_8c4e06}")


def start_postgres():
    bindir_da9aa1 = sorted(glob("/usr/lib/postgresql/*/bin"))[-1]
    as_user_05d8c3 = {}
    datadir_cfc740 = tempfile.mkdtemp(prefix="pg-")
    if os.geteuid() == 0:  # postgres refuses to run as root
        pw_4772bb = pwd.getpwnam("postgres")
        os.chown(datadir_cfc740, pw_4772bb.pw_uid, pw_4772bb.pw_gid)
        as_user_05d8c3 = {"user": pw_4772bb.pw_uid, "group": pw_4772bb.pw_gid, "extra_groups": []}
    pgdata_c29033 = os.path.join(datadir_cfc740, "data")
    env_4ff9bb = dict(os.environ, HOME=datadir_cfc740)
    try:
        pwd.getpwuid(os.geteuid())
    except KeyError:
        # The sandbox runs as the host's uid, which has no passwd entry in the image, and initdb /
        # postgres look their own user up. nss_wrapper (Debian libnss-wrapper, a system_dep) gives
        # these two processes one, without root; nothing else sees it.
        uid, gid = os.geteuid(), os.getegid()
        with open(os.path.join(datadir_cfc740, "passwd"), "w") as f:
            f.write(f"postgres:x:{uid}:{gid}:postgres:{datadir_cfc740}:/bin/sh\n")
        with open(os.path.join(datadir_cfc740, "group"), "w") as f:
            f.write(f"postgres:x:{gid}:\n")
        env_4ff9bb.update(LD_PRELOAD=sorted(glob("/usr/lib/*/libnss_wrapper.so"))[-1],
                   NSS_WRAPPER_PASSWD=os.path.join(datadir_cfc740, "passwd"),
                   NSS_WRAPPER_GROUP=os.path.join(datadir_cfc740, "group"))
    subprocess.run([f"{bindir_da9aa1}/initdb", "-D", pgdata_c29033, "-U", "postgres", "--auth=trust",
                    "--encoding=UTF8", "--no-locale", "--wal-segsize=1", "--no-sync"],
                   check=True, stdout=subprocess.DEVNULL, env=env_4ff9bb, **as_user_05d8c3)
    p_02ed51 = subprocess.Popen([f"{bindir_da9aa1}/postgres", "-D", pgdata_c29033, "-h", HOST, "-p", str(PG_PORT),
                          "-k", datadir_cfc740, "-c", "fsync=off", "-c", "synchronous_commit=off",
                          "-c", "full_page_writes=off", "-c", "shared_buffers=16MB",
                          "-c", "max_wal_size=32MB", "-c", "min_wal_size=2MB"],
                         env=env_4ff9bb, stdout=subprocess.DEVNULL, **as_user_05d8c3)
    _procs.append(p_02ed51)
    _wait_port(PG_PORT, "postgres")
    import psycopg2  # in the app's lockfile (psycopg2-binary)
    for __969f1e in range(50):
        try:
            conn_af8be8 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname="postgres")
            break
        except psycopg2.OperationalError:
            time.sleep(0.2)
    conn_af8be8.autocommit = True
    conn_af8be8.cursor().execute(f"CREATE DATABASE {DB_NAME}")
    conn_af8be8.close()
    conn_af8be8 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    conn_af8be8.autocommit = True
    conn_af8be8.cursor().execute("CREATE EXTENSION IF NOT EXISTS vector")  # compose image ships it enabled-able
    conn_af8be8.close()


def start_redis():
    p_02ed51 = subprocess.Popen([shutil.which("redis-server") or "/usr/bin/redis-server",
                          "--bind", HOST, "--port", str(REDIS_PORT), "--save", "",
                          "--appendonly", "no", "--protected-mode", "yes", "--dir", tempfile.gettempdir()],
                         stdout=subprocess.DEVNULL)
    _procs.append(p_02ed51)
    _wait_port(REDIS_PORT, "redis")


def seed():
    # The app's own init step (startup.sh: python -m app.core.database_seed). It swallows its own
    # errors, so check the schema afterwards.
    subprocess.run([sys.executable, "-m", "app.core.database_seed"], check=True, cwd=HERE)
    import psycopg2
    conn_af8be8 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    cur_03421c = conn_af8be8.cursor()
    cur_03421c.execute("SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                "('users','batches','documents')")
    n_2f2c4a = cur_03421c.fetchone()[0]
    conn_af8be8.close()
    if n_2f2c4a != 3:
        sys.exit("app.py: database_seed did not create the schema")


if __name__ == "__main__":
    start_postgres()
    start_redis()
    seed()
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, workers=1, log_level="warning")
