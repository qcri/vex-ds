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
    for p_c68974 in reversed(_procs):
        if p_c68974.poll() is None:
            p_c68974.terminate()
            try:
                p_c68974.wait(10)
            except subprocess.TimeoutExpired:
                p_c68974.kill()


atexit.register(_cleanup)
signal.signal(signal.SIGTERM, lambda *__2f4a98: sys.exit(0))


def _wait_port(port_a42a4c, what_acedcf, timeout_9df735=60):
    end_480b4d = time.time() + timeout_9df735
    while time.time() < end_480b4d:
        try:
            socket.create_connection((HOST, port_a42a4c), 1).close()
            return
        except OSError:
            time.sleep(0.2)
    sys.exit(f"app.py: {what_acedcf} did not come up on {HOST}:{port_a42a4c}")


def start_postgres():
    bindir_0e58b9 = sorted(glob("/usr/lib/postgresql/*/bin"))[-1]
    as_user_754226 = {}
    datadir_730768 = tempfile.mkdtemp(prefix="pg-")
    if os.geteuid() == 0:  # postgres refuses to run as root
        pw_ad8d12 = pwd.getpwnam("postgres")
        os.chown(datadir_730768, pw_ad8d12.pw_uid, pw_ad8d12.pw_gid)
        as_user_754226 = {"user": pw_ad8d12.pw_uid, "group": pw_ad8d12.pw_gid, "extra_groups": []}
    pgdata_9ade6e = os.path.join(datadir_730768, "data")
    env_d47c34 = dict(os.environ, HOME=datadir_730768)
    try:
        pwd.getpwuid(os.geteuid())
    except KeyError:
        # The sandbox runs as the host's uid, which has no passwd entry in the image, and initdb /
        # postgres look their own user up. nss_wrapper (Debian libnss-wrapper, a system_dep) gives
        # these two processes one, without root; nothing else sees it.
        uid, gid = os.geteuid(), os.getegid()
        with open(os.path.join(datadir_730768, "passwd"), "w") as f:
            f.write(f"postgres:x:{uid}:{gid}:postgres:{datadir_730768}:/bin/sh\n")
        with open(os.path.join(datadir_730768, "group"), "w") as f:
            f.write(f"postgres:x:{gid}:\n")
        env_d47c34.update(LD_PRELOAD=sorted(glob("/usr/lib/*/libnss_wrapper.so"))[-1],
                   NSS_WRAPPER_PASSWD=os.path.join(datadir_730768, "passwd"),
                   NSS_WRAPPER_GROUP=os.path.join(datadir_730768, "group"))
    subprocess.run([f"{bindir_0e58b9}/initdb", "-D", pgdata_9ade6e, "-U", "postgres", "--auth=trust",
                    "--encoding=UTF8", "--no-locale", "--wal-segsize=1", "--no-sync"],
                   check=True, stdout=subprocess.DEVNULL, env=env_d47c34, **as_user_754226)
    p_c68974 = subprocess.Popen([f"{bindir_0e58b9}/postgres", "-D", pgdata_9ade6e, "-h", HOST, "-p", str(PG_PORT),
                          "-k", datadir_730768, "-c", "fsync=off", "-c", "synchronous_commit=off",
                          "-c", "full_page_writes=off", "-c", "shared_buffers=16MB",
                          "-c", "max_wal_size=32MB", "-c", "min_wal_size=2MB"],
                         env=env_d47c34, stdout=subprocess.DEVNULL, **as_user_754226)
    _procs.append(p_c68974)
    _wait_port(PG_PORT, "postgres")
    import psycopg2  # in the app's lockfile (psycopg2-binary)
    for __2f4a98 in range(50):
        try:
            conn_f1d63a = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname="postgres")
            break
        except psycopg2.OperationalError:
            time.sleep(0.2)
    conn_f1d63a.autocommit = True
    conn_f1d63a.cursor().execute(f"CREATE DATABASE {DB_NAME}")
    conn_f1d63a.close()
    conn_f1d63a = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    conn_f1d63a.autocommit = True
    conn_f1d63a.cursor().execute("CREATE EXTENSION IF NOT EXISTS vector")  # compose image ships it enabled-able
    conn_f1d63a.close()


def start_redis():
    p_c68974 = subprocess.Popen([shutil.which("redis-server") or "/usr/bin/redis-server",
                          "--bind", HOST, "--port", str(REDIS_PORT), "--save", "",
                          "--appendonly", "no", "--protected-mode", "yes", "--dir", tempfile.gettempdir()],
                         stdout=subprocess.DEVNULL)
    _procs.append(p_c68974)
    _wait_port(REDIS_PORT, "redis")


def seed():
    # The app's own init step (startup.sh: python -m app.core.database_seed). It swallows its own
    # errors, so check the schema afterwards.
    subprocess.run([sys.executable, "-m", "app.core.database_seed"], check=True, cwd=HERE)
    import psycopg2
    conn_f1d63a = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    cur_25ab42 = conn_f1d63a.cursor()
    cur_25ab42.execute("SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                "('users','batches','documents')")
    n_664a47 = cur_25ab42.fetchone()[0]
    conn_f1d63a.close()
    if n_664a47 != 3:
        sys.exit("app.py: database_seed did not create the schema")


if __name__ == "__main__":
    start_postgres()
    start_redis()
    seed()
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, workers=1, log_level="warning")
