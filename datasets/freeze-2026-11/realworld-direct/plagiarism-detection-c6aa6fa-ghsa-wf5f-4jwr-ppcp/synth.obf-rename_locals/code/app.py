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
    for p_3f0cb9 in reversed(_procs):
        if p_3f0cb9.poll() is None:
            p_3f0cb9.terminate()
            try:
                p_3f0cb9.wait(10)
            except subprocess.TimeoutExpired:
                p_3f0cb9.kill()


atexit.register(_cleanup)
signal.signal(signal.SIGTERM, lambda *__6f688a: sys.exit(0))


def _wait_port(port_c1382b, what_362542, timeout_c5c448=60):
    end_ddb1e7 = time.time() + timeout_c5c448
    while time.time() < end_ddb1e7:
        try:
            socket.create_connection((HOST, port_c1382b), 1).close()
            return
        except OSError:
            time.sleep(0.2)
    sys.exit(f"app.py: {what_362542} did not come up on {HOST}:{port_c1382b}")


def start_postgres():
    bindir_c8e307 = sorted(glob("/usr/lib/postgresql/*/bin"))[-1]
    as_user_15c6e3 = {}
    datadir_a47bfd = tempfile.mkdtemp(prefix="pg-")
    if os.geteuid() == 0:  # postgres refuses to run as root
        pw_ce8dcf = pwd.getpwnam("postgres")
        os.chown(datadir_a47bfd, pw_ce8dcf.pw_uid, pw_ce8dcf.pw_gid)
        as_user_15c6e3 = {"user": pw_ce8dcf.pw_uid, "group": pw_ce8dcf.pw_gid, "extra_groups": []}
    pgdata_884867 = os.path.join(datadir_a47bfd, "data")
    env_d3282a = dict(os.environ, HOME=datadir_a47bfd)
    try:
        pwd.getpwuid(os.geteuid())
    except KeyError:
        # The sandbox runs as the host's uid, which has no passwd entry in the image, and initdb /
        # postgres look their own user up. nss_wrapper (Debian libnss-wrapper, a system_dep) gives
        # these two processes one, without root; nothing else sees it.
        uid, gid = os.geteuid(), os.getegid()
        with open(os.path.join(datadir_a47bfd, "passwd"), "w") as f:
            f.write(f"postgres:x:{uid}:{gid}:postgres:{datadir_a47bfd}:/bin/sh\n")
        with open(os.path.join(datadir_a47bfd, "group"), "w") as f:
            f.write(f"postgres:x:{gid}:\n")
        env_d3282a.update(LD_PRELOAD=sorted(glob("/usr/lib/*/libnss_wrapper.so"))[-1],
                   NSS_WRAPPER_PASSWD=os.path.join(datadir_a47bfd, "passwd"),
                   NSS_WRAPPER_GROUP=os.path.join(datadir_a47bfd, "group"))
    subprocess.run([f"{bindir_c8e307}/initdb", "-D", pgdata_884867, "-U", "postgres", "--auth=trust",
                    "--encoding=UTF8", "--no-locale", "--wal-segsize=1", "--no-sync"],
                   check=True, stdout=subprocess.DEVNULL, env=env_d3282a, **as_user_15c6e3)
    p_3f0cb9 = subprocess.Popen([f"{bindir_c8e307}/postgres", "-D", pgdata_884867, "-h", HOST, "-p", str(PG_PORT),
                          "-k", datadir_a47bfd, "-c", "fsync=off", "-c", "synchronous_commit=off",
                          "-c", "full_page_writes=off", "-c", "shared_buffers=16MB",
                          "-c", "max_wal_size=32MB", "-c", "min_wal_size=2MB"],
                         env=env_d3282a, stdout=subprocess.DEVNULL, **as_user_15c6e3)
    _procs.append(p_3f0cb9)
    _wait_port(PG_PORT, "postgres")
    import psycopg2  # in the app's lockfile (psycopg2-binary)
    for __6f688a in range(50):
        try:
            conn_574879 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname="postgres")
            break
        except psycopg2.OperationalError:
            time.sleep(0.2)
    conn_574879.autocommit = True
    conn_574879.cursor().execute(f"CREATE DATABASE {DB_NAME}")
    conn_574879.close()
    conn_574879 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    conn_574879.autocommit = True
    conn_574879.cursor().execute("CREATE EXTENSION IF NOT EXISTS vector")  # compose image ships it enabled-able
    conn_574879.close()


def start_redis():
    p_3f0cb9 = subprocess.Popen([shutil.which("redis-server") or "/usr/bin/redis-server",
                          "--bind", HOST, "--port", str(REDIS_PORT), "--save", "",
                          "--appendonly", "no", "--protected-mode", "yes", "--dir", tempfile.gettempdir()],
                         stdout=subprocess.DEVNULL)
    _procs.append(p_3f0cb9)
    _wait_port(REDIS_PORT, "redis")


def seed():
    # The app's own init step (startup.sh: python -m app.core.database_seed). It swallows its own
    # errors, so check the schema afterwards.
    subprocess.run([sys.executable, "-m", "app.core.database_seed"], check=True, cwd=HERE)
    import psycopg2
    conn_574879 = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    cur_73857c = conn_574879.cursor()
    cur_73857c.execute("SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                "('users','batches','documents')")
    n_dcd27c = cur_73857c.fetchone()[0]
    conn_574879.close()
    if n_dcd27c != 3:
        sys.exit("app.py: database_seed did not create the schema")


if __name__ == "__main__":
    start_postgres()
    start_redis()
    seed()
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, workers=1, log_level="warning")
