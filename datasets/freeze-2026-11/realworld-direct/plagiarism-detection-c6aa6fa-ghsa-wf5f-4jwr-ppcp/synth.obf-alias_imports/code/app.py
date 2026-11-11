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
import atexit as atexit_6d29e4
import os as os_00ae70
import pwd as pwd_b79eb5
import shutil as shutil_edd818
import signal as signal_11663f
import socket as socket_53d6d6
import subprocess as subprocess_a179cf
import sys as sys_3aed3b
import tempfile as tempfile_9fe369
import time as time_e41fcd
from glob import glob

HERE = os_00ae70.path.dirname(os_00ae70.path.abspath(__file__))
HOST, PORT = "127.0.0.1", 8000
PG_PORT, REDIS_PORT = 5432, 6379
DB_NAME = "plagiarism_db"

os_00ae70.chdir(HERE)  # StorageService writes to the relative dir "uploads"
os_00ae70.environ.update({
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
    os_00ae70.environ.pop(k, None)

_procs = []


def _cleanup():
    for p in reversed(_procs):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(10)
            except subprocess_a179cf.TimeoutExpired:
                p.kill()


atexit_6d29e4.register(_cleanup)
signal_11663f.signal_11663f(signal_11663f.SIGTERM, lambda *_: sys_3aed3b.exit(0))


def _wait_port(port, what, timeout=60):
    end = time_e41fcd.time_e41fcd() + timeout
    while time_e41fcd.time_e41fcd() < end:
        try:
            socket_53d6d6.create_connection((HOST, port), 1).close()
            return
        except OSError:
            time_e41fcd.sleep(0.2)
    sys_3aed3b.exit(f"app.py: {what} did not come up on {HOST}:{port}")


def start_postgres():
    bindir = sorted(glob("/usr/lib/postgresql/*/bin"))[-1]
    as_user = {}
    datadir = tempfile_9fe369.mkdtemp(prefix="pg-")
    if os_00ae70.geteuid() == 0:  # postgres refuses to run as root
        pw = pwd_b79eb5.getpwnam("postgres")
        os_00ae70.chown(datadir, pw.pw_uid, pw.pw_gid)
        as_user = {"user": pw.pw_uid, "group": pw.pw_gid, "extra_groups": []}
    pgdata = os_00ae70.path.join(datadir, "data")
    env = dict(os_00ae70.environ, HOME=datadir)
    try:
        pwd_b79eb5.getpwuid(os_00ae70.geteuid())
    except KeyError:
        # The sandbox runs as the host's uid, which has no passwd entry in the image, and initdb /
        # postgres look their own user up. nss_wrapper (Debian libnss-wrapper, a system_dep) gives
        # these two processes one, without root; nothing else sees it.
        uid, gid = os_00ae70.geteuid(), os_00ae70.getegid()
        with open(os_00ae70.path.join(datadir, "passwd"), "w") as f:
            f.write(f"postgres:x:{uid}:{gid}:postgres:{datadir}:/bin/sh\n")
        with open(os_00ae70.path.join(datadir, "group"), "w") as f:
            f.write(f"postgres:x:{gid}:\n")
        env.update(LD_PRELOAD=sorted(glob("/usr/lib/*/libnss_wrapper.so"))[-1],
                   NSS_WRAPPER_PASSWD=os_00ae70.path.join(datadir, "passwd"),
                   NSS_WRAPPER_GROUP=os_00ae70.path.join(datadir, "group"))
    subprocess_a179cf.run([f"{bindir}/initdb", "-D", pgdata, "-U", "postgres", "--auth=trust",
                    "--encoding=UTF8", "--no-locale", "--wal-segsize=1", "--no-sync"],
                   check=True, stdout=subprocess_a179cf.DEVNULL, env=env, **as_user)
    p = subprocess_a179cf.Popen([f"{bindir}/postgres", "-D", pgdata, "-h", HOST, "-p", str(PG_PORT),
                          "-k", datadir, "-c", "fsync=off", "-c", "synchronous_commit=off",
                          "-c", "full_page_writes=off", "-c", "shared_buffers=16MB",
                          "-c", "max_wal_size=32MB", "-c", "min_wal_size=2MB"],
                         env=env, stdout=subprocess_a179cf.DEVNULL, **as_user)
    _procs.append(p)
    _wait_port(PG_PORT, "postgres")
    import psycopg2  # in the app's lockfile (psycopg2-binary)
    for _ in range(50):
        try:
            conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname="postgres")
            break
        except psycopg2.OperationalError:
            time_e41fcd.sleep(0.2)
    conn.autocommit = True
    conn.cursor().execute(f"CREATE DATABASE {DB_NAME}")
    conn.close()
    conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    conn.autocommit = True
    conn.cursor().execute("CREATE EXTENSION IF NOT EXISTS vector")  # compose image ships it enabled-able
    conn.close()


def start_redis():
    p = subprocess_a179cf.Popen([shutil_edd818.which("redis-server") or "/usr/bin/redis-server",
                          "--bind", HOST, "--port", str(REDIS_PORT), "--save", "",
                          "--appendonly", "no", "--protected-mode", "yes", "--dir", tempfile_9fe369.gettempdir()],
                         stdout=subprocess_a179cf.DEVNULL)
    _procs.append(p)
    _wait_port(REDIS_PORT, "redis")


def seed():
    # The app's own init step (startup.sh: python -m app.core.database_seed). It swallows its own
    # errors, so check the schema afterwards.
    subprocess_a179cf.run([sys_3aed3b.executable, "-m", "app.core.database_seed"], check=True, cwd=HERE)
    import psycopg2
    conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    cur = conn.cursor()
    cur.execute("SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                "('users','batches','documents')")
    n = cur.fetchone()[0]
    conn.close()
    if n != 3:
        sys_3aed3b.exit("app.py: database_seed did not create the schema")


if __name__ == "__main__":
    start_postgres()
    start_redis()
    seed()
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, workers=1, log_level="warning")
