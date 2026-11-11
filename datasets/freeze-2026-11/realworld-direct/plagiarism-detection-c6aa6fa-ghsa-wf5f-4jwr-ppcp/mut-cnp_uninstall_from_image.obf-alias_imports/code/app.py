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
import atexit as atexit_0176f4
import os as os_c41319
import pwd as pwd_987fea
import shutil as shutil_41d2cd
import signal as signal_b3b490
import socket as socket_121c17
import subprocess as subprocess_d52643
import sys as sys_4c85f2
import tempfile as tempfile_72b436
import time as time_d39a2c
from glob import glob

HERE = os_c41319.path.dirname(os_c41319.path.abspath(__file__))
HOST, PORT = "127.0.0.1", 8000
PG_PORT, REDIS_PORT = 5432, 6379
DB_NAME = "plagiarism_db"

os_c41319.chdir(HERE)  # StorageService writes to the relative dir "uploads"
os_c41319.environ.update({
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
    os_c41319.environ.pop(k, None)

_procs = []


def _cleanup():
    for p in reversed(_procs):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(10)
            except subprocess_d52643.TimeoutExpired:
                p.kill()


atexit_0176f4.register(_cleanup)
signal_b3b490.signal_b3b490(signal_b3b490.SIGTERM, lambda *_: sys_4c85f2.exit(0))


def _wait_port(port, what, timeout=60):
    end = time_d39a2c.time_d39a2c() + timeout
    while time_d39a2c.time_d39a2c() < end:
        try:
            socket_121c17.create_connection((HOST, port), 1).close()
            return
        except OSError:
            time_d39a2c.sleep(0.2)
    sys_4c85f2.exit(f"app.py: {what} did not come up on {HOST}:{port}")


def start_postgres():
    bindir = sorted(glob("/usr/lib/postgresql/*/bin"))[-1]
    as_user = {}
    datadir = tempfile_72b436.mkdtemp(prefix="pg-")
    if os_c41319.geteuid() == 0:  # postgres refuses to run as root
        pw = pwd_987fea.getpwnam("postgres")
        os_c41319.chown(datadir, pw.pw_uid, pw.pw_gid)
        as_user = {"user": pw.pw_uid, "group": pw.pw_gid, "extra_groups": []}
    pgdata = os_c41319.path.join(datadir, "data")
    env = dict(os_c41319.environ, HOME=datadir)
    try:
        pwd_987fea.getpwuid(os_c41319.geteuid())
    except KeyError:
        # The sandbox runs as the host's uid, which has no passwd entry in the image, and initdb /
        # postgres look their own user up. nss_wrapper (Debian libnss-wrapper, a system_dep) gives
        # these two processes one, without root; nothing else sees it.
        uid, gid = os_c41319.geteuid(), os_c41319.getegid()
        with open(os_c41319.path.join(datadir, "passwd"), "w") as f:
            f.write(f"postgres:x:{uid}:{gid}:postgres:{datadir}:/bin/sh\n")
        with open(os_c41319.path.join(datadir, "group"), "w") as f:
            f.write(f"postgres:x:{gid}:\n")
        env.update(LD_PRELOAD=sorted(glob("/usr/lib/*/libnss_wrapper.so"))[-1],
                   NSS_WRAPPER_PASSWD=os_c41319.path.join(datadir, "passwd"),
                   NSS_WRAPPER_GROUP=os_c41319.path.join(datadir, "group"))
    subprocess_d52643.run([f"{bindir}/initdb", "-D", pgdata, "-U", "postgres", "--auth=trust",
                    "--encoding=UTF8", "--no-locale", "--wal-segsize=1", "--no-sync"],
                   check=True, stdout=subprocess_d52643.DEVNULL, env=env, **as_user)
    p = subprocess_d52643.Popen([f"{bindir}/postgres", "-D", pgdata, "-h", HOST, "-p", str(PG_PORT),
                          "-k", datadir, "-c", "fsync=off", "-c", "synchronous_commit=off",
                          "-c", "full_page_writes=off", "-c", "shared_buffers=16MB",
                          "-c", "max_wal_size=32MB", "-c", "min_wal_size=2MB"],
                         env=env, stdout=subprocess_d52643.DEVNULL, **as_user)
    _procs.append(p)
    _wait_port(PG_PORT, "postgres")
    import psycopg2  # in the app's lockfile (psycopg2-binary)
    for _ in range(50):
        try:
            conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname="postgres")
            break
        except psycopg2.OperationalError:
            time_d39a2c.sleep(0.2)
    conn.autocommit = True
    conn.cursor().execute(f"CREATE DATABASE {DB_NAME}")
    conn.close()
    conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    conn.autocommit = True
    conn.cursor().execute("CREATE EXTENSION IF NOT EXISTS vector")  # compose image ships it enabled-able
    conn.close()


def start_redis():
    p = subprocess_d52643.Popen([shutil_41d2cd.which("redis-server") or "/usr/bin/redis-server",
                          "--bind", HOST, "--port", str(REDIS_PORT), "--save", "",
                          "--appendonly", "no", "--protected-mode", "yes", "--dir", tempfile_72b436.gettempdir()],
                         stdout=subprocess_d52643.DEVNULL)
    _procs.append(p)
    _wait_port(REDIS_PORT, "redis")


def seed():
    # The app's own init step (startup.sh: python -m app.core.database_seed). It swallows its own
    # errors, so check the schema afterwards.
    subprocess_d52643.run([sys_4c85f2.executable, "-m", "app.core.database_seed"], check=True, cwd=HERE)
    import psycopg2
    conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    cur = conn.cursor()
    cur.execute("SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                "('users','batches','documents')")
    n = cur.fetchone()[0]
    conn.close()
    if n != 3:
        sys_4c85f2.exit("app.py: database_seed did not create the schema")


if __name__ == "__main__":
    start_postgres()
    start_redis()
    seed()
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, workers=1, log_level="warning")
