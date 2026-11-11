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
import atexit as atexit_077169
import os as os_beb043
import pwd as pwd_ddf5c7
import shutil as shutil_353b60
import signal as signal_263936
import socket as socket_2eb565
import subprocess as subprocess_c7e077
import sys as sys_f7f94a
import tempfile as tempfile_10f153
import time as time_bf9c1c
from glob import glob

HERE = os_beb043.path.dirname(os_beb043.path.abspath(__file__))
HOST, PORT = "127.0.0.1", 8000
PG_PORT, REDIS_PORT = 5432, 6379
DB_NAME = "plagiarism_db"

os_beb043.chdir(HERE)  # StorageService writes to the relative dir "uploads"
os_beb043.environ.update({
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
    os_beb043.environ.pop(k, None)

_procs = []


def _cleanup():
    for p in reversed(_procs):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(10)
            except subprocess_c7e077.TimeoutExpired:
                p.kill()


atexit_077169.register(_cleanup)
signal_263936.signal_263936(signal_263936.SIGTERM, lambda *_: sys_f7f94a.exit(0))


def _wait_port(port, what, timeout=60):
    end = time_bf9c1c.time_bf9c1c() + timeout
    while time_bf9c1c.time_bf9c1c() < end:
        try:
            socket_2eb565.create_connection((HOST, port), 1).close()
            return
        except OSError:
            time_bf9c1c.sleep(0.2)
    sys_f7f94a.exit(f"app.py: {what} did not come up on {HOST}:{port}")


def start_postgres():
    bindir = sorted(glob("/usr/lib/postgresql/*/bin"))[-1]
    as_user = {}
    datadir = tempfile_10f153.mkdtemp(prefix="pg-")
    if os_beb043.geteuid() == 0:  # postgres refuses to run as root
        pw = pwd_ddf5c7.getpwnam("postgres")
        os_beb043.chown(datadir, pw.pw_uid, pw.pw_gid)
        as_user = {"user": pw.pw_uid, "group": pw.pw_gid, "extra_groups": []}
    pgdata = os_beb043.path.join(datadir, "data")
    env = dict(os_beb043.environ, HOME=datadir)
    try:
        pwd_ddf5c7.getpwuid(os_beb043.geteuid())
    except KeyError:
        # The sandbox runs as the host's uid, which has no passwd entry in the image, and initdb /
        # postgres look their own user up. nss_wrapper (Debian libnss-wrapper, a system_dep) gives
        # these two processes one, without root; nothing else sees it.
        uid, gid = os_beb043.geteuid(), os_beb043.getegid()
        with open(os_beb043.path.join(datadir, "passwd"), "w") as f:
            f.write(f"postgres:x:{uid}:{gid}:postgres:{datadir}:/bin/sh\n")
        with open(os_beb043.path.join(datadir, "group"), "w") as f:
            f.write(f"postgres:x:{gid}:\n")
        env.update(LD_PRELOAD=sorted(glob("/usr/lib/*/libnss_wrapper.so"))[-1],
                   NSS_WRAPPER_PASSWD=os_beb043.path.join(datadir, "passwd"),
                   NSS_WRAPPER_GROUP=os_beb043.path.join(datadir, "group"))
    subprocess_c7e077.run([f"{bindir}/initdb", "-D", pgdata, "-U", "postgres", "--auth=trust",
                    "--encoding=UTF8", "--no-locale", "--wal-segsize=1", "--no-sync"],
                   check=True, stdout=subprocess_c7e077.DEVNULL, env=env, **as_user)
    p = subprocess_c7e077.Popen([f"{bindir}/postgres", "-D", pgdata, "-h", HOST, "-p", str(PG_PORT),
                          "-k", datadir, "-c", "fsync=off", "-c", "synchronous_commit=off",
                          "-c", "full_page_writes=off", "-c", "shared_buffers=16MB",
                          "-c", "max_wal_size=32MB", "-c", "min_wal_size=2MB"],
                         env=env, stdout=subprocess_c7e077.DEVNULL, **as_user)
    _procs.append(p)
    _wait_port(PG_PORT, "postgres")
    import psycopg2  # in the app's lockfile (psycopg2-binary)
    for _ in range(50):
        try:
            conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname="postgres")
            break
        except psycopg2.OperationalError:
            time_bf9c1c.sleep(0.2)
    conn.autocommit = True
    conn.cursor().execute(f"CREATE DATABASE {DB_NAME}")
    conn.close()
    conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    conn.autocommit = True
    conn.cursor().execute("CREATE EXTENSION IF NOT EXISTS vector")  # compose image ships it enabled-able
    conn.close()


def start_redis():
    p = subprocess_c7e077.Popen([shutil_353b60.which("redis-server") or "/usr/bin/redis-server",
                          "--bind", HOST, "--port", str(REDIS_PORT), "--save", "",
                          "--appendonly", "no", "--protected-mode", "yes", "--dir", tempfile_10f153.gettempdir()],
                         stdout=subprocess_c7e077.DEVNULL)
    _procs.append(p)
    _wait_port(REDIS_PORT, "redis")


def seed():
    # The app's own init step (startup.sh: python -m app.core.database_seed). It swallows its own
    # errors, so check the schema afterwards.
    subprocess_c7e077.run([sys_f7f94a.executable, "-m", "app.core.database_seed"], check=True, cwd=HERE)
    import psycopg2
    conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    cur = conn.cursor()
    cur.execute("SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                "('users','batches','documents')")
    n = cur.fetchone()[0]
    conn.close()
    if n != 3:
        sys_f7f94a.exit("app.py: database_seed did not create the schema")


if __name__ == "__main__":
    start_postgres()
    start_redis()
    seed()
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, workers=1, log_level="warning")
