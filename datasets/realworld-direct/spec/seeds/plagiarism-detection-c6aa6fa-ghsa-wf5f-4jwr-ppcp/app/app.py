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

os.chdir(HERE)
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
    for p in reversed(_procs):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()


atexit.register(_cleanup)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))


def _wait_port(port, what, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection((HOST, port), 1).close()
            return
        except OSError:
            time.sleep(0.2)
    sys.exit(f"app.py: {what} did not come up on {HOST}:{port}")


def start_postgres():
    bindir = sorted(glob("/usr/lib/postgresql/*/bin"))[-1]
    as_user = {}
    datadir = tempfile.mkdtemp(prefix="pg-")
    if os.geteuid() == 0:
        pw = pwd.getpwnam("postgres")
        os.chown(datadir, pw.pw_uid, pw.pw_gid)
        as_user = {"user": pw.pw_uid, "group": pw.pw_gid, "extra_groups": []}
    pgdata = os.path.join(datadir, "data")
    env = dict(os.environ, HOME=datadir)
    try:
        pwd.getpwuid(os.geteuid())
    except KeyError:
        uid, gid = os.geteuid(), os.getegid()
        with open(os.path.join(datadir, "passwd"), "w") as f:
            f.write(f"postgres:x:{uid}:{gid}:postgres:{datadir}:/bin/sh\n")
        with open(os.path.join(datadir, "group"), "w") as f:
            f.write(f"postgres:x:{gid}:\n")
        env.update(LD_PRELOAD=sorted(glob("/usr/lib/*/libnss_wrapper.so"))[-1],
                   NSS_WRAPPER_PASSWD=os.path.join(datadir, "passwd"),
                   NSS_WRAPPER_GROUP=os.path.join(datadir, "group"))
    subprocess.run([f"{bindir}/initdb", "-D", pgdata, "-U", "postgres", "--auth=trust",
                    "--encoding=UTF8", "--no-locale", "--wal-segsize=1", "--no-sync"],
                   check=True, stdout=subprocess.DEVNULL, env=env, **as_user)
    p = subprocess.Popen([f"{bindir}/postgres", "-D", pgdata, "-h", HOST, "-p", str(PG_PORT),
                          "-k", datadir, "-c", "fsync=off", "-c", "synchronous_commit=off",
                          "-c", "full_page_writes=off", "-c", "shared_buffers=16MB",
                          "-c", "max_wal_size=32MB", "-c", "min_wal_size=2MB"],
                         env=env, stdout=subprocess.DEVNULL, **as_user)
    _procs.append(p)
    _wait_port(PG_PORT, "postgres")
    import psycopg2
    for _ in range(50):
        try:
            conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname="postgres")
            break
        except psycopg2.OperationalError:
            time.sleep(0.2)
    conn.autocommit = True
    conn.cursor().execute(f"CREATE DATABASE {DB_NAME}")
    conn.close()
    conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    conn.autocommit = True
    conn.cursor().execute("CREATE EXTENSION IF NOT EXISTS vector")
    conn.close()


def start_redis():
    p = subprocess.Popen([shutil.which("redis-server") or "/usr/bin/redis-server",
                          "--bind", HOST, "--port", str(REDIS_PORT), "--save", "",
                          "--appendonly", "no", "--protected-mode", "yes", "--dir", tempfile.gettempdir()],
                         stdout=subprocess.DEVNULL)
    _procs.append(p)
    _wait_port(REDIS_PORT, "redis")


def seed():
    subprocess.run([sys.executable, "-m", "app.core.database_seed"], check=True, cwd=HERE)
    import psycopg2
    conn = psycopg2.connect(host=HOST, port=PG_PORT, user="postgres", dbname=DB_NAME)
    cur = conn.cursor()
    cur.execute("SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                "('users','batches','documents')")
    n = cur.fetchone()[0]
    conn.close()
    if n != 3:
        sys.exit("app.py: database_seed did not create the schema")


if __name__ == "__main__":
    start_postgres()
    start_redis()
    seed()
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, workers=1, log_level="warning")
