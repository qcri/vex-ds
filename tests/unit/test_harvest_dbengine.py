"""Which database engines a CWE-89 seed's library uses or supports (#190, 2026-12-24)."""
import json
import subprocess
import sys

from vexds.harvest import dbengine as DB
from vexds.harvest import sinkrun as SR


def test_engines_from_requires_dist_say_whether_an_extra_pulls_the_driver_in():
    ev = DB.from_requires(["SQLAlchemy>=2", "psycopg2-binary>=2.9; extra == 'postgres'", "PyMySQL",
                           "requests", "mysqlclient ; extra == \"mysql\""])
    assert [(e["engine"], e["how"]) for e in ev] == [("postgresql", "extra:postgres"), ("mysql", "requires"),
                                                     ("mysql", "extra:mysql")]


def test_engines_from_the_code_imports_and_database_urls():
    files = {"lib/db.py": "import os, sqlite3\nfrom psycopg2.extras import RealDictCursor\n",
             "lib/cfg.py": 'URL = "mysql+pymysql://u@h/db"\nOTHER = "sqlite:///x.db"\n# postgresql:// in a comment\n',
             "lib/none.py": "import json\n"}
    ev = DB.from_code(files)
    assert {(e["engine"], e["how"]) for e in ev} == {
        ("sqlite", "import:lib/db.py"), ("postgresql", "import:lib/db.py"),
        ("mysql", "url:lib/cfg.py"), ("sqlite", "url:lib/cfg.py")}


def test_detect_lists_each_engine_once_in_a_fixed_order():
    r = DB.detect("lib", "1.0", requires=["pymysql"], files={"a.py": "import sqlite3\nimport sqlite3\n"})
    assert r["engines"] == ["sqlite", "mysql"] and len(r["evidence"]) == 2
    assert DB.detect("lib", "1.0", requires=[], files={"a.py": "x = 1\n"})["engines"] == []


def test_an_engine_neutral_layer_is_evidence_not_an_engine_and_an_unreadable_release_says_so():
    r = DB.detect("lib", "1.0", requires=["SQLAlchemy>=1.4"], files={"a.py": "from sqlalchemy import text\n"})
    assert r["engines"] == [] and r["generic"] == ["sqlalchemy"] and "error" not in r
    assert "no wheel" in DB.detect("lib", "1.0", requires=[], files={})["error"]


def test_only_sql_injection_seeds_get_engines():
    assert DB.is_sql_injection(["CWE-89"]) and DB.is_sql_injection(["CWE-20", "CWE-89"])
    assert not DB.is_sql_injection(["CWE-22"]) and not DB.is_sql_injection([])


def test_the_engine_a_run_used():
    assert DB.engine_of_run({"sqlite_connect": ["$W/app.db"], "drivers": ["sqlite3", "pymysql"]}) == "sqlite"
    assert DB.engine_of_run({"sqlite_connect": [], "drivers": ["psycopg2"]}) == "postgresql"
    assert DB.engine_of_run({"sqlite_connect": [], "drivers": ["psycopg2", "pymysql"]}) is None   # unclear
    assert DB.engine_of_run({}) is None and DB.engine_of_run(None) is None


def test_the_tracer_records_the_sqlite_databases_a_run_opened(tmp_path):
    site, work = tmp_path / "site", tmp_path / "work"
    (site / "demo").mkdir(parents=True)
    work.mkdir()
    (site / "demo" / "__init__.py").write_text(
        "import sqlite3\ndef find(db, name):\n    c = sqlite3.connect(db)\n"
        "    return c.execute(\"SELECT 1 WHERE 'x' = '\" + name + \"'\").fetchall()\n")
    (tmp_path / "t.py").write_text(SR.TRACER)
    (tmp_path / "d.py").write_text("import os, sys, demo\ndemo.find(os.path.join(sys.argv[1], 'app.db'), \"x' OR '1'='1\")\n")
    out = tmp_path / "out.json"
    subprocess.run([sys.executable, str(tmp_path / "t.py"), str(out), "demo", str(tmp_path / "d.py"), str(work), ""],
                   check=True, cwd=work, env={"PYTHONPATH": str(site), "VEXDS_TRACER_SITE": str(site),
                                              "PATH": "/usr/bin:/bin"})
    db = json.loads(out.read_text())["db"]
    assert [p.endswith("app.db") for p in db["sqlite_connect"]] == [True] and "sqlite3" in db["drivers"]
    assert DB.engine_of_run(db) == "sqlite"
