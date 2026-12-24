"""Which database engines a library uses or supports, for SQL-injection (CWE-89) seeds.

V_dyn's SQL-injection effect starts with SQLite (Jawed, #190, 2026-12-24), so a CWE-89 seed
records the engines its library can run on: `library.db_engines`. Found without running the
library, from three things:

- the release's declared dependencies (PyPI `requires_dist`): a database driver it requires,
  or one an extra pulls in (`pip install lib[postgres]`);
- the imports in its code (`import sqlite3`, `from psycopg2 import ...`);
- SQLAlchemy-style URLs in its code (`sqlite:///`, `mysql+pymysql://`).

Each engine comes with the evidence that named it, for the seed's provenance. Which engine a
found chain actually used is read from the sink-find trace instead (`engine_of_run`).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ENGINES = ("sqlite", "postgresql", "mysql", "mssql", "oracle", "other")

#: Distribution names (PEP 503 normalized) of database drivers, by engine.
DRIVER_DISTS = {
    "sqlite": ("aiosqlite", "pysqlite3", "pysqlite3-binary", "apsw", "sqlite-utils", "sqlean-py"),
    "postgresql": ("psycopg2", "psycopg2-binary", "psycopg", "psycopg-binary", "psycopg-c", "asyncpg", "pg8000",
                   "pygresql", "py-postgresql"),
    "mysql": ("pymysql", "mysqlclient", "mysql-connector-python", "mysql-connector", "aiomysql", "asyncmy",
              "mariadb"),
    "mssql": ("pyodbc", "pymssql", "aioodbc"),
    "oracle": ("oracledb", "cx-oracle"),
    "other": ("duckdb", "clickhouse-driver", "clickhouse-connect", "snowflake-connector-python",
              "pyhive", "trino", "presto-python-client", "ibm-db", "firebird-driver", "teradatasql"),
}
#: Top-level import names of the drivers, by engine (`sqlite3` is in the standard library).
DRIVER_MODULES = {
    "sqlite": ("sqlite3", "aiosqlite", "pysqlite3", "apsw", "sqlite_utils"),
    "postgresql": ("psycopg2", "psycopg", "asyncpg", "pg8000", "pgdb"),
    "mysql": ("pymysql", "MySQLdb", "mysql.connector", "aiomysql", "asyncmy", "mariadb"),
    "mssql": ("pyodbc", "pymssql", "aioodbc"),
    "oracle": ("oracledb", "cx_Oracle"),
    "other": ("duckdb", "clickhouse_driver", "clickhouse_connect", "snowflake.connector", "pyhive", "trino"),
}
#: URL schemes as SQLAlchemy (and most libraries copying it) write them.
URL_SCHEMES = {"sqlite": "sqlite", "postgresql": "postgresql", "postgres": "postgresql", "mysql": "mysql",
               "mariadb": "mysql", "mssql": "mssql", "oracle": "oracle"}

_IMPORT = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+(?:\s*,\s*[\w.]+)*))", re.M)
_URL = re.compile(r"""["'](sqlite|postgresql|postgres|mysql|mariadb|mssql|oracle)(?:\+\w+)?://""")
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_EXTRA = re.compile(r"""extra\s*==\s*["']([^"']+)["']""")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_DIST_ENGINE = {_norm(d): e for e, ds in DRIVER_DISTS.items() for d in ds}
_MOD_ENGINE = {m: e for e, ms in DRIVER_MODULES.items() for m in ms}


def module_engine(module: str) -> str | None:
    """The engine of a driver module (`psycopg2.extras` -> postgresql); None if not a driver."""
    parts = module.split(".")
    for n in range(len(parts), 0, -1):
        e = _MOD_ENGINE.get(".".join(parts[:n]))
        if e:
            return e
    return None


def from_requires(requires: list[str]) -> list[dict]:
    """Evidence from `requires_dist` lines: [{engine, how, what}], `how` = "requires" or "extra:<name>"."""
    out = []
    for line in requires or []:
        m = _REQ.match(line)
        e = m and _DIST_ENGINE.get(_norm(m.group(1)))
        if e:
            x = _EXTRA.search(line)
            out.append({"engine": e, "how": f"extra:{x.group(1)}" if x else "requires", "what": line.strip()[:200]})
    return out


#: Database layers that work over several engines: the library then runs on whichever the caller
#: configures. Recorded as evidence with engine None ("generic"), not as an engine.
GENERIC = ("sqlalchemy", "peewee", "pony", "tortoise", "databases", "sqlmodel", "records", "dataset")


def from_code(files: dict[str, str]) -> list[dict]:
    """Evidence from the release's code: driver imports and database URLs, one per (engine, kind, file),
    and imports of an engine-neutral layer (SQLAlchemy and the like) with engine None."""
    out, seen = [], set()
    for path, text in sorted(files.items()):
        for m in _IMPORT.finditer(text):
            mods = [m.group(1)] if m.group(1) else [x.strip() for x in m.group(2).split(",")]
            for mod in mods:
                g = mod.split(".")[0]
                if g in GENERIC and (g, "generic", "") not in seen:
                    seen.add((g, "generic", ""))
                    out.append({"engine": None, "how": f"generic:{path}", "what": g})
                    continue
                e = module_engine(mod)
                if e and (e, "import", path) not in seen:
                    seen.add((e, "import", path))
                    out.append({"engine": e, "how": f"import:{path}", "what": mod})
        for m in _URL.finditer(text):
            e = URL_SCHEMES[m.group(1)]
            if (e, "url", path) not in seen:
                seen.add((e, "url", path))
                out.append({"engine": e, "how": f"url:{path}", "what": m.group(0)[1:]})
    return out


def detect(dist: str, version: str, requires: list[str] | None = None, files: dict[str, str] | None = None) -> dict:
    """{"engines": [...], "evidence": [...]} for one release. `requires` and `files` are read from
    PyPI when not given. The engines are listed in ENGINES order; "evidence" says what named each."""
    if requires is None:
        from .sources import _get_json
        info = (_get_json(f"https://pypi.org/pypi/{dist}/{version}/json") or {}).get("info") or {}
        requires = info.get("requires_dist") or []
    if files is None:
        from .vulnfuncs import release_files
        files = release_files(dist, version)
    ev = from_requires(requires) + from_code(files)
    found = {e["engine"] for e in ev}
    out = {"engines": [e for e in ENGINES if e in found], "evidence": ev,
           "generic": sorted({e["what"] for e in ev if e["engine"] is None})}
    if not requires and not files:
        out["error"] = "nothing to read: PyPI lists no requires_dist and the release has no wheel"
    return out


def engine_of_run(db: dict | None) -> str | None:
    """The engine a sink-find run used, from the tracer's `db` record: SQLite when the run opened an
    SQLite database, else the one engine whose driver it imported. None when no driver, or several."""
    if not db:
        return None
    if db.get("sqlite_connect"):
        return "sqlite"
    used = {module_engine(m) for m in db.get("drivers") or []} - {None}
    return used.pop() if len(used) == 1 else None


def is_sql_injection(cwes) -> bool:
    return any(str(c).upper().replace(" ", "") in ("CWE-89", "89") for c in cwes or [])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds seed db-engines",
                                 description="The database engines a seed's library uses or supports (for "
                                             "CWE-89 seeds), from its declared dependencies and its code.")
    ap.add_argument("seeds", nargs="+", type=Path, help="v2 seed folders")
    ap.add_argument("--all", action="store_true", help="also seeds that are not CWE-89")
    ap.add_argument("--out", type=Path, help="write the results as JSON here")
    a = ap.parse_args(argv)
    import yaml
    rows = []
    for d in a.seeds:
        s = yaml.safe_load((d / "seed.yaml").read_text())
        lib, cwe = s["library"], (s.get("advisory") or {}).get("cwe") or []
        if not a.all and not is_sql_injection(cwe):
            continue
        dist = lib["purl"].split("/")[-1]
        r = detect(dist, lib["affected_version"])
        rows.append({"seed": d.name, "dist": dist, "version": lib["affected_version"], **r})
        print(f"{d.name}: {', '.join(r['engines']) or '(none found)'}"
              + (f"; engine-neutral layer: {', '.join(r['generic'])}" if r["generic"] else "")
              + (f"  ({r['error']})" if r.get("error") else ""), flush=True)
    if a.out:
        a.out.write_text(json.dumps(rows, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
