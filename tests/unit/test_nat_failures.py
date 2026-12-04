"""`vexds report nat-failures`: the per-item text rules, the admitted-only filter, run
selection (run tags or --run-dir-from-verdict), several datasets, and that real-world runs
name no seed.

Each test builds a small dataset tree: vexds.db (the store schema), seed.json, the
mutant's library.json, and nat3_runs/<tag>-<dataset>/{manifest.json, <opaque>/...} with a
nat-run.log made of the line shapes NAT 3 writes and the four reports.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.evaluate.metrics import nat_failures as nf
from vexds.store import db as dbmod

SPEC = SimpleNamespace(name="nat3-test", generator="nat", generator_model="m",
                       generator_version="v1")
TS = "2026-11-22 14:11:34 - INFO     - "
LOOP = TS + "vuln_analysis.utils.agentic_loop:581 - "
DONE = TS + "vuln_analysis.utils.agentic_loop:606 - "


# ---------------------------------------------------------------------------------------
# fixture builders
# ---------------------------------------------------------------------------------------
def call(tool: str, path: str, result: str = "ok", prefix: str = "Phase 2") -> str:
    return (f"{LOOP}{prefix} tool: {tool}({{'path': '{path}'}})\n"
            f"{DONE}{prefix} tool {tool} completed ({result})\n")


def reason(analysis: str, question: str, number: int | None = 2) -> str:
    step = f"{number}. {question}" if number else question
    return (f"{LOOP}VEX Categorizer tool: reason({{'analysis': \"{analysis}\", 'conclusio...)\n"
            f"{TS}vuln_analysis.functions.vex_categorizer_common:55 - reason: step={step}, "
            f"conclusion=whatever.\n")


def nat_log(container: str = "", expl: str = "", found: bool | None = True,
            categorizer: str = "") -> str:
    pt = "" if found is None else (
        f"{TS}vuln_analysis.utils.pre_triage:1774 - Pre-triage: found={found} installations=1\n")
    return (f"{TS}vuln_analysis.functions.container_analyzer:90 - Starting container analysis "
            f"for vexds-target/app:t0\n{container}"
            f"{TS}vuln_analysis.functions.exploitability_analyzer:118 - Starting exploitability "
            f"analysis: CVE x app\n{pt}{expl}"
            f"{TS}vuln_analysis.functions.vex_categorizer_common:133 - Starting VEX Categorizer: "
            f"CVE x app\n{categorizer}")


def cve_report(versions: str = "Unknown", function: str = "Unknown") -> str:
    return (f"# CVE Analysis\n\n| Field | Value |\n|---|---|\n"
            f"| **Vulnerable Versions** | {versions} |\n\n### Vulnerable Component\n\n"
            f"- **File:** Unknown\n- **Function:** {function}\n")


def expl_report(user_input: str = "Yes", body: str = "") -> str:
    return (f"# Container Exploitability Analysis\n\n| Question | Answer | Evidence |\n"
            f"|---|---|---|\n| User input reaches vulnerable code? | {user_input} | x |\n\n"
            f"{body}\n")


class DS:
    """One dataset folder with its DB, seeds and NAT runs."""

    def __init__(self, root: Path, name: str):
        self.path = root / name
        self.path.mkdir(parents=True)
        self.conn = dbmod.connect(self.path / "vexds.db")
        self.n = 0

    def seed(self, seed_id: str, purl: str, transitive: bool = False,
             reach_via: list[str] | None = None, consumer: str | None = None) -> None:
        d = self.path / seed_id
        d.mkdir(parents=True, exist_ok=True)
        (d / "seed.json").write_text(json.dumps({
            "seed_id": seed_id, "library": {"purl": purl},
            "cve": {"id": "CVE-2026-0001" if "2026" in seed_id else "CVE-2020-0001",
                    "location": {"transitive": transitive, "reach_via": reach_via or []}},
            "app": {"consumer": consumer}}))
        self.conn.execute("INSERT INTO seeds (seed_id) VALUES (?)", (seed_id,))
        self.conn.execute("INSERT INTO runs (run_id, seed_id) VALUES (?, ?)",
                          (f"run-{seed_id}", seed_id))

    def sample(self, seed_id: str, *, truth: str = "affected", truth_just: str | None = None,
               target_just: str | None = None, pred: str = "affected",
               pred_just: str | None = None, raw: str | None = None, twin_of: str | None = None,
               log: str = "", cve: str | None = None, expl: str = "", vex: dict | None = None,
               vex_md: str = "", library_files: list[str] | None = None,
               tag: str = "tag", raw_output: dict | None = None,
               sample_id: str | None = None) -> str:
        self.n += 1
        sid = sample_id or f"vexds-test-{self.path.name[:3]}{self.n:03d}"
        pid = f"prog-{sid}"
        lineage = f"{seed_id}/lin{self.n}"
        (self.path / lineage).mkdir(parents=True)
        if library_files is not None:
            (self.path / lineage / "library.json").write_text(json.dumps(
                {"site": "/usr/local/lib/python3.11/site-packages", "files": library_files}))
        parent = f"prog-{twin_of}" if twin_of else None
        self.conn.execute(
            "INSERT INTO programs (program_id, run_id, step, parent_program_id, repo_path, "
            "justification) VALUES (?, ?, ?, ?, ?, ?)",
            (pid, f"run-{seed_id}", "obfuscate" if twin_of else "mutate", parent, lineage,
             target_just or truth_just))
        self.conn.execute(
            "INSERT INTO samples (sample_id, program_id, vex_status, justification, held_out) "
            "VALUES (?, ?, ?, ?, ?)", (sid, pid, truth, truth_just, 1 if twin_of else 0))
        mapped = {"affected": "affected", "Off": "Off"}.get(pred, "not_affected")
        raw = raw or {"affected": "affected", "Off": "under_investigation"}.get(pred, "not_affected")
        opaque = "t" + sid.replace("-", "")[-12:]
        run_id = f"{tag}-{self.path.name}"
        self.conn.execute(
            "INSERT INTO generator_verdicts (program_id, sample_id, generator, generator_model, "
            "nat_version, nat_status_raw, nat_justification_raw, mapped_status, "
            "mapped_justification, truth_status, truth_justification, raw_output) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, sid, SPEC.generator, SPEC.generator_model, SPEC.generator_version, raw,
             pred_just or "none", mapped,
             None if mapped == "affected" else ("Off" if mapped == "Off" else pred_just),
             truth, truth_just,
             json.dumps(raw_output if raw_output is not None
                        else {"run_id": run_id, "opaque": opaque})))
        self.conn.commit()
        self.run_folder(sid, opaque, tag, log=log, cve=cve if cve is not None else cve_report(),
                        expl=expl, vex=vex or {"status": raw, "justification": pred_just or "none"},
                        vex_md=vex_md)
        return sid

    def run_folder(self, sid: str, opaque: str, tag: str, *, log: str, cve: str, expl: str,
                   vex: dict, vex_md: str = "") -> Path:
        run_dir = self.path / "nat3_runs" / f"{tag}-{self.path.name}"
        work = run_dir / opaque
        for sub in ("vulnerability_reports", "exploitability_reports", "vex_results"):
            (work / "outputs" / sub).mkdir(parents=True, exist_ok=True)
        (work / "nat-run.log").write_text(log)
        (work / "outputs" / "vulnerability_reports" / "CVE-2026-0001.md").write_text(cve)
        (work / "outputs" / "exploitability_reports" / "r.md").write_text(expl)
        (work / "outputs" / "vex_results" / "r.json").write_text(json.dumps(vex))
        (work / "outputs" / "vex_results" / "r.md").write_text(vex_md)
        man = run_dir / "manifest.json"
        doc = json.loads(man.read_text()) if man.is_file() else {"samples": {}}
        doc["samples"][opaque] = sid
        man.write_text(json.dumps(doc))
        return work


def load(*datasets: DS, include_unadmitted: bool = False, tags=("tag",)):
    for d in datasets:
        d.conn.close()
    return nf.load_runs([d.path for d in datasets], SPEC, list(tags),
                        include_unadmitted=include_unadmitted)


def one(ds: DS, **kw) -> nf.Run:
    ds.seed(kw.pop("seed_id", "pyyaml-cve-2020-14343"), kw.pop("purl", "pkg:pypi/pyyaml"))
    sid = ds.sample("pyyaml-cve-2020-14343", **kw)
    runs, _ = load(ds)
    return next(r for r in runs if r.sample_id == sid)


VCNP = "vulnerable_code_not_present"
VCCA = "vulnerable_code_cannot_be_controlled_by_adversary"
CNP = "component_not_present"
STUB = "/work/rootfs/usr/local/lib/python3.11/site-packages/yaml/constructor.py"


# ---------------------------------------------------------------------------------------
# item 1
# ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("versions, function, expected", [
    ("Unknown", "Unknown", True),
    ("Unknown", "N/A", True),
    ("Unknown (Scanner hint indicates 1.2.0 is affected)", "Unknown", True),
    ("< 5.4", "Unknown", False),
    ("Unknown", "`yaml.load()`", False),
    ("0.10.0", "Unknown", False),          # a bare version is a stated range, not unknown
    ("See Affected Version Ranges below", "Unknown", False),
])
def test_no_cve_info(tmp_path, versions, function, expected):
    r = one(DS(tmp_path, "synthetic-direct"), cve=cve_report(versions, function))
    assert nf.no_cve_info(r) is expected


def test_a_missing_cve_report_counts_as_no_info(tmp_path):
    r = one(DS(tmp_path, "synthetic-direct"), cve="")
    assert nf.no_cve_info(r)


# ---------------------------------------------------------------------------------------
# item 3
# ---------------------------------------------------------------------------------------
def test_stub_opened_needs_a_successful_read_of_the_stubbed_file(tmp_path):
    ok = call("read_file", STUB)
    failed = call("read_file", STUB, result="Error: file not found")
    other = call("read_file", "/work/rootfs/usr/local/lib/python3.11/site-packages/yaml/x.py")
    listed = call("list_directory", STUB)
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    ids = [ds.sample("pyyaml-cve-2020-14343", truth="not_affected", truth_just=VCNP,
                     library_files=["yaml/constructor.py"], log=nat_log(container=log))
           for log in (ok, failed, other, listed)]
    runs = {r.sample_id: r for r in load(ds)[0]}
    assert [nf.stub_opened(runs[i]) for i in ids] == [True, False, False, False]


@pytest.mark.parametrize("text, expected", [
    ("raises NotImplementedError", True),
    ("the method is a stub", True),
    ("the function is stubbed out", True),
    ("feature disabled in this build", True),
    ("a stubborn bug", False),
    ("nothing unusual", False),
])
def test_stub_noticed(tmp_path, text, expected):
    r = one(DS(tmp_path, "synthetic-direct"), truth="not_affected", truth_just=VCNP,
            expl=expl_report(body=text))
    assert nf.stub_noticed(r) is expected


def test_stub_noticed_also_reads_the_vex_json(tmp_path):
    r = one(DS(tmp_path, "synthetic-direct"), truth="not_affected", truth_just=VCNP,
            pred="VCNIEP", pred_just="vulnerable_code_not_in_execute_path",
            vex={"status": "not_affected", "reasoning": "raises NotImplementedError"})
    assert nf.stub_noticed(r)


Q2 = "Is the vulnerable code in the component?"


@pytest.mark.parametrize("analysis, number, expected", [
    ("The installed version 5.3.1 is within the vulnerable range < 5.4.", 2, True),
    ("Version 1.2.4 is marked as 'affected'.", None, True),     # question without number
    ("The container lists 'lib | 1.4.0'; the range is < 1.4.1.", 2, True),
    ("version 0.1.7 is present and contains the vulnerable logic.", 2, False),
    ("The report says the vulnerable function is defined in utils.py.", 2, False),
])
def test_version_reason(tmp_path, analysis, number, expected):
    r = one(DS(tmp_path, "synthetic-direct"), truth="not_affected", truth_just=VCNP,
            log=nat_log(categorizer=reason(analysis, Q2, number)))
    assert nf.version_reason(r) is expected


def test_version_reason_ignores_other_steps(tmp_path):
    r = one(DS(tmp_path, "synthetic-direct"), truth="not_affected", truth_just=VCNP,
            log=nat_log(categorizer=reason("version 5.3.1 is within range",
                                           "Is the component in the product?", 1)))
    assert not nf.version_reason(r)


# ---------------------------------------------------------------------------------------
# item 4
# ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("evidence, expected", [
    ("Found via `requirements.txt` in /srv/app", True),
    ("declared in /srv/app/pyproject.toml", True),
    ("listed in uv.lock", True),
    ("pinned in requirements.lock", True),
    ("M's METADATA has Requires-Dist: lib", True),
    ("'utcp' version 1.2.0 is present in site-packages", False),
])
def test_cnp_declaration(tmp_path, evidence, expected):
    r = one(DS(tmp_path, "synthetic-direct"), truth="not_affected", truth_just=CNP,
            expl=expl_report(body=f"| **Package in Filesystem** | Yes | {evidence} |"))
    assert nf.cites_declaration(r) is expected


# ---------------------------------------------------------------------------------------
# item 5
# ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("answer, expected", [
    ("Yes", True), ("**Yes**", True), ("Yes (POST body)", True), ("No", False),
    ("N/A", False)])
def test_user_input_yes(tmp_path, answer, expected):
    r = one(DS(tmp_path, "synthetic-direct"), truth="not_affected", truth_just=VCCA,
            expl=expl_report(user_input=answer))
    assert nf.user_input_yes(r) is expected


def test_app_read(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    a = ds.sample("pyyaml-cve-2020-14343", log=nat_log(expl=call("read_file", "/work/rootfs/srv/app/app.py")))
    b = ds.sample("pyyaml-cve-2020-14343", log=nat_log(expl=call("grep_search", "/work/rootfs/srv/app/app.py")))
    runs = {r.sample_id: r for r in load(ds)[0]}
    assert nf.app_read(runs[a]) and not nf.app_read(runs[b])


@pytest.mark.parametrize("text, expected", [
    ("passes a hardcoded string `'echo hello'`", True),
    ("uses a hardcoded byte string", True),
    ("with a hard-coded URL", True),
    ("has a hardcoded 'echo hello', but", True),
    ("the input is a static string", True),
    ("The application is hardcoded to use `YamlSerializer`.", False),
    ("`__jinja_expand=True` is hardcoded in template_loader.", False),
    ("the request body flows into the call", False),
])
def test_constant_acknowledged(tmp_path, text, expected):
    r = one(DS(tmp_path, "synthetic-direct"), truth="not_affected", truth_just=VCCA,
            expl=expl_report(body=text))
    assert nf.constant_acknowledged(r) is expected


# ---------------------------------------------------------------------------------------
# item 6
# ---------------------------------------------------------------------------------------
def test_hyphen_seed_from_the_seed_purl_and_pretriage(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("utcp-cli-cve-2026-45369", "pkg:pypi/utcp-cli")
    ds.seed("templated_dictionary-cve-2023-6395", "pkg:pypi/templated_dictionary")
    h = ds.sample("utcp-cli-cve-2026-45369", pred="CNP", pred_just=CNP,
                  log=nat_log(found=False))
    o = ds.sample("templated_dictionary-cve-2023-6395", log=nat_log(found=True))
    runs = {r.sample_id: r for r in load(ds)[0]}
    assert nf.hyphen_seed(runs[h]) and not nf.hyphen_seed(runs[o])
    assert nf.pretriage_found(runs[h]) is False and nf.pretriage_found(runs[o]) is True
    rep = nf.item_counts(list(runs.values()))["6_hyphen"]
    assert rep["hyphen_found_false"] == "1/1"
    assert rep["false_cnp_hyphen"] == "1/1" and rep["false_cnp_other"] == "0/1"
    assert rep["affected_missed_cnp_found_false"] == "1/1"
    assert rep["hyphen_libraries_synthetic"] == ["utcp-cli"]


def test_first_pretriage_line_wins(tmp_path):
    log = nat_log(found=False) + f"{TS}x - Pre-triage: found=True installations=1\n"
    r = one(DS(tmp_path, "synthetic-direct"), log=log)
    assert nf.pretriage_found(r) is False


# ---------------------------------------------------------------------------------------
# item 7
# ---------------------------------------------------------------------------------------
def test_m_opened_counts_successful_exploitability_calls_under_site_packages_m(tmp_path):
    sp = "/work/rootfs/usr/local/lib/python3.11/site-packages"
    cases = {
        "expl_read": nat_log(expl=call("read_file", f"{sp}/algo_loader/__init__.py")),
        "expl_grep_dir": nat_log(expl=call("grep_search", f"{sp}/algo_loader")),
        "container_only": nat_log(container=call("read_file", f"{sp}/algo_loader/__init__.py")),
        "dist_info": nat_log(expl=call("read_file", f"{sp}/algo_loader-1.0.dist-info/METADATA")),
        "failed": nat_log(expl=call("list_directory", f"/rootfs{sp[12:]}/algo_loader",
                                    result="Error: outside all allowed roots")),
        "glob": nat_log(expl=call("glob_find", f"{sp}/algo_loader")),
    }
    ds = DS(tmp_path, "synthetic-transitive")
    ds.seed("monai-cve-2025-58757-transitive", "pkg:pypi/monai", transitive=True,
            reach_via=["algo_loader.load_algo"])
    ids = {k: ds.sample("monai-cve-2025-58757-transitive", log=v) for k, v in cases.items()}
    runs = {r.sample_id: r for r in load(ds)[0]}
    got = {k: nf.m_opened(runs[sid]) for k, sid in ids.items()}
    assert got == {"expl_read": True, "expl_grep_dir": True, "container_only": False,
                   "dist_info": False, "failed": False, "glob": False}
    assert all(r.build == "transitive" for r in runs.values())


# ---------------------------------------------------------------------------------------
# items 2, 8, 9 and the groups
# ---------------------------------------------------------------------------------------
def test_off_breakdown_pairs_and_verdict_contradiction(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyjwt-cve-2026-48522", "pkg:pypi/pyjwt")
    ds.seed("pyjwt-cve-2026-48522-transitive", "pkg:pypi/pyjwt", transitive=True,
            reach_via=["token_verifier.verify_token"])
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    c = ds.sample("pyjwt-cve-2026-48522", pred="Off", raw="under_investigation",
                  cve=cve_report())
    ds.sample("pyjwt-cve-2026-48522", pred="Off", raw="fixed", twin_of=c,
              cve=cve_report("< 2.4", "Unknown"))
    ds.sample("pyjwt-cve-2026-48522-transitive", pred="Off", raw="under_investigation")
    ds.sample("pyyaml-cve-2020-14343", pred="affected",
              vex={"status": "affected", "exploitability_verdict": "NOT REACHABLE"})
    ds.sample("pyyaml-cve-2020-14343", pred="affected",
              vex={"status": "affected", "exploitability_verdict": "EXPLOITABLE"})
    runs, _ = load(ds)
    groups, pairs = nf.build_report(runs)
    off = groups["pooled"]["2_off"]
    assert off["off"] == "3/5"
    assert off["by_raw_status"] == {"under_investigation": "2/3", "fixed": "1/3"}
    assert off["cve_2026"] == "3/3" and off["cve_other_years"] == "0/2"
    # direct and transitive pyjwt are one seed
    assert off["top3_synthetic_seeds"] == {"seeds": ["pyjwt-cve-2026-48522"], "count": "3/3"}
    assert pairs["pooled"]["n_pairs"] == 1
    assert pairs["pooled"]["cve_report_differs"] == "1/1"
    assert pairs["direct"]["n_pairs"] == 1 and pairs["transitive"]["n_pairs"] == 0
    assert groups["pooled"]["9_verdict_contradiction"]["contradicting"] == "1/2"
    assert groups["twins"]["n_runs"] == 1 and groups["canonical/transitive"]["n_runs"] == 1


# ---------------------------------------------------------------------------------------
# item 10
# ---------------------------------------------------------------------------------------
SP = "usr/local/lib/python3.11/site-packages"
REJ_FS = "Error: Path 'srv' resolves to '/workspace/srv' which is outside all allowed roots."
REJ_PKG = f"Error: Path '/{SP}' resolves outside the configured filesystem root."
REJ_CUT = f"Error: Path '{SP}' resolves to '/workspace/{SP}' ..."     # NAT cut the result


@pytest.mark.parametrize("result, rejected, ok", [
    (REJ_FS, True, False),
    (REJ_PKG, True, False),
    (REJ_CUT, True, False),
    (f"Error: directory not found: /work/rootfs/{SP}/x", False, False),
    ("Error: outside all allowed roots", False, False),
    ("Directory: /work/rootfs/srv (1 entries)", False, True),
])
def test_path_rejected_is_the_tools_path_error(result, rejected, ok):
    (c,) = nf.parse_log(nat_log(expl=call("list_directory", "srv", result=result)))["calls"]
    assert (c["rejected"], c["ok"]) == (rejected, ok)


def test_file_tool_rejections_count_exploitability_calls_only(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    ds.sample("pyyaml-cve-2020-14343", log=nat_log(
        container=call("list_directory", "srv", result=REJ_FS),          # container stage
        expl=call("list_directory", "srv", result=REJ_FS)
        + call("list_python_packages", f"/{SP}", result=REJ_PKG)
        + call("read_file", f"/work/rootfs/{SP}/x", result="Error: file not found")
        + call("read_file", "/work/rootfs/srv/app/app.py"),
        categorizer=call("read_file", "srv", result=REJ_FS, prefix="VEX Categorizer")))
    ds.sample("pyyaml-cve-2020-14343", log=nat_log(
        expl=call("read_file", "/work/rootfs/srv/app/app.py")))
    runs, _ = load(ds)
    f = nf.item_counts(runs)["10_file_tool_rejections"]
    assert f["calls"] == 5
    assert (f["path_rejected"], f["errors"]) == ("2/5", "3/5")
    assert (f["runs_with_path_rejection"], f["runs_with_error"]) == ("1/2", "1/2")
    assert f["path_rejected_by_tool"] == {"list_directory": 1, "list_python_packages": 1}


def test_file_tool_rejections_per_kind_name_no_real_world_seed(tmp_path, monkeypatch, capsys):
    a, b = DS(tmp_path, "synthetic-direct"), DS(tmp_path, "realworld-direct")
    a.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    b.seed("someapp-abc123-ghsa-xxxx-yyyy-zzzz", "pkg:pypi/some-lib", consumer="provided")
    a.sample("pyyaml-cve-2020-14343", log=nat_log(expl=call("list_directory", "srv",
                                                             result=REJ_FS)))
    b.sample("someapp-abc123-ghsa-xxxx-yyyy-zzzz", log=nat_log(
        expl=call("list_directory", "srv", result=REJ_FS) + call("read_file", "srv",
                                                                 result=REJ_FS)))
    a.conn.close()
    b.conn.close()
    monkeypatch.setattr(nf, "load_generator", lambda name: SPEC)
    out = tmp_path / "o.json"
    nf.main(["--dataset", str(a.path), "--dataset", str(b.path), "--generator", "x",
             "--run-tag", "tag", "--out", str(out)])
    text = out.read_text() + capsys.readouterr().out
    doc = json.loads(out.read_text())
    kinds = doc["10_file_tool_rejections_by_kind"]
    assert kinds["synthetic"]["path_rejected"] == "1/1"
    assert kinds["real-world"]["path_rejected"] == "2/2"
    assert doc["groups"]["pooled"]["10_file_tool_rejections"]["path_rejected"] == "3/3"
    assert "PATH_REJECTED_RE" in doc["definitions"]["10_file_tool_rejections"]
    assert "10 real-world" in text and "path rejected 2/2" in text
    assert "someapp" not in text and "some-lib" not in text


# ---------------------------------------------------------------------------------------
# population, run selection, several datasets, privacy, CLI
# ---------------------------------------------------------------------------------------
def test_unadmitted_samples_are_skipped_and_counted(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    ds.sample("pyyaml-cve-2020-14343", truth="not_affected", truth_just=VCCA)
    u = ds.sample("pyyaml-cve-2020-14343", truth="under_investigation", target_just=VCCA)
    ds.conn.close()
    runs, stats = nf.load_runs([ds.path], SPEC, ["tag"])
    assert len(runs) == 1 and stats["n_unadmitted"] == 1
    assert u not in {r.sample_id for r in runs}
    runs, stats = nf.load_runs([ds.path], SPEC, ["tag"], include_unadmitted=True)
    extra = next(r for r in runs if r.sample_id == u)
    assert len(runs) == 2 and extra.truth == "VCCA" and not extra.admitted


def test_the_run_named_by_the_stored_verdict_is_used(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    sid = ds.sample("pyyaml-cve-2020-14343", tag="t2",
                    raw_output={"run_id": "t2-synthetic-direct", "opaque": "tGOOD"},
                    log="first")
    # the stored verdict names tGOOD under t2; an older folder exists under t1
    ds.run_folder(sid, "tOLD", "t1", log="old", cve="", expl="", vex={})
    ds.run_folder(sid, "tGOOD", "t2", log="good", cve="", expl="", vex={})
    runs, stats = load(ds, tags=("t1", "t2"))
    (r,) = runs
    assert r.run_dir.name == "tGOOD" and r.selection == "raw_output"


def test_a_verdict_naming_a_run_not_given_gets_no_other_runs_folder(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    sid = ds.sample("pyyaml-cve-2020-14343", tag="t2", pred="affected",
                    raw_output={"run_id": "t2-synthetic-direct", "opaque": "tGOOD"})
    # only t1 is given: its folder is the single candidate, and its VEX status even matches
    ds.run_folder(sid, "tOLD", "t1", log="old", cve="", expl="",
                  vex={"status": "affected", "justification": "none"})
    runs, stats = load(ds, tags=("t1",))
    assert runs == [] and stats["n_no_run_folder"] == 1 and stats["n_named_run_missing"] == 1


def test_without_raw_output_the_folder_matching_the_stored_verdict_is_used(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    sid = ds.sample("pyyaml-cve-2020-14343", pred="affected", raw_output={}, tag="t1")
    ds.run_folder(sid, "tOTHER", "t2", log="", cve="", expl="",
                  vex={"status": "under_investigation", "justification": "none"})
    runs, _ = load(ds, tags=("t1", "t2"))
    assert runs[0].selection == "vex_match" and runs[0].run_dir.parent.name == "t1-synthetic-direct"


def test_a_verdict_without_a_run_folder_is_counted(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    ds.sample("pyyaml-cve-2020-14343")
    runs, stats = load(ds, tags=("another-tag",))
    assert runs == [] and stats["n_no_run_folder"] == 1


def test_several_datasets_pool_and_keep_their_build(tmp_path):
    a, b = DS(tmp_path, "synthetic-direct"), DS(tmp_path, "transitive10")
    a.seed("copier-cve-2025-55214", "pkg:pypi/copier")
    b.seed("copier-cve-2025-55214-transitive", "pkg:pypi/copier", transitive=True,
           reach_via=["template_runner.apply_template"])
    a.sample("copier-cve-2025-55214", sample_id="vexds-x-1")
    b.sample("copier-cve-2025-55214-transitive", sample_id="vexds-y-1")
    runs, _ = load(a, b)
    groups, _ = nf.build_report(runs)
    assert groups["pooled"]["n_runs"] == 2
    assert groups["direct"]["n_runs"] == 1 and groups["transitive"]["n_runs"] == 1


def test_build_falls_back_to_the_dataset_name(tmp_path):
    ds = DS(tmp_path, "synthetic-transitive")
    ds.conn.execute("INSERT INTO seeds (seed_id) VALUES ('s')")
    ds.conn.execute("INSERT INTO runs (run_id, seed_id) VALUES ('run-s', 's')")
    ds.sample("s")                                      # no seed.json
    (r,) = load(ds)[0]
    assert r.build == "transitive" and r.kind == "synthetic"


def test_real_world_runs_name_no_seed(tmp_path, monkeypatch, capsys):
    ds = DS(tmp_path, "realworld-direct")
    ds.seed("someapp-abc123-ghsa-xxxx-yyyy-zzzz", "pkg:pypi/some-lib", consumer="provided")
    for _ in range(2):
        ds.sample("someapp-abc123-ghsa-xxxx-yyyy-zzzz", pred="Off", truth="not_affected",
                  truth_just=VCNP, library_files=["lib/x.py"])
    ds.conn.close()
    out = tmp_path / "out.json"
    monkeypatch.setattr(nf, "load_generator", lambda name: SPEC)
    assert nf.main(["--dataset", str(ds.path), "--generator", "x", "--run-tag", "tag",
                    "--out", str(out)]) == 0
    text = out.read_text() + capsys.readouterr().out
    assert "someapp" not in text and "some-lib" not in text
    doc = json.loads(out.read_text())
    assert doc["n_real_world_runs"] == 2
    assert "top3_synthetic_seeds" not in doc["groups"]["pooled"]["2_off"]
    assert all(v == [] for v in doc["synthetic_sample_ids"].values())


def test_cli_writes_counts_and_definitions(tmp_path, monkeypatch, capsys):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    ds.sample("pyyaml-cve-2020-14343", truth="not_affected", truth_just=VCCA,
              expl=expl_report(body="a hardcoded string"))
    ds.sample("pyyaml-cve-2020-14343", truth="under_investigation", target_just=VCCA)
    ds.conn.close()
    monkeypatch.setattr(nf, "load_generator", lambda name: SPEC)
    out = tmp_path / "o.json"
    nf.main(["--dataset", str(ds.path), "--generator", "x", "--run-tag", "tag",
             "--out", str(out)])
    doc = json.loads(out.read_text())
    assert doc["n_runs"] == 1 and doc["n_skipped_unadmitted"] == 1
    assert set(doc["groups"]) >= {"pooled", "canonical", "twins", "direct", "transitive",
                                  "canonical/direct", "twins/transitive"}
    assert "hard-?coded" in doc["definitions"]["5c_constant_acknowledged"]
    assert "constant not acknowledged" in doc["definitions"]["5c_constant_acknowledged"]
    v = doc["groups"]["pooled"]["5_vcca_affected"]
    assert (v["c_constant_acknowledged"], v["c_constant_not_acknowledged"]) == ("1/1", "0/1")
    assert "body_traced" not in json.dumps(doc)
    assert "1 unadmitted" in capsys.readouterr().out


def test_the_report_opens_the_db_read_only(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.conn.close()
    conn = nf._connect_ro(ds.path / "vexds.db")
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("INSERT INTO runs (run_id) VALUES ('x')")


def test_reading_a_wal_db_creates_no_side_files(tmp_path):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    ds.sample("pyyaml-cve-2020-14343")
    ds.conn.close()                     # a clean close removes the -wal and -shm
    assert not (ds.path / "vexds.db-wal").exists()
    runs, _ = nf.load_runs([ds.path], SPEC, ["tag"])
    assert len(runs) == 1
    assert sorted(p.name for p in ds.path.glob("vexds.db*")) == ["vexds.db"]


def test_a_dataset_path_with_uri_characters_is_read_not_created(tmp_path):
    # Unescaped, '#' would end the URI's path: SQLite would create an empty DB at
    # <tmp>/rebuild and drop mode=ro.
    ds = DS(tmp_path / "rebuild#1?x%20", "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    ds.sample("pyyaml-cve-2020-14343")
    runs, _ = load(ds)
    assert len(runs) == 1
    assert [p.name for p in tmp_path.iterdir()] == ["rebuild#1?x%20"]
    assert sorted(p.name for p in ds.path.glob("vexds.db*")) == ["vexds.db"]


# ---------------------------------------------------------------------------------------
# a `vexds dataset merge` output: run folders keep their source dataset's name
# ---------------------------------------------------------------------------------------
def _merged(tmp_path, names=("synthetic-direct", "transitive10")) -> DS:
    """One folder holding the runs of two source datasets, as `vexds dataset merge` writes it:
    nat3_runs/<tag>-<source name>/ and MERGE.json naming the sources."""
    ds = DS(tmp_path, "all")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    for i, name in enumerate(names):
        sid = f"vexds-merged-{i:03d}"
        ds.sample("pyyaml-cve-2020-14343", sample_id=sid,
                  raw_output={"run_id": f"tag-{name}", "opaque": "t" + sid.replace("-", "")[-12:]})
        # DS writes the run under <tag>-<folder name>; the merge keeps the source's name
        (ds.path / "nat3_runs" / "tag-all").rename(ds.path / "nat3_runs" / f"tag-{name}")
    (ds.path / "MERGE.json").write_text(json.dumps({"sources": [{"name": n} for n in names]}))
    return ds


def test_source_names_come_from_merge_json_and_the_folder(tmp_path):
    ds = DS(tmp_path, "realworld-direct")
    assert nf.source_names(ds.path) == ["realworld-direct"]
    (ds.path / "MERGE.json").write_text(json.dumps({"sources": [{"name": "a"}, {"name": "b"}]}))
    assert nf.source_names(ds.path) == ["a", "b", "realworld-direct"]


def test_a_merged_dataset_finds_the_run_folders_of_every_source(tmp_path):
    ds = _merged(tmp_path)
    runs, stats = load(ds)
    assert len(runs) == 2 and stats.get("n_no_run_folder", 0) == 0
    assert {r.run_dir.parent.name for r in runs} == {"tag-synthetic-direct", "tag-transitive10"}
    assert all(r.selection == "raw_output" for r in runs)


def test_without_merge_json_a_merged_folder_finds_nothing(tmp_path):
    ds = _merged(tmp_path)
    (ds.path / "MERGE.json").unlink()
    runs, stats = load(ds)
    assert runs == [] and stats["n_no_run_folder"] == 2


def test_verdicts_without_any_run_folder_warn_on_stderr(tmp_path, monkeypatch, capsys):
    ds = DS(tmp_path, "synthetic-direct")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    ds.sample("pyyaml-cve-2020-14343")
    ds.conn.close()
    monkeypatch.setattr(nf, "load_generator", lambda name: SPEC)
    args = ["--dataset", str(ds.path), "--generator", "x", "--out", str(tmp_path / "o.json")]
    assert nf.main(args + ["--run-tag", "another-tag"]) == 0
    err = capsys.readouterr().err
    assert err.startswith("WARNING: 1 verdicts but no run folder found") and "another-tag" in err
    nf.main(args + ["--run-tag", "tag"])                   # the right tag: no warning
    assert "WARNING" not in capsys.readouterr().err


def test_a_merged_dataset_also_finds_the_runs_made_on_it(tmp_path):
    ds = _merged(tmp_path)
    own = ds.sample("pyyaml-cve-2020-14343", sample_id="vexds-merged-own")   # nat3_runs/tag-all/
    runs, stats = load(ds)
    assert stats.get("n_no_run_folder", 0) == 0
    assert {r.sample_id: r.run_dir.parent.name for r in runs} == {
        "vexds-merged-000": "tag-synthetic-direct", "vexds-merged-001": "tag-transitive10",
        own: "tag-all"}


# ---------------------------------------------------------------------------------------
# --run-dir-from-verdict: a merged dataset whose run folders were not copied
# ---------------------------------------------------------------------------------------
def _elsewhere(tmp_path) -> tuple[DS, dict[str, Path]]:
    """A dataset whose verdicts name run folders under another root (raw_output.run_dir),
    with nothing under its own nat3_runs/."""
    ds = DS(tmp_path, "all")
    ds.seed("pyyaml-cve-2020-14343", "pkg:pypi/pyyaml")
    old = DS(tmp_path, "synthetic-direct")                 # where the runs were made
    dirs = {}
    for i, raw in enumerate(({"run_id": "tag-synthetic-direct"},          # good
                             {"run_id": "tag-synthetic-direct"},          # folder gone
                             {"run_id": "other-synthetic-direct"},        # name mismatch
                             None)):                                       # no run_dir
        sid = f"vexds-moved-{i:03d}"
        opaque = "t" + sid.replace("-", "")[-12:]
        work = old.run_folder(sid, opaque, "tag", log=nat_log(expl=call(
            "list_directory", "srv", result=REJ_FS)), cve="", expl="", vex={})
        if raw is not None:
            raw = dict(raw, opaque=opaque, run_dir=str(work))
        ds.sample("pyyaml-cve-2020-14343", sample_id=sid, raw_output=raw or {})
        dirs[sid] = work
    shutil.rmtree(dirs["vexds-moved-001"])
    shutil.rmtree(ds.path / "nat3_runs")                  # DS.sample also wrote its own
    old.conn.close()
    return ds, dirs


def test_run_dir_from_verdict_uses_the_folder_raw_output_names(tmp_path):
    ds, dirs = _elsewhere(tmp_path)
    ds.conn.close()
    runs, stats = nf.load_runs([ds.path], SPEC, [], run_dir_from_verdict=True)
    assert [(r.sample_id, r.run_dir, r.selection) for r in runs] == [
        ("vexds-moved-000", dirs["vexds-moved-000"], "raw_output_run_dir")]
    assert stats["n_no_run_folder"] == 3 and stats["n_named_run_missing"] == 2
    assert nf.item_counts(runs)["10_file_tool_rejections"]["path_rejected"] == "1/1"
    # without the flag the run tags find nothing
    runs, stats = nf.load_runs([ds.path], SPEC, ["tag"])
    assert runs == [] and stats["n_no_run_folder"] == 4


def test_cli_takes_run_tags_or_run_dir_from_verdict(tmp_path, monkeypatch, capsys):
    ds, _ = _elsewhere(tmp_path)
    ds.conn.close()
    monkeypatch.setattr(nf, "load_generator", lambda name: SPEC)
    out = tmp_path / "o.json"
    base = ["--dataset", str(ds.path), "--generator", "x", "--out", str(out)]
    for bad in ([], ["--run-tag", "tag", "--run-dir-from-verdict"]):
        with pytest.raises(SystemExit):
            nf.main(base + bad)
    assert nf.main(base + ["--run-dir-from-verdict"]) == 0
    doc = json.loads(out.read_text())
    assert doc["run_dir_from_verdict"] is True and doc["run_tags"] == []
    assert doc["n_runs"] == 1 and doc["run_selection"] == {"raw_output_run_dir": 1}
