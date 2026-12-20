"""harvest/rootcause.py: the LLM root-cause judge over the functions a fix changed (chain redesign step 2)."""
import json

import pytest

from vexds.harvest import judge as J
from vexds.harvest import rootcause as RC
from vexds.harvest.vulnfuncs import Change, diff_functions

OLD = {"demo/core.py": '''
def safe_join(root, name):
    return root + "/" + name

def extract(root, member):
    path = safe_join(root, member)
    open(path, "w").write("x")

def helper(x):
    return x
'''}
NEW = {"demo/core.py": '''
def safe_join(root, name):
    if ".." in name:
        raise ValueError(name)
    return root + "/" + name

def extract(root, member, strict=True):
    path = safe_join(root, member)
    open(path, "w").write("x")

def helper(x):
    return int(x)
'''}


def _cands():
    cs = diff_functions(OLD, NEW)
    for c in cs:
        c.in_fix_commit = c.qualname in ("safe_join", "extract")
    return cs


class _Client:
    def __init__(self, reply):
        self.calls, self.reply = [], reply

        outer = self

        class messages:
            @staticmethod
            def create(**kw):
                outer.calls.append(kw)
                return type("R", (), {"content": [type("B", (), {"type": "text", "text": outer.reply})()],
                                      "usage": type("U", (), {"input_tokens": 10, "output_tokens": 5})()})()
        self.messages = messages


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(RC, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(J, "_load_env", lambda: None)

    def use(reply):
        c = _Client(reply)
        monkeypatch.setattr(J, "_client", lambda: (c, "m"))
        return c
    return use


def test_the_pool_is_the_fix_commit_when_it_changes_any():
    shown, why = RC.pool(_cands())
    assert [c.qualname for c in shown] == ["safe_join", "extract"] and "fix commit" in why


def test_without_a_fix_commit_every_changed_function_is_shown_capped(monkeypatch):
    cs = [Change("m.py", f"f{i}", "changed", named_in_advisory=(i == 7)) for i in range(5)]
    cs.append(Change("m.py", "new", "added"))
    shown, why = RC.pool(cs)
    assert len(shown) == 5 and "new" not in [c.qualname for c in shown] and why == "every changed function"
    monkeypatch.setattr(RC, "CAP", 2)
    cs[3].named_in_advisory = True
    shown, why = RC.pool(cs)
    assert [c.qualname for c in shown][0] == "f3" and len(shown) == 2 and "first 2" in why


def test_each_record_carries_its_own_diff_and_signals():
    shown, _ = RC.pool(_cands())
    recs = RC.records(shown, OLD, NEW)
    assert recs[0]["id"] == "c1" and recs[0]["name"] == "demo/core.py: safe_join"
    assert '+    if ".." in name:' in recs[0]["diff"] and "in_fix_commit" in recs[0]["signals"]
    assert "strict=True" in recs[1]["diff"] and "helper" not in json.dumps(recs)


def test_the_labels_decide_the_root_cause(client):
    c = client('{"labels": {"c1": "root_cause", "c2": "supporting_fix"}, "root_cause": ["c2"], "why": "w"}')
    rc = RC.judge("CVE-1", ["CWE-22"], "path traversal", _cands(), OLD, NEW)
    assert rc.functions == [{"demo/core.py": "safe_join"}] and not rc.abstained and rc.error is None
    assert rc.labels == {"demo/core.py: safe_join": "root_cause", "demo/core.py: extract": "supporting_fix"}
    assert rc.shown == 2 and rc.live == 3 and rc.tokens == {"in": 10, "out": 5}
    assert '"CWE-22"' in c.calls[0]["messages"][0]["content"]


def test_no_root_cause_is_an_abstention(client):
    client('{"labels": {"c1": "incidental", "c2": "incidental"}, "root_cause": [], "why": "not this fix"}')
    rc = RC.judge("CVE-1", [], "x", _cands(), OLD, NEW)
    assert rc.abstained and rc.functions == [] and rc.error is None and rc.why == "not this fix"


def test_a_reply_that_does_not_label_every_candidate_is_not_used_or_cached(client, tmp_path):
    c = client('{"labels": {"c1": "root_cause"}, "root_cause": ["c1"], "why": "w"}')
    rc = RC.judge("CVE-1", [], "x", _cands(), OLD, NEW)
    assert rc.error and "1 of 2" in rc.error and rc.abstained and rc.functions == []
    RC.judge("CVE-1", [], "x", _cands(), OLD, NEW)
    assert len(c.calls) == 2                                   # asked again: nothing was cached


def test_a_usable_reply_is_cached(client):
    c = client('{"labels": {"c1": "root_cause", "c2": "incidental"}, "root_cause": ["c1"], "why": "w"}')
    RC.judge("CVE-1", [], "x", _cands(), OLD, NEW)
    rc = RC.judge("CVE-1", [], "x", _cands(), OLD, NEW)
    assert len(c.calls) == 1 and rc.cached and rc.functions == [{"demo/core.py": "safe_join"}]


def test_no_backend_is_reported_not_raised(monkeypatch, tmp_path):
    monkeypatch.setattr(RC, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(J, "_load_env", lambda: None)

    def none():
        raise J.JudgeUnavailable("no LLM backend")
    monkeypatch.setattr(J, "_client", none)
    rc = RC.judge("CVE-1", [], "x", _cands(), OLD, NEW)
    assert rc.error == "no LLM backend" and rc.abstained


def test_nothing_to_judge_asks_nothing(client):
    c = client("{}")
    rc = RC.judge("CVE-1", [], "x", [Change("m.py", "f", "added")], OLD, NEW)
    assert rc.abstained and rc.shown == 0 and not c.calls


def test_a_removed_def_is_diffed_against_its_successor():
    old = {"m.py": "def run_cmd(c, name):\n    import os\n    os.system(c + ' ' + name)\n    return 0\n"}
    new = {"m.py": "import shlex\ndef run_command(c, name):\n    import os\n    os.system(c + ' ' + shlex.quote(name))\n"
                   "    return 0\ndef unrelated(x):\n    return [x] * 3\n"}
    cs = diff_functions(old, new)
    assert {c.qualname: c.kind for c in cs} == {"run_cmd": "removed", "run_command": "added", "unrelated": "added"}
    rec = RC.records([c for c in cs if c.kind == "removed"], old, new, cs)[0]
    assert "run_command" in rec["note"] and "shlex.quote(name)" in rec["diff"]
    assert "added in the same file: run_command, unrelated" in rec["note"]


def test_a_removed_def_with_no_like_successor_shows_its_removal():
    old = {"m.py": "def gone(a):\n    return a.strip().lower().split(',')\n"}
    new = {"m.py": "class K:\n    pass\n"}
    cs = diff_functions(old, new)
    rec = RC.records(cs, old, new, cs)[0]
    assert "note" not in rec and "-    return a.strip()" in rec["diff"]


# ---- into a harvested seed, and the schema's draftable fields

import shutil  # noqa: E402

import yaml  # noqa: E402

from vexds.harvest import emit_v2  # noqa: E402
from vexds.harvest.vulnfuncs import Proposal  # noqa: E402
from vexds.paths import REPO_ROOT  # noqa: E402

PLY = REPO_ROOT / "tests" / "fixtures" / "seeds_v2" / "ply-cve-2025-56005"


def _seed(tmp_path, edit):
    d = tmp_path / "s"
    shutil.copytree(PLY, d)
    s = yaml.safe_load((d / "seed.yaml").read_text())
    edit(s)
    (d / "seed.yaml").write_text(yaml.safe_dump(s, sort_keys=False))
    return emit_v2.check(d)


def _strip(s):
    s["sink"].pop("vulnerable_functions", None)
    s["library"].pop("upstream_fix", None)
    for f in ("sink.vulnerable_functions", "library.upstream_fix"):
        s.get("provenance", {}).pop(f, None)


def test_a_drafted_root_cause_must_be_listed_as_unverified(tmp_path):
    def drafted(s, listed):
        _strip(s)
        s["sink"]["vulnerable_functions"] = [{"ply/yacc.py": "yacc"}]
        s["library"]["upstream_fix"] = "none"
        s["provenance"]["sink.vulnerable_functions"] = {"by": "llm", "model": "m", "source": "judge"}
        s["provenance"]["library.upstream_fix"] = {"by": "auto", "source": "vulnfuncs"}
        if listed:
            s["unverified"] = list(s.get("unverified") or []) + ["sink.vulnerable_functions", "library.upstream_fix"]
    bad = _seed(tmp_path / "a", lambda s: drafted(s, False))
    assert not bad["valid"] and "drafted (by: llm)" in " ".join(bad["errors"])
    ok = _seed(tmp_path / "b", lambda s: drafted(s, True))
    assert ok["valid"] and not ok["buildable"] and "seed.sink.vulnerable_functions" in ok["unverified"]


def test_a_person_set_root_cause_needs_no_listing_and_cannot_be_listed(tmp_path):
    def human(s, listed):
        _strip(s)
        s["sink"]["vulnerable_functions"] = [{"ply/yacc.py": "yacc"}]
        s["library"]["upstream_fix"] = "none"
        s["provenance"]["sink.vulnerable_functions"] = {"by": "human", "source": "read the fix"}
        if listed:
            s["unverified"] = list(s.get("unverified") or []) + ["sink.vulnerable_functions"]
    assert _seed(tmp_path / "a", lambda s: human(s, False))["valid"]
    bad = _seed(tmp_path / "b", lambda s: human(s, True))
    assert not bad["valid"] and "not a draft" in " ".join(bad["errors"])


def test_the_vcnp_list_adds_what_a_check_only_root_cause_guards():
    cands = [Change("m.py", "Client.__init__", "changed", check_only=True, protects=["Client.fetch"]),
             Change("m.py", "other", "changed")]
    prop = Proposal("s", "1.1", "x", [], cands, "w",
                    root_cause={"functions": [{"m.py": "Client.__init__"}]})
    assert RC.vcnp_list(prop) == [{"m.py": "Client.__init__"}, {"m.py": "Client.fetch"}]


def test_apply_writes_a_marked_draft_and_keeps_a_listed_seed(tmp_path, monkeypatch):
    d = tmp_path / "s"
    shutil.copytree(PLY, d)
    s = yaml.safe_load((d / "seed.yaml").read_text())
    _strip(s)
    (d / "seed.yaml").write_text("# header kept\n" + yaml.safe_dump(s, sort_keys=False))
    rc = {"functions": [{"ply/yacc.py": "yacc"}], "abstained": False, "error": None, "why": "w",
          "model": "m", "prompt_sha": "p", "shown": 1, "live": 1, "pool_from": "x", "same_model_as_synth": False}
    from vexds.harvest import vulnfuncs
    monkeypatch.setattr(vulnfuncs, "propose", lambda seed, judge=False: Proposal(
        "s", "3.12", "first fixed release", [], [Change("ply/yacc.py", "yacc", "changed")], "w", root_cause=rc))
    r = RC.apply_to_seed(d)
    assert r["applied"] and r["vulnerable_functions"] == [{"ply/yacc.py": "yacc"}]
    text = (d / "seed.yaml").read_text()
    assert text.startswith("# header kept\n")
    c = emit_v2.check(d)
    assert c["valid"] and not c["buildable"] and "seed.library.upstream_fix" in c["unverified"]
    assert RC.apply_to_seed(d)["applied"] is False                  # a listed seed is left alone
