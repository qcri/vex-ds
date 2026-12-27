"""Sink by side effects: the tracer and the affected/fixed comparison, without venvs."""
import json
import subprocess
import sys
from pathlib import Path

from vexds.harvest import sinkrun as SR

LIB_V1 = '''
import os
def save(root, name, data):
    path = os.path.join(root, name)            # v1: no check
    with open(path, "w") as f:
        f.write(data)
'''
LIB_V2 = '''
import os
def save(root, name, data):
    path = os.path.realpath(os.path.join(root, name))
    if not path.startswith(os.path.realpath(root) + os.sep):
        raise ValueError("outside")
    with open(path, "w") as f:
        f.write(data)
'''
DRIVER = '''
import os, sys
import demo
w = sys.argv[1]
os.makedirs(os.path.join(w, "root"))
open(os.path.join(w, "driver-own.txt"), "w").write("not the library's")
try:
    demo.save(os.path.join(w, "root"), "ok.txt", "fine")
    demo.save(os.path.join(w, "root"), "../VEXMARK", "VEXMARK")
except ValueError as e:
    print("refused", e)
'''


def _trace(tmp_path, lib, tag, tops="demo", dist="", pkg=("demo",), driver=DRIVER, roots=None):
    site = tmp_path / f"site-{tag}"
    (site.joinpath(*pkg)).mkdir(parents=True)
    (site.joinpath(*pkg) / "__init__.py").write_text(lib)
    if dist:                                     # an installed distribution: its RECORD names the files
        info = site / f"{dist.replace('-', '_')}-1.0.dist-info"
        info.mkdir()
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0\n")
        (info / "RECORD").write_text(f"{'/'.join(pkg)}/__init__.py,,\n{info.name}/METADATA,,\n{info.name}/RECORD,,\n")
    work = tmp_path / f"work-{tag}"
    work.mkdir()
    (tmp_path / "t.py").write_text(SR.TRACER)
    (tmp_path / "d.py").write_text(driver)
    out = tmp_path / f"out-{tag}.json"
    subprocess.run([sys.executable, str(tmp_path / "t.py"), str(out), tops, str(tmp_path / "d.py"), str(work), dist],
                   check=True, cwd=work, env={"PYTHONPATH": str(site), "VEXDS_TRACER_SITE": str(site),
                                              "PATH": "/usr/bin:/bin",
                                              **({"VEXDS_TRACER_ROOTS": json.dumps(roots)} if roots else {})})
    d = json.loads(out.read_text())
    for e in d["events"]:
        e["args"] = [a.replace(str(work.resolve()), "$W") for a in e["args"]]
    return SR.Run(tag, d["status"], d["events"])


def test_only_the_package_s_effects_are_recorded_with_their_frame(tmp_path):
    r = _trace(tmp_path, LIB_V1, "v1")
    paths = [e["args"][0] for e in r.events if e["event"] == "open"]
    assert "$W/root/ok.txt" in paths and "$W/VEXMARK" in paths
    assert "$W/driver-own.txt" not in paths                     # the driver's own write: no package frame
    e = next(e for e in r.events if e["args"][0] == "$W/VEXMARK")
    assert e["sink"][1] == "save" and 'open(path, "w")' in e["sink"][3]


def test_the_effect_only_the_affected_release_has_is_the_cve_s(tmp_path):
    res = SR.compare("demo", _trace(tmp_path, LIB_V1, "v1"), _trace(tmp_path, LIB_V2, "v2"))
    assert [(e.event, e.args, e.marked, e.witness) for e in res.only_affected] == \
        [("open", ["$W/VEXMARK", "write"], True, "filesystem")]
    assert res.both >= 1                                         # ok.txt is written by both: not the CVE's


# ---- the root cause: which root-cause function was involved in each effect ----------------------

LIB_RC = '''
import os
def _join(root, name):                 # the root cause: no check of `name`
    return os.path.join(root, name)
def target(root, name):
    return _join(root, name)
def _write(path, data):
    with open(path, "w") as f:
        f.write(data)
def save(root, name, data):            # the flaw on the stack: save -> _write
    _write(_join(root, name), data)
def save_nested(root, name, data):
    def inner():
        with open(os.path.join(root, name), "w") as f:
            f.write(data)
    inner()
def other(path):                       # library code the root cause is not part of
    with open(path, "w") as f:
        f.write("x")
'''
DRIVER_RC = '''
import os, sys
import demo
w = sys.argv[1]
os.makedirs(os.path.join(w, "root"))
demo.save(os.path.join(w, "root"), "../VEXMARK_stack", "VEXMARK")
demo.save_nested(os.path.join(w, "root"), "../VEXMARK_nested", "VEXMARK")
open(demo.target(os.path.join(w, "root"), "../VEXMARK_out"), "w").write("by the driver, with the flaw's output")
demo.other(os.path.join(w, "VEXMARK_other"))
open(os.path.join(w, "VEXMARK_driver"), "w")
'''


def test_each_effect_says_which_root_cause_function_caused_it(tmp_path):
    roots = [["demo/__init__.py", "_join"], ["demo/__init__.py", "save_nested"]]
    r = _trace(tmp_path, LIB_RC, "rc", driver=DRIVER_RC, roots=roots)
    by = {e["args"][0].rsplit("/", 1)[-1]: (e["root_cause"], e["rc_via"]) for e in r.events if e["event"] == "open"}
    assert by["VEXMARK_nested"] == ("demo/__init__.py: save_nested", "stack")    # a nested function of it
    assert by["VEXMARK_other"] == (None, None)                                   # library code, not the flaw
    assert "VEXMARK_driver" not in by and "VEXMARK_out" not in by                # no library frame: not recorded
    # save -> _write: _join already returned, but its marked output is the path the write used
    assert by["VEXMARK_stack"] == ("demo/__init__.py: _join", "output")


def test_a_root_cause_on_the_stack_says_where_it_called_down(tmp_path):
    """`rc_at`: the root-cause frame's line and the function it called there, where the harmful
    call H_c is; the callee is None when the effect came from a C call on that line (open)."""
    roots = [["demo/__init__.py", "save"], ["demo/__init__.py", "save_nested"]]
    r = _trace(tmp_path, LIB_RC, "rcat", driver=DRIVER_RC, roots=roots)
    at = {e["args"][0].rsplit("/", 1)[-1]: e["rc_at"] for e in r.events if e["event"] == "open"}
    lines = LIB_RC.splitlines()
    line_of = lambda text: next(i for i, ln in enumerate(lines, 1) if text in ln)  # noqa: E731
    assert at["VEXMARK_stack"] == [line_of("_write(_join(root, name), data)"), "_write"]
    assert at["VEXMARK_nested"] == [line_of('with open(os.path.join(root, name), "w")'), None]
    assert at["VEXMARK_other"] is None



LIB_WRAP = '''
import functools, os
def guard(fn):
    @functools.wraps(fn)
    def wrapper(*a, **k):
        return fn(*a, **k)
    return wrapper
class Repo:
    @guard
    def move(self, root, name):
        with open(os.path.join(root, name), "w") as f:
            f.write("x")
'''
DRIVER_WRAP = '''
import sys, demo
demo.Repo().move(sys.argv[1], "VEXMARK")
'''


def test_the_tracer_records_what_a_decorators_wrapper_called(tmp_path):
    """`outer`: the outermost package frames, outer first; under a decorator's wrapper (the
    entry) is the decorated method the driver called."""
    r = _trace(tmp_path, LIB_WRAP, "wrap", driver=DRIVER_WRAP)
    e = next(e for e in r.events if e["event"] == "open" and e["args"][0].endswith("VEXMARK"))
    assert e["entry"][1] == "guard.<locals>.wrapper"
    assert e["outer"][:2] == [["demo/__init__.py", "guard.<locals>.wrapper"], ["demo/__init__.py", "Repo.move"]]

LIB_CHECK = '''
import subprocess
def check_options(opts):               # the root cause: lets "--upload-pack=..." through
    for o in opts:
        if o.startswith("--config"):
            raise ValueError(o)
def run(opts):
    check_options(opts)
    subprocess.run(["true", *opts])
def unrelated(arg):
    subprocess.run(["true", arg])
'''
DRIVER_CHECK = '''
import demo
demo.unrelated("VEXMARK_before")       # marked, but before the check saw the marker
demo.run(["--upload-pack=touch VEXMARK"])
'''


def test_a_check_that_let_the_marked_value_through_is_passed_and_reported_apart(tmp_path):
    r = _trace(tmp_path, LIB_CHECK, "chk", driver=DRIVER_CHECK, roots=[["demo/__init__.py", "check_options"]])
    by = {e["args"][1]: (e["root_cause"], e["rc_via"]) for e in r.events if e["event"] == "subprocess.Popen"}
    assert by["['true', '--upload-pack=touch VEXMARK']"] == ("demo/__init__.py: check_options", "passed")
    assert by["['true', 'VEXMARK_before']"] == (None, None)          # not the value the check saw


def test_no_root_cause_given_records_none(tmp_path):
    r = _trace(tmp_path, LIB_RC, "norc", driver=DRIVER_RC)
    assert r.events and all(e["root_cause"] is None for e in r.events)


def test_witness_by_effect_kind():
    assert SR.witness_of("open", ["x", "read"], "") == "file_read"
    assert SR.witness_of("subprocess.Popen", [], "") == "exec"
    assert SR.witness_of("socket.connect", [], "") == "ssrf_canary"
    assert SR.witness_of("pickle.find_class", [], "") == "deserialization"


def _userns_ok():
    try:
        return subprocess.run(["unshare", "--user", "--map-root-user", "--mount", "--net", "true"],
                              capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


import pytest  # noqa: E402


@pytest.mark.skipif(not _userns_ok(), reason="no unprivileged user namespaces here")
def test_the_sandbox_has_no_network_and_writes_only_its_folder(tmp_path):
    import os
    probe = tmp_path / "probe.py"
    outside = tmp_path.parent / f"outside-{os.getpid()}"
    probe.write_text(f'''
import socket, sys
try:
    open({str(outside)!r}, "w").write("x"); print("outside written")
except OSError:
    print("outside blocked")
try:
    socket.create_connection(("1.1.1.1", 443), timeout=2); print("net open")
except OSError:
    print("net blocked")
open(sys.argv[1] + "/in", "w").write("x"); print("inside written")
''')
    work = tmp_path / "w"
    work.mkdir()
    home = os.path.realpath(sys.base_prefix)
    cmd = SR.sandboxed([sys.executable, "-I", str(probe), str(work)], tmp_path, [home, os.path.realpath(sys.prefix)])
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout.split()
    assert out[3] == "blocked" and (work / "in").exists()        # no network; the work folder is writable
    assert not outside.exists()             # a write elsewhere fails or lands in the sandbox's own tmpfs


def test_the_install_sandbox_keeps_the_network_and_dns_only_when_asked(tmp_path):
    off = SR.sandboxed(["true"], tmp_path, [])
    on = SR.sandboxed(["true"], tmp_path, [], net=True)
    assert "--net" in off and SR.NET_RO not in off
    assert "--net" not in on and SR.NET_RO in on
    assert on[on.index("--") + 1:] == ["true"]


def test_a_source_only_release_is_built_in_the_sandbox_not_on_the_host(tmp_path, monkeypatch):
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        if cmd[1:3] == ["-m", "venv"]:
            (Path(cmd[3]) / "bin").mkdir(parents=True)
            (Path(cmd[3]) / "pyvenv.cfg").write_text("home = /usr/bin\n")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "--only-binary=:all:" in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "ERROR: No matching distribution found for netifaces")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(SR, "VENVS", tmp_path)
    monkeypatch.setattr(SR.subprocess, "run", run)
    d = SR._venv("octoprint", "1.11.2", "python3", [])
    host, box = calls[1], calls[2]
    assert host[0].endswith("bin/python") and "--only-binary=:all:" in host
    assert box[0] == "unshare" and "--net" not in box and "--prefer-binary" in box
    assert (d / ".ok").read_text().strip() == "source builds in the sandbox"


def test_package_folders_come_from_what_the_release_installs():
    assert SR.package_dirs(["llama_index/cli/__init__.py", "llama_index/cli/rag/base.py",
                            "llama_index_cli-0.4.dist-info/RECORD"]) == ["llama_index/cli"]
    assert SR.package_dirs(["six.py", "six-1.16.dist-info/METADATA"]) == ["six.py"]
    assert SR.import_names(["yaml/__init__.py", "yaml/cyaml.py", "_yaml/__init__.py"]) == ["yaml", "_yaml"]


def test_a_namespace_package_is_traced_without_an_import_name(tmp_path):
    drv = DRIVER.replace("import demo", "from ns import cli as demo")
    r = _trace(tmp_path, LIB_V1, "ns", tops="", dist="ns-cli", pkg=("ns", "cli"), driver=drv)
    e = next(e for e in r.events if e["args"][0] == "$W/VEXMARK")
    assert e["sink"][0] == "ns/cli/__init__.py" and e["sink"][1] == "save"


@pytest.mark.skipif(not _userns_ok(), reason="no unprivileged user namespaces here")
def test_the_driver_has_no_capabilities_and_its_own_dev(tmp_path):
    """#191 review: namespace root could remount a read-only bind writable (the venvs) and
    write the host's /dev/shm. The driver now runs with no capabilities and a private /dev."""
    import os
    ro = tmp_path / "ro"
    ro.mkdir()
    (ro / "f.txt").write_text("orig")
    shm_name = f"vexds-test-{os.getpid()}"
    script = (f"mount -o remount,bind,rw {ro} 2>/dev/null && echo remount-ok || echo remount-blocked; "
              f"echo hacked > {ro}/f.txt 2>/dev/null || true; echo x > /dev/shm/{shm_name}; "
              "grep CapEff /proc/self/status")
    work = tmp_path / "w"
    work.mkdir()
    out = subprocess.run(SR.sandboxed(["/bin/sh", "-c", script], work, [str(ro)]),  # run_one's own env
                         capture_output=True, text=True, timeout=60,
                         env={"PATH": "/usr/bin:/bin", "HOME": str(work), "TMPDIR": str(work)}).stdout
    assert "remount-blocked" in out and "CapEff:\t0000000000000000" in out, out
    assert (ro / "f.txt").read_text() == "orig"
    assert not os.path.exists(f"/dev/shm/{shm_name}")       # the driver's shm is its own tmpfs


def _ev(path, sink):
    return {"event": "open", "args": [path, "write"], "sink": ["p.py", sink, 1, ""], "entry": ["p.py", "api", 1, ""]}


def test_the_same_effect_under_a_renamed_function_is_on_both_releases():
    """pypickle 2.0.0 writes the same file from `load_pickle` that 1.1.5 wrote from `load`: the
    effect is on both releases, so not the CVE's (#191 review)."""
    r = SR.compare("demo", SR.Run("1", "ok", [_ev("$W/VEXMARK", "load")]),
                   SR.Run("2", "ok", [_ev("$W/VEXMARK", "load_pickle")]))
    assert r.only_affected == [] and r.both == 1


def test_a_fixed_run_with_no_trace_is_inconclusive_not_a_sink():
    for status in ("timeout after 120s", "tracer wrote nothing"):
        r = SR.compare("demo", SR.Run("1", "ok", [_ev("$W/VEXMARK", "save")]), SR.Run("2", status))
        assert r.only_affected == [] and r.error and "inconclusive" in r.error
    r = SR.compare("demo", SR.Run("1", "ok", [_ev("$W/VEXMARK", "save")]),
                   SR.Run("2", "error: ValueError: refused"))     # the fix raising is evidence
    assert [e.sink[1] for e in r.only_affected] == ["save"] and not r.error


# ---- returned harm: the package hands out something it should not, the caller does the harm ----

LIB_GET_V1 = '''
def _walk(obj, path):
    for part in path.split("."):
        obj = getattr(obj, part) if not isinstance(obj, dict) else obj[part]
    return obj
def get(obj, path):                    # v1: any attribute, dunders included (pydash 5.1.2)
    return _walk(obj, path)
'''
LIB_GET_V2 = '''
def _walk(obj, path):
    for part in path.split("."):
        obj = getattr(obj, part) if not isinstance(obj, dict) else obj[part]
    return obj
def get(obj, path):
    if "__" in path:
        raise KeyError("dunder path refused")
    return _walk(obj, path)
'''
DRIVER_GET = '''
import os, sys
import demo
w = sys.argv[1]
os.makedirs(os.path.join(w, "before"))          # the driver's own effect, before the call
class Victim:
    def __init__(self):
        pass
try:
    m = demo.get(Victim(), "__init__.__globals__.os")
    fd = m.open(os.path.join(w, "VEXMARK"), m.O_CREAT | m.O_WRONLY, 0o644)
    m.close(fd)
except KeyError as e:
    print("refused", e)
'''


def test_an_effect_made_with_an_object_the_package_returned_is_the_package_s(tmp_path):
    aff = _trace(tmp_path, LIB_GET_V1, "v1", driver=DRIVER_GET)
    res = SR.compare("demo", aff, _trace(tmp_path, LIB_GET_V2, "v2", driver=DRIVER_GET))
    (e,) = [e for e in res.only_affected if e.marked]
    assert (e.event, e.args, e.witness, e.via) == ("open", ["$W/VEXMARK", "write"], "filesystem", "returned")
    assert e.sink[1] == "_walk" and e.entry[1] == "get"       # the deepest return, the hand-out
    assert not any("before" in a for ev in aff.events for a in ev["args"])   # made before the return


def test_an_object_the_package_returns_from_itself_credits_nothing(tmp_path):
    lib = LIB_V1 + "\nclass Saver:\n    pass\ndef factory():\n    return Saver\n"
    drv = "import os, sys, demo\nw = sys.argv[1]\ndemo.factory()\nopen(os.path.join(w, 'VEXMARK'), 'w')\n"
    assert _trace(tmp_path, lib, "v1", driver=drv).events == []


# ---- the network: the canary on loopback, and the bytes the package sends -----------------------

LIB_NET = '''
import os, socket, urllib.request
def fetch(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.read()
def say(host, port, line):
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(line.encode())
    s.close()
'''
DRIVER_NET = '''
import os, sys
from urllib.parse import quote
import demo
c = os.environ["VEXDS_CANARY"]
print(demo.fetch(c + "/redirect?to=" + quote(c + "/VEXMARK")))
host, port = c.split("//")[1].split(":")
demo.say(host, int(port), "MAIL FROM:<a@b>\\r\\nVEXMARK\\r\\n")
'''


def test_the_canary_records_each_request_and_follows_redirect_and_sent_bytes_are_kept(tmp_path):
    r = _trace(tmp_path, LIB_NET, "v1", driver=DRIVER_NET)
    assert r.status == "ok", r.status
    reqs = [e for e in r.events if e["event"] == "canary.request"]
    assert [e["args"][2].split("?")[0] for e in reqs[:2]] == ["/redirect", "/VEXMARK"]
    assert all(e["via"] == "canary" and e["entry"][1] == "fetch" for e in reqs[:2])
    sent = [e for e in r.events if e["event"] == "socket.send" and e["args"][0].startswith("MAIL FROM")]
    assert sent and sent[0]["sink"][1] == "say" and SR.witness_of("socket.send", [], "") == "network_send"


def test_a_canary_request_the_driver_makes_itself_is_not_an_effect(tmp_path):
    # justhtml 12-23: the driver fetched a URL from the package's output with its own urlopen.
    drv = (
        "import os, urllib.request, demo\n"
        "c = os.environ['VEXDS_CANARY']\n"
        "urllib.request.urlopen(c + '/driver/VEXMARK', timeout=5).read()\n"
        "demo.fetch(c + '/package/VEXMARK')\n"
    )
    r = _trace(tmp_path, LIB_NET, "v1", driver=drv)
    assert r.status == "ok", r.status
    reqs = [e for e in r.events if e["event"] == "canary.request"]
    assert [e["args"][2] for e in reqs] == ["/package/VEXMARK"]
    assert reqs[0]["entry"][1] == "fetch"


@pytest.mark.skipif(not _userns_ok(), reason="no unprivileged user namespaces here")
def test_the_sandbox_loopback_answers_on_the_canary_addresses_and_nothing_else(tmp_path):
    import os
    probe = tmp_path / "probe.py"
    probe.write_text('''
import socket, threading
srv = socket.socket(); srv.bind(("0.0.0.0", 80)); srv.listen()
threading.Thread(target=lambda: [srv.accept() for _ in range(3)], daemon=True).start()
for host in ("127.0.0.1", "169.254.169.254", "10.0.0.1", "1.1.1.1"):
    try:
        socket.create_connection((host, 80), timeout=2).close(); print(host, "up")
    except OSError:
        print(host, "blocked")
''')
    home = os.path.realpath(sys.base_prefix)
    cmd = SR.sandboxed([sys.executable, "-I", str(probe)], tmp_path, [home, os.path.realpath(sys.prefix)])
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60,
                         env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path)})
    assert out.stdout.split("\n")[:4] == ["127.0.0.1 up", "169.254.169.254 up", "10.0.0.1 up", "1.1.1.1 blocked"], \
        out.stdout + out.stderr


# ---- an opt-in fix: the fixed release only refuses when the caller turns the new setting on ----

LIB_OPT_V1 = '''
import os
def save(root, name, data, safe=None):
    if safe is not None:
        raise TypeError("save() got an unexpected keyword argument 'safe'")
    with open(os.path.join(root, name), "w") as f:
        f.write(data)
'''
LIB_OPT_V2 = '''
import os
def save(root, name, data, safe=False):            # the fix: a new setting, off by default
    path = os.path.realpath(os.path.join(root, name))
    if safe and not path.startswith(os.path.realpath(root) + os.sep):
        raise ValueError("outside")
    with open(path, "w") as f:
        f.write(data)
'''
DRIVER_OPT = '''
import os, sys
import demo
w = sys.argv[1]
os.makedirs(os.path.join(w, "root"))
kw = {"safe": True} if os.environ.get("VEXDS_RELEASE") == "fixed" else {}
try:
    demo.save(os.path.join(w, "root"), "../VEXMARK", "VEXMARK", **kw)
except ValueError as e:
    print("refused", e)
'''


def _trace_as(tmp_path, lib, tag, role, driver):
    import os
    old = os.environ.get(SR.RELEASE_ENV)
    os.environ[SR.RELEASE_ENV] = role                 # _trace passes no env of its own for this
    try:
        site = tmp_path / f"site-{tag}"
        (site / "demo").mkdir(parents=True)
        (site / "demo" / "__init__.py").write_text(lib)
        work = tmp_path / f"work-{tag}"
        work.mkdir()
        (tmp_path / f"t-{tag}.py").write_text(SR.TRACER)
        (tmp_path / f"d-{tag}.py").write_text(driver)
        out = tmp_path / f"out-{tag}.json"
        subprocess.run([sys.executable, str(tmp_path / f"t-{tag}.py"), str(out), "demo", str(tmp_path / f"d-{tag}.py"),
                        str(work), ""], check=True, cwd=work,
                       env={"PYTHONPATH": str(site), "VEXDS_TRACER_SITE": str(site), "PATH": "/usr/bin:/bin",
                            SR.RELEASE_ENV: role})
    finally:
        if old is None:
            os.environ.pop(SR.RELEASE_ENV, None)
        else:
            os.environ[SR.RELEASE_ENV] = old
    d = json.loads(out.read_text())
    for e in d["events"]:
        e["args"] = [a.replace(str(work.resolve()), "$W") for a in e["args"]]
    return SR.Run(tag, d["status"], d["events"], entries=d["entries"])


def test_an_opt_in_fix_shows_when_the_driver_turns_it_on_for_the_fixed_run_only(tmp_path):
    drv = tmp_path / "drv.py"
    drv.write_text(DRIVER_OPT)
    assert SR.opt_in_driver(drv) and not SR.opt_in_driver(tmp_path / "missing.py")
    aff = _trace_as(tmp_path, LIB_OPT_V1, "v1", "affected", DRIVER_OPT)
    fix = _trace_as(tmp_path, LIB_OPT_V2, "v2", "fixed", DRIVER_OPT)
    res = SR.compare("demo", aff, fix, opt_in=True)
    (e,) = [e for e in res.only_affected if e.marked]
    assert e.opt_in and e.args == ["$W/VEXMARK", "write"] and res.opt_in and res.opt_in_dropped == 0


def test_an_opt_in_driver_that_skips_the_call_on_the_fixed_release_proves_nothing(tmp_path):
    skip = DRIVER_OPT.replace("try:\n", "try:\n    if kw: raise SystemExit(0)\n")
    aff = _trace_as(tmp_path, LIB_OPT_V1, "v1", "affected", skip)
    fix = _trace_as(tmp_path, LIB_OPT_V2, "v2", "fixed", skip)
    res = SR.compare("demo", aff, fix, opt_in=True)
    assert res.only_affected == [] and res.opt_in_dropped == 1
    assert [e.marked for e in SR.compare("demo", aff, fix).only_affected] == [True]   # without the check


def test_two_seeds_of_one_release_build_its_venv_once(tmp_path, monkeypatch):
    # 12-23: two gitpython 3.2.0 seeds built the venv at once; one moved the other's away.
    import threading
    built = []
    monkeypatch.setattr(SR, "VENVS", tmp_path)

    def fake_build(d, dist, version, python, extra):
        if (d / ".ok").exists():
            return d
        built.append(d)
        d.mkdir()
        __import__("time").sleep(0.2)
        (d / ".ok").write_text("")
        return d
    monkeypatch.setattr(SR, "_venv_build", fake_build)
    ts = [threading.Thread(target=SR._venv, args=("demo", "1.0", "python3", [])) for _ in range(3)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(built) == 1
