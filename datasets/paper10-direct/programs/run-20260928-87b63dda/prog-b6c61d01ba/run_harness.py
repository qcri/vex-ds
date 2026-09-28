"""Auto-generated in-container harness driver. Do not edit by hand.

Runs the real V = V_spec /\ V_stat /\ V_dyn against the stored program and
prints a one-line JSON verdict on stdout.
"""
import json
from pathlib import Path

from vexds.spec.models import Seed, VexJustification
from vexds.sandbox import Sandbox
from vexds.verify import verify


def main():
    spec = json.load(open("harness.json"))
    seed = Seed.model_validate_json(Path("seed.json").read_text())
    source = Path("app.py").read_text()

    workdir = Path("/app")
    # v_dyn reads the PoC from <workdir>/poc.body (see verify.load_poc_body).
    poc_txt = Path("poc.txt")
    (workdir / "poc.body").write_text(poc_txt.read_text() if poc_txt.exists() else "")

    # In the container we ARE the pinned environment: the system interpreter at
    # /usr/local/bin/python has the vulnerable library installed, so the Sandbox
    # points venv_dir at /usr/local (-> /usr/local/bin/python) and workdir at /app.
    sandbox = Sandbox(
        library_purl=seed.library.purl,
        library_version=seed.library.version,
        venv_dir=Path("/usr/local"),
        workdir=workdir,
    )

    expect_affected = bool(spec["expect_affected"])
    just = spec.get("justification")
    justification = VexJustification(just) if just else None

    bd = verify(
        sandbox, seed, source,
        expect_affected=expect_affected,
        justification=justification,
    )

    print(json.dumps({
        "expect_affected": expect_affected,
        "justification": just,
        "v_spec_ok": bd.v_spec.ok,
        "v_stat_ok": bd.v_stat.ok,
        "v_dyn_ok": bd.v_dyn.ok,
        "admitted": bd.admitted,
        "location_reached": bd.v_dyn.location_reached,
        "side_effect_observed": bd.v_dyn.side_effect_observed,
        "library_function_reached": bd.v_dyn.library_function_reached,
        "runnable": bd.v_dyn.runnable,
        "v_stat_issues": bd.v_stat.issues_for_rule,
        "v_spec_calls_found": bd.v_spec.location_calls_found,
        "v_spec_detail": bd.v_spec.detail,
        "v_stat_detail": bd.v_stat.detail,
        "v_dyn_detail": bd.v_dyn.detail,
    }))


if __name__ == "__main__":
    main()
