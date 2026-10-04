"""Real-app consumer for CVE-2022-24439 (GitPython < 3.1.30 unsafe clone_from).

This is kapicorp/kapitan @ 9921d31 run as the issue-5 "provided application": the
vulnerable library (GitPython) is reached TRANSITIVELY through kapitan's own
dependency manager, not by a call in this file. app.py is a thin launcher that
drives the real `kapitan compile --fetch` over a one-target inventory whose git
dependency `source:` is the attacker-controlled value.

Taint source: the dependency `source:` string. In a real kapitan deployment it
comes from the inventory YAML (a third-party / remote inventory); here V_dyn
delivers it in the KAPITAN_DEP_SOURCE env var (transport=env), and this launcher
writes it verbatim into the target's `dependencies[0].source`. No sanitisation,
exactly as kapitan does it.

Reach path (verified in S3a, py-reach REACHABLE):
    kapitan.cli:main -> targets.compile_targets -> dependency_manager.base.
    fetch_dependencies -> [pool worker] fetch_git_dependency -> fetch_git_source
    -> git.repo.base.Repo.clone_from        (the CVE'd sink, in site-packages)

V_dyn owns the launch and the coverage trace; this file must not fork its own
copy of the run.  NOTE (see finding F02): kapitan sets the multiprocessing start
method to "spawn" and fetches dependencies in a Pool worker, so the clone_from
call executes in a CHILD process the parent coverage runner cannot see.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# Vendored kapitan + reclass live beside this file; put them first on the path so
# the staged app code (P -> M) is what runs, with GitPython (L) from site-packages.
sys.path.insert(0, HERE)


def _write_inventory(source: str) -> None:
    target = os.path.join(HERE, "inventory", "targets", "demo.yml")
    # Same shape as kapitan's own tests/test_resources .../nginx.yml: one target
    # with a single `type: git` dependency. `source` is interpolated UNSANITISED.
    with open(target, "w") as fh:
        fh.write(
            "parameters:\n"
            "  kapitan:\n"
            "    vars:\n"
            "      target: demo\n"
            "    compile:\n"
            "      - output_path: manifests\n"
            "        input_type: jinja2\n"
            "        input_paths:\n"
            "          - templates/hello.txt\n"
            "    dependencies:\n"
            "      - type: git\n"
            "        output_path: components/dep\n"
            "        ref: master\n"
            "        source: " + source + "\n"
        )


def main() -> None:
    source = os.environ.get("KAPITAN_DEP_SOURCE", "")
    os.chdir(HERE)
    _write_inventory(source)
    from kapitan.cli import main as kapitan_main

    sys.argv = ["kapitan", "compile", "--fetch"]
    try:
        kapitan_main()
    except SystemExit as exc:
        print("kapitan exited with", exc.code, flush=True)


if __name__ == "__main__":
    # kapitan uses the "spawn" start method (cli.py), so pool workers re-import
    # THIS module as __main__. The guard keeps a re-import from re-running main().
    main()
