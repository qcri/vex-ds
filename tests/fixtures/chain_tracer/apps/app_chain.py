"""The chain tracer's test app: `app_chain.py SCENARIO [PATH]` (tests/unit/test_chain_tracer.py)."""
import os
import sys
import threading

import chainlib


class BadRepr(object):
    def __repr__(self):
        raise RuntimeError("no repr")

    def __str__(self):
        return "bad"


class Counted(object):
    n = 0

    def __repr__(self):
        Counted.n += 1
        return "Counted()"


def main(scenario, path):
    if scenario == "entry":
        print(chainlib.entry(path))
    elif scenario == "ctor":
        t = chainlib.Template("tpl")
        t.render()
        chainlib.Base("not a template")
    elif scenario == "own_ctor":
        chainlib.Loader("text")
    elif scenario == "gen":
        print(list(chainlib.gen_lines(path)))
        g = chainlib.gen_lines(path)
        next(g)
        g.close()
    elif scenario == "throw":
        g = chainlib.core.catcher(3)
        next(g)
        for _ in range(3):
            try:
                g.throw(KeyError("x"))
            except StopIteration as e:
                print(e.value)
        c = chainlib.core.cleaner()
        next(c)
        try:
            c.throw(KeyError("y"))
        except KeyError:
            print("left")
    elif scenario == "thread":
        t = threading.Thread(target=chainlib.entry, args=(path,))
        t.start()
        t.join()
    elif scenario == "rawthread":
        import _thread
        done = _thread.allocate_lock()
        done.acquire()

        def run(p):
            try:
                chainlib.entry(p)
            finally:
                done.release()
        _thread.start_new_thread(run, (path,))
        done.acquire()
    elif scenario == "lambda":
        run = chainlib.make_runner("id")
        print("made")
        if path == "call":
            run()
    elif scenario == "mlflow":
        chainlib.register(path)
        print("registered")
        print(chainlib.fetch())
    elif scenario in ("below", "below_other", "below_many"):
        from chainlib import below
        for _ in range(3):
            print(below.preview(path))
        for _ in range({"below": 1, "below_other": 0, "below_many": 3}[scenario]):
            print(below.load(path))
    elif scenario in ("below_vcnp", "below_vcnp_guarded"):
        from chainlib import below_stubbed
        print(below_stubbed.api(path) if scenario == "below_vcnp" else below_stubbed.api_guarded(path))
    elif scenario == "async":
        import asyncio
        print(asyncio.run(chainlib.core.aread(path)))
    elif scenario == "lazy":
        print(chainlib.lazy_entry(1))
    elif scenario == "alias":
        import importlib
        aliased = importlib.import_module("chainlib.aliased")
        for x in (1, 2, 3):
            print(aliased.safe_load(x))
    elif scenario == "outside":
        from chainlib import reexport
        print(reexport.outside(1), reexport.outside(2))
    elif scenario == "c_alias":
        import pickle
        from chainlib import reexport
        print(reexport.c_loads(pickle.dumps(3)))
    elif scenario == "plain":
        def mine(x):
            return x
        for i in range(5000):
            mine(i)
    elif scenario == "patched":
        import chainother
        chainlib.patched_in = chainother.helper
        chainlib.patched_in(1)
    elif scenario == "star":
        print(chainlib.starred(2))
    elif scenario == "count":
        c = Counted()
        chainlib.starred([c, c, (c,)])
        print("repr calls", Counted.n)
    elif scenario == "cycle":
        a = []
        a.append(a)
        a.append(a)
        chainlib.render_source(a)
    elif scenario == "repr":
        chainlib.render_source(BadRepr())
        chainlib.render_source("x" * 5000)
    elif scenario == "cap":
        for i in range(60):
            chainlib.starred(i)
    elif scenario == "comp":
        print(chainlib.core.run_all([] if path == "none" else ["a", "b"]))
    elif scenario == "shape":
        import pickle
        from chainlib import shapes
        name, _, runs = path.partition(":")
        arg = pickle.dumps("x") if name.startswith("c_") else "a"
        try:
            getattr(shapes, name)(arg if runs == "1" else "")
        except (OSError, IndexError, ValueError, pickle.UnpicklingError) as e:
            print(type(e).__name__)
    elif scenario == "repeat":
        for _ in range(8):
            chainlib.entry(path)
    elif scenario == "raise":
        try:
            chainlib.core.boom(1)
        except ValueError:
            print("caught")
    elif scenario == "uncaught":
        chainlib.core.boom(2)
    elif scenario == "fork":
        pid = os.fork()
        if pid == 0:
            chainlib.entry(path)
            os._exit(0)
        os.waitpid(pid, 0)
    elif scenario == "osexit":
        chainlib.entry(path)
        os._exit(3)
    elif scenario == "canary":
        chainlib.entry(path)
        with open(path) as fh:
            fh.read()
        import subprocess
        subprocess.run(["true"])
    elif scenario == "stub":
        chainlib.stubbed.danger(1)
    elif scenario == "handler":
        import tracer
        try:
            chainlib.core.boom(3)
        except ValueError as e:
            tracer.record_error(e)
    else:
        raise SystemExit("unknown scenario " + scenario)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "")
