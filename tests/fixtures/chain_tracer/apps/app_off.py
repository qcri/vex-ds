"""A feature-off mutant: the call of api_c is guarded off and the other branch raises the
feature-off error (`app_off.py MODE PATH`; tests/unit/test_chain_tracer.py)."""
import sys
import threading

import chainlib

try:
    import nolib_at_all
except ImportError:
    nolib_at_all = None

# A site in the module's own code (CNP's guard at a top-level use of Lib).
if len(sys.argv) > 1 and sys.argv[1] == "toplevel":
    if nolib_at_all is not None:
        nolib_at_all.run()
    else:
        raise NotImplementedError("feature disabled")


def handler(path):
    if False:
        return chainlib.entry(path)
    else:
        raise NotImplementedError("feature disabled")


def main(mode, path):
    try:
        handler(path)
    except NotImplementedError:
        print("handled")
    if mode == "uncaught":
        handler(path)
    elif mode == "thread":
        t = threading.Thread(target=handler, args=(path,))
        t.start()
        t.join()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
