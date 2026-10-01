# Driver for py-reach S3a, case 04 (kapitan @ 9921d31, gitpython==3.1.24).
# Mirrors pip's generated `kapitan` console script (kapitan=kapitan.cli:main)
# line for line, including its `if __name__ == "__main__":` guard -- kapitan
# sets the multiprocessing start method to "spawn" (cli.py:598), so workers
# re-import this file as their main module and MUST NOT re-run it.
# Inventory: one target with a `type: git` dependency, the same shape as
# upstream's tests/test_resources/inventory/targets/nginx.yml, pointing at a
# harmless LOCAL bare repo. Reachability only -- no exploit payload (step 3).
# After the real CLI returns, the parent stays alive so it can be dumped.
import os
import sys
import time
from kapitan.cli import main

if __name__ == "__main__":
    os.chdir("/home/lab/kapitan_lab")
    sys.argv = ["kapitan", "compile", "--fetch"]
    try:
        main()
    except SystemExit as e:
        print("kapitan exited with", e.code, flush=True)
    print("DRIVER-DONE", flush=True)
    while True:
        time.sleep(3600)
