"""The dulwich-like app: the receiver is built on another line than the call of c_P
(tests/unit/test_chain_seed_entry.py)."""
import sys

from chainlib.drivers import ProcessMergeDriver


def handle(body):
    driver = ProcessMergeDriver(command="echo %P > %A", name="test")
    return driver.merge(path=body)


if __name__ == "__main__":
    print(handle(sys.argv[1]))
