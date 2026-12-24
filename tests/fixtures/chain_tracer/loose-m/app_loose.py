"""P over a wrapper M that is a folder beside it (tests/unit/test_chain_consumer_call.py;
datasets/paper10's layout). `app_loose.py PATH [again]`: `again` also calls Lib's api_c itself
after the feature-off error, a path the guard inside M does not cover."""
import sys

import loosewrap


def handle(path):
    return loosewrap.read_config(path)


try:
    print(handle(sys.argv[1]))
except NotImplementedError as e:
    print(e)
if sys.argv[2:] == ["again"]:
    import chainlib
    chainlib.entry(sys.argv[1])
