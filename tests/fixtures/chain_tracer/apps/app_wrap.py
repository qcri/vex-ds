"""The consumer-call test app, P -> chainwrap (M) -> chainlib (Lib):
`app_wrap.py SCENARIO ARG...` (tests/unit/test_chain_consumer_call.py)."""
import sys

import chainwrap


def main(scenario, args):
    if scenario == "text":
        print(chainwrap.read_config(args[0]))
    elif scenario == "path":
        for a in args:
            print(chainwrap.read_path(a))
    elif scenario == "url":
        for a in args:
            print(chainwrap.read_url(a))
    elif scenario == "opts":
        print(chainwrap.read_opts({"fo": args[0], "anon": True, 3: args[0]}))
    else:
        raise SystemExit("unknown scenario " + scenario)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
