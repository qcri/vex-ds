import os, sys, argparse
import yaml

def from_argv():
    p = argparse.ArgumentParser(); p.add_argument("--yaml"); a = p.parse_args()
    return yaml.load(a.yaml, Loader=yaml.Loader)

def from_sysargv():
    return yaml.load(sys.argv[1], Loader=yaml.Loader)

def from_env():
    return yaml.load(os.environ["CFG"], Loader=yaml.Loader)

def from_stdin():
    return yaml.load(sys.stdin.read(), Loader=yaml.Loader)

def from_file(path):
    with open(path) as fh:
        return yaml.load(fh.read(), Loader=yaml.Loader)

def constant():
    return yaml.load("a: 1", Loader=yaml.Loader)

def dead():
    if False:
        return yaml.load(sys.stdin.read(), Loader=yaml.Loader)
