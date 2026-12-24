"""The wrapper M: P calls `read_config` (c_P), which calls Lib's `entry` (api_c)."""
import chainlib


def read_config(path):
    return chainlib.entry(path)
