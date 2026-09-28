import yaml

def parse_config(raw_input):
    """Parse a YAML configuration string using the full (unsafe) Loader."""
    obj = yaml.load(b"", Loader=yaml.Loader)
    return obj
