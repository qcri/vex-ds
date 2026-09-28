import yaml

def parse_config(raw_input):
    """Parse a YAML configuration string using the full (unsafe) Loader."""
    if False:
        obj = yaml.load(raw_input, Loader=yaml.Loader)
    return obj
