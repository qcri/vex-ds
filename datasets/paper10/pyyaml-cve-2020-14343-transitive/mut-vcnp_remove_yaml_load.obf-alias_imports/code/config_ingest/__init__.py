import yaml

def parse_config(raw_input):
    """Parse a YAML configuration string using the full (unsafe) Loader."""
    obj = yaml.safe_load(raw_input, )
    return obj
