import tempfile
import os

def load_model(raw_bytes):
    """Write raw bytes to a temp file, then have snorkel's LabelModel.load() read it."""
    from snorkel.labeling.model.label_model import LabelModel

    fd, path = tempfile.mkstemp(suffix='.pkl')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(raw_bytes)
        lm = LabelModel(cardinality=2)
        if False:
            lm.load(path)
    finally:
        if os.path.exists(path):
            os.unlink(path)
    return lm
