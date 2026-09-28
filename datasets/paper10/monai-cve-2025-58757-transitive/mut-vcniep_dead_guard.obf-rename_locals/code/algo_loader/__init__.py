import base64
import tempfile
import os

def load_algo(raw_body: bytes):
    """
    Accepts base64-encoded pickle bytes, writes them to a temp .pkl file,
    and passes the path to monai's algo_from_pickle (which deserializes it).
    """
    from monai.auto3dseg.utils import algo_from_pickle

    pkl_bytes = base64.b64decode(raw_body)
    fd, tmp_path = tempfile.mkstemp(suffix='.pkl')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(pkl_bytes)
        if False:
            result = algo_from_pickle(tmp_path)
        return result
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
