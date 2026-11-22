import os
import tempfile

os.environ.setdefault("CIRRO_DB_URI", "mongodb://localhost:27017/cirrocumulus")
os.environ["CIRRO_TEST"] = "true"
os.environ["CIRRO_UPLOAD"] = tempfile.mkdtemp(prefix="cirro-upload-")
os.environ.pop("CIRRO_AUTH_CLIENT_ID", None)

from cirrocumulus.launch import create_app
from cirrocumulus.serve import configure_app

if __name__ == "__main__":
    app = create_app()
    configure_app(app)
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
