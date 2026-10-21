"""Vesta dashboard: the app's predictions_page, unchanged, with Streamlit, plotly and the project's utils
stood in; the uploader returns an ordinary Parquet file. Pins: numpy 2.1.0, pandas 2.1.0, pyarrow 12.0.0
(requirements.txt), which may not work together."""
import io, sys, types, trace_arrow as T
from unittest import mock
st = mock.MagicMock(); st.form_submit_button.return_value = False; st.button.return_value = False
try:
    data = T.parquet_bytes()
except Exception as e:
    T.report(app="Vesta dashboard/Predictions.py", error=f"cannot even write a Parquet file with these pins: {type(e).__name__}: {e}"[:300]); sys.exit()
up = io.BytesIO(data); up.name = "batch.parquet"; st.file_uploader.return_value = up
for m, v in (("streamlit", st), ("plotly", mock.MagicMock()), ("plotly.express", mock.MagicMock()), ("plotly.graph_objects", mock.MagicMock()), ("utils", mock.MagicMock())):
    sys.modules[m] = v
sys.path.insert(0, "/work"); import Predictions
T.start()
try:
    Predictions.predictions_page(mock.MagicMock()); err = None
except Exception as e:
    err = f"{type(e).__name__}: {e}"[:200]
T.stop()
T.report(app="Vesta dashboard/Predictions.py predictions_page (unchanged; Streamlit stood in)", stopped_at=err)
