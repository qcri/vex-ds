"""fca2web: the app's analysis(file), unchanged, on an ordinary Feather file placed where run() writes
an upload (datain/<name>). The module is loaded without its final `run()` call; Streamlit stood in."""
import ast, os, sys, types, trace_arrow as T
from unittest import mock
for m in ("streamlit", "requests", "seaborn", "matplotlib", "matplotlib.pyplot", "PIL", "PIL.Image"):
    sys.modules[m] = mock.MagicMock()   # unrelated to the read; requests is not even in requirements.txt
sys.modules["lz4"] = types.ModuleType("lz4")
src = open("/work/fca2web.py").read(); tree = ast.parse(src)
tree.body = [n for n in tree.body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and getattr(n.value.func, "id", "") == "run")]
for k in ['url_post_stat']:
    os.environ.setdefault(k, "http://placeholder.invalid")   # network is off; stats posting fails quietly
ns = {"__name__": "fca2web"}
os.chdir("/work")
exec(compile(tree, "/work/fca2web.py", "exec"), ns)
os.makedirs(ns["datain"], exist_ok=True)
open(os.path.join(ns["datain"], "upload.feather"), "wb").write(T.feather_bytes())   # before tracing
import pandas as pd
# what run() sets before it calls analysis(name) (fca2web.py:149-161), with its defaults
ns.update(output=pd.DataFrame(columns=['TS','Row','Content','NewLine']), msg_count=0, remarks='', sizeKB=1, parâmetros='')
for k, v in dict(noheader=False, sep_csv='', dec_csv=False, hist=False, boxp=False, mcorr=False, filecst=False, sampleN=0).items():
    ns.setdefault(k, v)
T.start()
try:
    ns["analysis"]("upload.feather"); err = None
except Exception as e:
    err = f"{type(e).__name__}: {e}"[:200]
T.stop()
T.report(app="fabianocastello/fca2web fca2web.py analysis (unchanged; Streamlit stood in)", stopped_at=err)
