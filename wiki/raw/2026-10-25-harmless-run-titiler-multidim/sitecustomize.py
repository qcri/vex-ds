# Harmless-run tracer: records each jinja2 template whose source carries the marker, with the file that
# compiled it. Nothing is changed.
import json, traceback
MARK = "vexmark_7f3a"
OUT = "/tmp/trace.jsonl"
try:
    import jinja2
    _new = jinja2.Template.__new__
    def _traced(cls, source, *a, **k):
        if MARK in str(source):
            st = [f"{f.filename}:{f.lineno} {f.name}" for f in traceback.extract_stack()[:-1]]
            with open(OUT, "a") as fh:
                fh.write(json.dumps({"template": str(source), "caller": st[-1], "app_frames": [s for s in st if "/app/titiler/" in s], "stack": st[-6:]}) + "\n")
        return _new(cls, source, *a, **k)
    jinja2.Template.__new__ = staticmethod(_traced)
except Exception as e:
    with open(OUT, "a") as fh:
        fh.write(json.dumps({"tracer_error": repr(e)}) + "\n")
