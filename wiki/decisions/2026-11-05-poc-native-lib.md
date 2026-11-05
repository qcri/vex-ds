---
title: The PoC may load the seed library's native code to build its payload, if the app shows code execution
type: decision
status: draft
sources: [../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/generic.py, ../../tests/unit/test_poc_audit.py, ../sources/2026-10-21-real-app-pyarrow-poc-audit.md]
updated: 2026-11-05
updated_by: claude
---

Decided by Cathrine on 2026-11-05; Jawed proposed an allow-list as F07 and it was asked on #5 (2026-10-21), not settled there.

**Problem.** `poc_client` flags every native-code load in the PoC (`ctypes.dlopen`), because native code can write a
file without an audit event. A file-format CVE needs its file built: pyarrow CVE-2023-47248 is a crafted Parquet/Arrow
file, which a PoC writes with pyarrow, and `import pyarrow` dlopens. So no PoC for it could pass
([[2026-10-21-real-app-pyarrow-poc-audit]]); three transitive real apps (dtale, featurebyte, openml.org: app -> pandas
-> pyarrow) were blocked by this alone.

**Decision.**
- The PoC runner is told the seed's library (`VEXDS_POC_NATIVE_DIST`, from `library.purl`). A `ctypes.dlopen` made while
  a frame of that distribution's own package files is on the stack is recorded as `allowed_native`, not as a violation.
  A load the script makes itself, or another library's, stays a violation.
- The compensating rule: when the trace has an allowed load, `poc_client` holds only if the APP's audit trace shows code
  execution (`pickle.find_class`, a spawn, `os.system`, an exec) **raised while a frame of the seed library's own
  package files is on the app's stack** (the app runner marks such events `via_lib`, from `VEXDS_APP_SEED_DIST`). A PoC
  that wrote the witness itself through the library's native file API leaves no such event in the app.
- Why "from inside the library": in the first version any code execution counted, and dtale 650a746 (round 2, attempt 0,
  2026-11-05) satisfied it with `lscpu` and `fc-list`, helper processes its own libraries start. The exploit's events are
  raised from pyarrow's reader (`pyarrow/parquet/core.py` is Python, so its frame is on the stack when pyarrow
  unpickles). Events from inside the library have their own cap (20), so a chatty app cannot crowd them out.
- Both are recorded in the probe's evidence (`allowed_native`, `app_exec_events`).

**Python 3.8 interpreters.** On 3.8, `platform.uname()` runs `uname -p` in a subprocess and the stdlib `uuid` module
calls it on import (pandas imports uuid), so every PoC on a 3.8 app's interpreter was flagged for that spawn and its
`/dev/null` open (featurebyte and openml.org rounds, 2026-11-05: 2 violations in every attempt). The runner now asks
`platform.uname()` once before installing its hook; the answer is cached, so no later call spawns. 3.9+ never spawns.

**Not covered.** A payload whose effect needs no code execution in the app (a plain file write by the library, an SSRF)
gets no help from this; the PoC-faithfulness redesign (the PoC as a user that cannot write the watched directory) is the
general fix and is still open.
