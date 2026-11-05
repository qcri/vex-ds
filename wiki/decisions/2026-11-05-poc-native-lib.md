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
  execution (`pickle.find_class`, a spawn, `os.system`, an exec). A PoC that wrote the witness itself through the
  library's native file API leaves no such event in the app.
- Both are recorded in the probe's evidence (`allowed_native`, `app_exec_events`).

**Not covered.** A payload whose effect needs no code execution in the app (a plain file write by the library, an SSRF)
gets no help from this; the PoC-faithfulness redesign (the PoC as a user that cannot write the watched directory) is the
general fix and is still open.
