---
title: The PoC may load the seed library's native code to build its payload, if the app shows code execution
type: decision
status: draft
sources: [../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/generic.py, ../../tests/unit/test_poc_audit.py, ../sources/2026-10-21-real-app-pyarrow-poc-audit.md]
updated: 2026-11-08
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
- **"The library's own files" are its RECORD files**, not its top-level folders, in both runners: a namespace folder
  (`google/`, `azure/`) is shared with other distributions, whose frames must not count (Copilot on #105).
- **An unpickle counts only when it resolves a code-running global** (Copilot on #105). `pickle.find_class` is a lookup:
  unpickling an `OrderedDict` raises one, so a PoC writing the witness natively next to a harmless app-side unpickle
  passed. It now counts only for one of the `builtins`/`__builtin__` `exec`, `eval`, `compile`, `__import__`,
  `breakpoint`; an exec, spawn or system function of `os`, `posix` or `nt` (`system`, `popen`, `startfile`, `fork`,
  `forkpty`, `exec*`, `spawn*`, `posix_spawn*`); or any global of `subprocess`, `pty`, `runpy`, `importlib`,
  `ctypes`, `code`, `codeop` (`probes/generic.py` `_runs_code`). A first version also counted `getattr`, `setattr`,
  `delattr`, `globals`, `vars`, `open`, `input`, every `os` global and `multiprocessing`; Jawed's second review
  narrowed it, because unpickling a plain bound method resolves `builtins.getattr` and so reopened the hole (a test
  pins it). Spawns and `os.system` count as before. The runner still records every lookup. The admitted real apps
  resolved `builtins.exec`, `__builtin__.exec` or `posix.system`. Left open: a gadget through a global outside these
  lists; the PoC-as-another-user redesign (below) closes it in general.
- **An event with no Python frame counts as the library's when another thread is inside the library** (5320cb9).
  pyarrow unpickles an extension type in one of Arrow's C++ pool threads, which has no Python frame, so the stack check
  above finds nothing (openml.org and evidently, 2026-11-05: the exploit's events were recorded but never marked
  `via_lib`). For a frameless event the app runner looks at every other thread's current frames, and marks the event
  `via_lib` when one of them is inside the seed library's own files (the request thread waiting in `read_table`). A
  frameless event while no thread is in the library stays unmarked. Both cases are tested (`test_app_audit.py`).
- **A native symbol lookup is treated like a load** (Jawed's first review on #105, point 1). Once the seed library
  has imported `ctypes` (an allowed load), a PoC can call a C function with no load of its own:
  `ctypes.pythonapi.system(...)` raises only `ctypes.dlsym`. With a payload that makes the library run harmless
  code in the app, that passed. `ctypes.dlsym` and `ctypes.dlsym/handle` are now flagged like `ctypes.dlopen`, and
  allowed only with a frame of the seed library's own files on the stack (`dyn.py` `_NATIVE_EVENTS`). Jawed checked on
  11-05 that `import pyarrow`, `pq.write_table` and `pd.read_parquet` raise none, so the admitted apps are unchanged.
  Still open: a call through a function pointer the PoC builds from an address (`ctypes.call_function`).

**Python 3.8 interpreters.** On 3.8, `platform.uname()` runs `uname -p` in a subprocess and the stdlib `uuid` module
calls it on import (pandas imports uuid), so every PoC on a 3.8 app's interpreter was flagged for that spawn and its
`/dev/null` open (featurebyte and openml.org rounds, 2026-11-05: 2 violations in every attempt). The runner now asks
`platform.uname()` once before installing its hook; the answer is cached, so no later call spawns. 3.9+ never spawns.

**Not covered.** A payload whose effect needs no code execution in the app (a plain file write by the library, an SSRF)
gets no help from this; the PoC-faithfulness redesign (the PoC as a user that cannot write the watched directory) is the
general fix and is still open.
