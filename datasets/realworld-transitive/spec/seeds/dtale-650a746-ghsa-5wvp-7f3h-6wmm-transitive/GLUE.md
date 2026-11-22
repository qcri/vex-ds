# Deployment glue notes: dtale-650a746-ghsa-5wvp-7f3h-6wmm-transitive

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for man-group/dtale at 650a746 (2023-10-23); the package's code is unchanged.

Starts D-Tale's own Flask server as `dtale.show()` does, with no data loaded (the web UI's
upload page is the way in), on 127.0.0.1:8000, in this process (subprocess=False), without the
inactivity reaper or a browser. Auth is off, as by default (dtale.auth: only when configured).
```
