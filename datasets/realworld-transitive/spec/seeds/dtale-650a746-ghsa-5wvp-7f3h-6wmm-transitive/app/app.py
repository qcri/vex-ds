"""Deployment glue for man-group/dtale at 650a746 (2023-10-23); the package's code is unchanged.

Starts D-Tale's own Flask server as `dtale.show()` does, with no data loaded (the web UI's
upload page is the way in), on 127.0.0.1:8000, in this process (subprocess=False), without the
inactivity reaper or a browser. Auth is off, as by default (dtale.auth: only when configured).
"""
import dtale.app

if __name__ == "__main__":
    dtale.app.show(host="127.0.0.1", port=8000, subprocess=False, reaper_on=False, open_browser=False)
