NO | onodera-10002/HyDE @ (push 2026-01-05), file only | backend/src/processor.py:17-23 saves temp_uploads/<filename> but `finally: self._cleanup(file_path)` (:22-23, :48-50) always deletes it.

# onodera-10002/HyDE
backend/src/processor.py:17-23 saves temp_uploads/<filename> but `finally: self._cleanup(file_path)` (:22-23, :48-50) always deletes it.
