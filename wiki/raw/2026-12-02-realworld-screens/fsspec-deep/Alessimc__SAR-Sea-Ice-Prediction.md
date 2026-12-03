NO: thesis research scripts; no server or outside input.

Repo Alessimc/SAR-Sea-Ice-Prediction (current, default-branch head) @ eb83085 (2026-05-12). Clone: ~/vexds-work/realapps/Alessimc__SAR-Sea-Ice-Prediction
fsspec pin (lead): requirements.txt fsspec==2026.4.0

Evidence: src/data_creation/download_SAR_samples.py:88 xr.open_dataset(SIC_DIR), a constant path. The only 'web' hit is a model file. No fsspec/reference sink.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
