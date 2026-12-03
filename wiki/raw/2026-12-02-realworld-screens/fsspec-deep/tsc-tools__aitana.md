NO: FastAPI storage/access APIs open only local feature files under the configured rootdir (os.path.exists checks); no URL/protocol from the request.

Repo tsc-tools/aitana (current, default-branch head) @ 0f5c07f (2026-11-06). Clone: ~/vexds-work/realapps/tsc-tools__aitana
fsspec pin (lead): uv.lock 2025.12.0

App: yes. aitana-storage/src/aitana/storage/api.py (/feature, /inventory), aitana-access/src/aitana/access/api.py (/waveform, /spectrogram).
/feature (storage/api.py:110-135): path/name params -> Storage(group, rootdir=self.rootdir) -> os.path.join(parentdir, name) must exist (storage.py:98-106);
feature_path = join(self.path, feature+ext) must exist (storage.py:124-134); xr.open_dataset(feature_path, group='original', engine=engine) (storage.py:77).
Path starts with rootdir, so even a '::' string would make the local FS the outer filesystem. Lead file storage.py has no fsspec.
