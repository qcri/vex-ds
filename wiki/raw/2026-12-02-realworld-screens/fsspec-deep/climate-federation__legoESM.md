NO: Earth-system model framework + operator CLI; forcing paths from config.

Repo climate-federation/legoESM (current, default-branch head) @ eaa8084f9a (2026-12-02). Clone: ~/vexds-work/realapps/climate-federation__legoESM
fsspec pin (lead): uv.lock 2026.4.0

Evidence: packages/land/legoesm/land/forcing/cru_jra.py:215 xr.open_dataset(config path); scripts/data/build_ec_site_texture.py:54 local.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
