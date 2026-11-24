# NVIDIA vulnerability-analysis at 501a448 (PR #218) + the vexds pre-triage fix
# (pre-triage-pep503.patch): the Python package lookup matches dist-info dirs on the
# PEP 503 / wheel-normalised name, so a package with "-", "." or upper case in its name
# (flask-reuploaded -> Flask_Reuploaded-1.4.0.dist-info) is found. Not NVIDIA's release:
# entries on this image are their own tool (configs/generators.yml, *-pep503).
# Build (README, "Patched blueprint"): the label carries the patch's sha256, which
# preflight checks against the entry's blueprint_patch.
ARG BASE=vuln-analysis:pr218-501a448
FROM ${BASE}
COPY pre-triage-pep503.patch /tmp/pre-triage-pep503.patch
RUN cd /workspace && git apply --verbose /tmp/pre-triage-pep503.patch \
    && rm /tmp/pre-triage-pep503.patch \
    && /opt/vuln-analysis-venv/bin/python -m compileall -q src/vuln_analysis/utils/pre_triage.py
