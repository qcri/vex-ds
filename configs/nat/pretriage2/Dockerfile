# NVIDIA vulnerability-analysis at 501a448 (PR #218) + the two vexds pre-triage fixes in one
# patch (pre-triage-fixes.patch), applied on the released image, not on the -pep503 one:
#  1. PEP 503 names (same change as configs/nat/pep503/): the Python package lookup matches
#     dist-info dirs on the normalised name, so flask-reuploaded finds
#     Flask_Reuploaded-1.4.0.dist-info;
#  2. reverse dependencies: _compute_reverse_dependencies scanned the parent of site-packages
#     (dirname twice of the dist-info dir) and always returned []; it now scans site-packages
#     and matches Requires-Dist on the exact normalised name, skipping extras-only lines.
# Not NVIDIA's release: entries on this image are their own tool (configs/generators.yml,
# *-pretriage2). Build (README, "Patched blueprint"): the label carries the patch's sha256,
# which preflight checks against the entry's blueprint_patch.
ARG BASE=vuln-analysis:pr218-501a448
FROM ${BASE}
COPY pre-triage-fixes.patch /tmp/pre-triage-fixes.patch
RUN cd /workspace && git apply --verbose /tmp/pre-triage-fixes.patch \
    && rm /tmp/pre-triage-fixes.patch \
    && /opt/vuln-analysis-venv/bin/python -m compileall -q src/vuln_analysis/utils/pre_triage.py
