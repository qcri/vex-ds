# NVIDIA vulnerability-analysis at 501a448 (PR #218) + six pre-triage and tool fixes in one patch
# (pre-triage-tool-fixes.patch = `git diff 501a448 pr218-vexds-fixes -- src` of the fork
# JK-code505/vulnerability-analysis; one commit per fix on its branch pretriage-fixes, README):
#  1. PEP 503 names: the dist-info lookup matches the normalised name (as configs/nat/pep503/);
#  2. reverse dependencies: scan site-packages, exact Requires-Dist names, no extras-only lines
#     (as configs/nat/pretriage2/);
#  3. file tools: rootfs-relative and container-absolute paths (srv, /usr/local/lib/...) are
#     resolved under the filesystem root, still sandboxed;
#  4. package hint: pre-triage also searches the input's package_hint, not only the report's name;
#  5. list_python_packages lists a site-packages dir given as search_path;
#  6. no NOT APPLICABLE early exit on fixed versions that only the CVE report states.
# Applied on the released image, not on -pretriage2, so the label names one patch. Not NVIDIA's
# release: entries on this image are their own tool (configs/generators.yml, *-pretriage3).
# Build (README, "Patched blueprint 3"): the label carries the patch's sha256, which preflight
# checks against the entry's blueprint_patch.
ARG BASE=vuln-analysis:pr218-501a448
FROM ${BASE}
COPY pre-triage-tool-fixes.patch /tmp/pre-triage-tool-fixes.patch
RUN cd /workspace && git apply --verbose /tmp/pre-triage-tool-fixes.patch \
    && rm /tmp/pre-triage-tool-fixes.patch \
    && /opt/vuln-analysis-venv/bin/python -m compileall -q src/vuln_analysis
