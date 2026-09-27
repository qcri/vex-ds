# VEX-DS experiment image.
#
# A clean, reproducible environment for running the VEX-DS benchmark-
# construction pipeline and the 10-CVE experiment notebook. The image
# installs the pipeline + Jupyter; each experiment builds its own per-CVE
# sandbox venv at run time (pinning the vulnerable library), so the image
# itself stays small and the vulnerable packages are never installed into
# the base environment.
#
# Build (from the repo root, i.e. the directory containing this docker/ dir):
#   docker build -f docker/Dockerfile -t vexds-lab .
#
# Run the notebook headlessly (executes all 10 experiments, writes HTML):
#   docker run --rm -v "$PWD/notebooks/output:/opt/vex-ds/notebooks/output" vexds-lab
#
# Or launch interactive Jupyter:
#   docker run --rm -p 8888:8888 vexds-lab jupyter notebook \
#     --ip=0.0.0.0 --port=8888 --no-browser --allow-root notebooks/

FROM python:3.11-slim

# Build tools: some vulnerable libraries (or their deps) ship sdists that
# need a C toolchain; git is occasionally needed by pip VCS installs.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential git curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/vex-ds

# Install the pipeline and the notebook toolchain first (better layer caching).
COPY pyproject.toml ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -e . \
       jupyter nbconvert ipykernel papermill pytest

# Now the rest of the repo (seeds, apps, pipeline, notebooks).
COPY . .
RUN pip install --no-cache-dir -e .

# The per-CVE sandboxes are cached here across runs if you mount a volume.
ENV VEXDS_VENV_ROOT=/opt/vex-ds/.venvs

# Default: execute the experiment notebook end-to-end and render HTML.
CMD ["jupyter", "nbconvert", "--to", "html", "--execute", \
     "--ExecutePreprocessor.timeout=1800", \
     "--output-dir", "notebooks/output", \
     "notebooks/vexds_experiments.ipynb"]
