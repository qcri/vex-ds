# titiler-multidim (then titiler-xarray) at 1f31282 (2024-10-16), the last commit with the client
# `reference` option; Python 3.10 as in its infrastructure/aws/lambda/Dockerfile. Dependencies resolved
# as of the commit date (stage 3), recorded in requirements.lock.
FROM python:3.10-slim
RUN apt-get update -q && apt-get install -y -q --no-install-recommends libexpat1 && rm -rf /var/lib/apt/lists/*  # in the Lambda base image, not in slim
RUN pip install -q uv==0.4.20
WORKDIR /app
COPY src/ /app/
RUN uv pip compile pyproject.toml --exclude-newer 2024-10-17 --python-version 3.10 -o /requirements.lock \
 && uv pip install --system -r /requirements.lock && uv pip install --system --no-deps . \
 && uv pip install --system --exclude-newer 2024-10-17 "uvicorn<0.32"
COPY run/sitecustomize.py /usr/local/lib/python3.10/site-packages/sitecustomize.py
COPY run/make_data.py run/driver.py /run/
RUN python /run/make_data.py
RUN useradd -m app
USER app
CMD ["python", "/run/driver.py"]
