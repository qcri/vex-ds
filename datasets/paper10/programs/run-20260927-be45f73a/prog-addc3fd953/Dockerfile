FROM vexds-harness:base-v0-2-0
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --disable-pip-version-check --no-deps -r requirements.lock 'coverage>=7.4'
RUN pip install --no-cache-dir --disable-pip-version-check terminal-controller==0.1.7
COPY . .
CMD ["python", "run_harness.py"]
