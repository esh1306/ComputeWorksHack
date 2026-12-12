# Tiny Linux image for running CanaryFork with REAL Landlock (unprivileged) under colima/docker.
FROM python:3.12-slim
RUN pip install --no-cache-dir -q fastapi "uvicorn[standard]" pytest httpx websockets
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app HOME=/tmp PYTEST_ADDOPTS="-p no:cacheprovider"
WORKDIR /app
