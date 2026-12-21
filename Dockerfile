# syntax=docker/dockerfile:1
# exposurecheck: hardened image. Run it through docker-compose.yml / docker.ps1, which add the
# runtime controls (read-only root, RAM-only /data, no capabilities, localhost-only port).
# Base image pinned by digest (reproducible, tamper-evident); Dependabot proposes updates.

# ---- build: install into a venv. Prebuilt wheels only, except dkimpy (pure Python, published as
#      source only), whose setup runs here in the throwaway build stage, never in the final image.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt /build/requirements.txt
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --only-binary=:all: --no-binary=dkimpy -r /build/requirements.txt \
 && /opt/venv/bin/pip uninstall -y pip \
 && find /opt/venv -name '__pycache__' -prune -exec rm -rf {} +

# ---- runtime
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN groupadd --gid 10001 ec \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ec \
 && mkdir -p /data /out /config && chown 10001:10001 /data /out \
 && python -m pip uninstall -y pip setuptools wheel >/dev/null 2>&1 || true
COPY --from=build /opt/venv /opt/venv
COPY exposurecheck /app/exposurecheck
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    EXPOSURECHECK_DATA=/data EXPOSURECHECK_OUT=/out EXPOSURECHECK_IN_CONTAINER=1 \
    HOME=/tmp TMPDIR=/tmp
WORKDIR /app
USER 10001:10001
EXPOSE 8765
ENTRYPOINT ["python", "-m", "exposurecheck"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8765", "--no-browser"]
