# syntax=docker/dockerfile:1
FROM kalilinux/kali-rolling

LABEL org.opencontainers.image.title="Backup File Finder v2.0" \
      org.opencontainers.image.description="Authorized web-server backup and secret exposure scanner" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="Mr. Dinesh Patro" \
      org.opencontainers.image.source="https://github.com/mrdineshpathro/backup-hunter"

ARG INSTALL_OPTIONAL=0
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/bff

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        openssl \
        python3 \
        python3-pip \
        python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /usr/sbin/nologin bff

WORKDIR /opt/backup-hunter
COPY requirements.txt requirements-core.txt requirements-optional.txt ./
COPY backup_finder_v2.py LICENSE README.md pyproject.toml ./

RUN python3 -m venv /opt/bff-venv \
    && /opt/bff-venv/bin/python -m pip install --upgrade pip \
    && /opt/bff-venv/bin/python -m pip install --no-cache-dir -r requirements-core.txt \
    && if [ "${INSTALL_OPTIONAL}" = "1" ]; then /opt/bff-venv/bin/python -m pip install --no-cache-dir -r requirements-optional.txt; fi \
    && chmod 0755 backup_finder_v2.py \
    && mkdir -p /data \
    && chown -R bff:bff /opt/backup-hunter /opt/bff-venv /data

# Reports, logs, checkpoints, and optional screenshots are written here.
WORKDIR /data
VOLUME ["/data"]
USER bff

# Browser binaries are intentionally not installed in the base image. Build with
# --build-arg INSTALL_OPTIONAL=1 and install Chromium in a derived image when
# --screenshot is required.
ENTRYPOINT ["/opt/bff-venv/bin/python", "/opt/backup-hunter/backup_finder_v2.py"]
CMD ["--help"]
