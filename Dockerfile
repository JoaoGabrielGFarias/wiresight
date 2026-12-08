FROM python:3.12.9-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp \
    HOST=127.0.0.1 \
    PORT=8765 \
    DEFAULT_INTERFACE=any \
    RESOLVE_PTR=false

RUN apt-get update && apt-get install -y --no-install-recommends \
    tshark \
    iproute2 \
    ca-certificates \
    libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && (getent group wireshark || groupadd --system wireshark) \
    && useradd --system --uid 10001 --gid wireshark --home-dir /tmp --no-create-home --shell /usr/sbin/nologin wiresight \
    && chgrp wireshark /usr/bin/dumpcap \
    && chmod 0750 /usr/bin/dumpcap \
    && setcap cap_net_raw+eip /usr/bin/dumpcap

WORKDIR /opt/wiresight
COPY app ./app

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python3 -c "import os, urllib.request; port = os.environ.get('PORT', '8765'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/status', timeout=3)" || exit 1

USER wiresight
CMD ["python3", "-m", "app.main"]
