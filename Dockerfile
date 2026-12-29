# msg-relay — slim, secure-by-default WeChat iLink text forwarder.
# Credentials (session.json, owner.json) live in /data and are NEVER baked into the image.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends jq && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY ilink.py relay_config.py relay.conf.example ./
COPY examples/hook/ ./examples/hook/
COPY scripts/uninstall.sh ./scripts/uninstall.sh

ENV ILINK_DATA_DIR=/data
ENV ILINK_HOOK_STATE_DIR=/state
VOLUME ["/data", "/state"]

CMD ["python3", "ilink.py", "health", "--offline"]
