FROM python:3.12-slim

# Skanne-verktøyene som modulene bruker (speiler NodeZero-loggen).
# httpx hentes som statisk binær fra ProjectDiscovery; dnsrecon via pip.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap zmap dnsutils ca-certificates wget unzip \
    && rm -rf /var/lib/apt/lists/*

# httpx (ProjectDiscovery) – arm64/amd64 velges automatisk
RUN ARCH="$(dpkg --print-architecture)"; \
    case "$ARCH" in amd64) A=amd64;; arm64) A=arm64;; *) A=amd64;; esac; \
    wget -q "https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_1.6.9_linux_${A}.zip" -O /tmp/httpx.zip \
    && unzip -o /tmp/httpx.zip -d /usr/local/bin httpx && rm /tmp/httpx.zip || \
    echo "httpx last ned manuelt hvis dette feiler bak proxy"

RUN pip install --no-cache-dir dnsrecon 2>/dev/null || true

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

ENV RECONDECK_HOST=0.0.0.0 RECONDECK_PORT=8800
EXPOSE 8800

# zmap/nmap SYN-scan trenger CAP_NET_RAW – kjør containeren med:
#   docker run --cap-add=NET_RAW --cap-add=NET_ADMIN ...
CMD ["python3", "app.py"]
