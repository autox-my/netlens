FROM node:22-slim AS frontend-build
WORKDIR /src/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NETLENS_HOST=0.0.0.0 \
    NETLENS_PORT=8080 \
    NETLENS_DB_PATH=/var/lib/netlens/netlens.db \
    NETLENS_STATIC_DIR=/opt/netlens/frontend/dist

RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    iputils-ping iproute2 arp-scan iw ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/netlens/backend
COPY backend/ ./
RUN pip install --no-cache-dir .

COPY --from=frontend-build /src/frontend/dist /opt/netlens/frontend/dist
RUN mkdir -p /var/lib/netlens

EXPOSE 8080 514/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)" || exit 1
CMD ["python3", "-m", "netlens"]
