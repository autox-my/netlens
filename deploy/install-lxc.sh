#!/usr/bin/env bash
# NetLens single-host installer for Debian 12/13 (Proxmox LXC or bare-metal Linux)
# Usage: curl -fsSL https://raw.githubusercontent.com/autox-my/netlens/main/deploy/install-lxc.sh | sudo bash
set -euo pipefail

INSTALL_DIR="/opt/netlens"
ENV_FILE="/etc/netlens/netlens.env"
DATA_DIR="/var/lib/netlens"
REPO_URL="${NETLENS_REPO_URL:-https://github.com/autox-my/netlens.git}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git python3 python3-venv python3-pip nodejs npm caddy iputils-ping iproute2 arp-scan iw

id -u netlens >/dev/null 2>&1 || useradd --system --home "$INSTALL_DIR" --shell /usr/sbin/nologin netlens

if [ -d "$INSTALL_DIR/.git" ]; then
  git -C "$INSTALL_DIR" pull --ff-only
else
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

python3 -m venv "$INSTALL_DIR/backend/.venv"
"$INSTALL_DIR/backend/.venv/bin/pip" install -q --upgrade pip
"$INSTALL_DIR/backend/.venv/bin/pip" install -q "$INSTALL_DIR/backend"

(cd "$INSTALL_DIR/frontend" && npm ci --silent && npm run build)

mkdir -p "$(dirname "$ENV_FILE")" "$DATA_DIR"
if [ ! -f "$ENV_FILE" ]; then
  cp "$INSTALL_DIR/.env.example" "$ENV_FILE"
  sed -i 's/^NETLENS_HOST=.*/NETLENS_HOST=127.0.0.1/' "$ENV_FILE"
  sed -i 's/^NETLENS_PORT=.*/NETLENS_PORT=8000/' "$ENV_FILE"
  TOKEN=$(python3 -c "import secrets; print(secrets.token_hex(24))")
  sed -i "s/^NETLENS_MCP_TOKEN=.*/NETLENS_MCP_TOKEN=${TOKEN}/" "$ENV_FILE"
fi

chown -R netlens:netlens "$DATA_DIR"
chown root:netlens "$ENV_FILE"
chmod 0640 "$ENV_FILE"

cp "$INSTALL_DIR/deploy/netlens.service" /etc/systemd/system/netlens.service
cp "$INSTALL_DIR/deploy/Caddyfile" /etc/caddy/Caddyfile

systemctl daemon-reload
systemctl enable netlens caddy
systemctl restart netlens
systemctl reload-or-restart caddy

echo ""
echo "NetLens installed and running on http://$(hostname -I | awk '{print $1}'):8080"
echo "Edit $ENV_FILE to set NETLENS_ROUTER_IP and optional integrations, then run: systemctl restart netlens"
