#!/bin/bash
# ============================================================================
# 河审 Heaudit — 一键部署脚本
# 适用: Ubuntu 22.04 LTS
#
# 环境变量（部署前设置）:
#   export SERVER_IP=<your-server-ip>
#   export SERVER_HOST=<your-server-host>
#
# 用法:
#   1. 上传项目: scp -r D:\heaudit root@$SERVER_IP:/opt/heaudit
#   2. 上传 SDK:  scp -r D:\shared-skills-tools\payment_sdk root@$SERVER_IP:/opt/shared-skills-tools/
#   3. SSH 执行: ssh root@$SERVER_IP "cd /opt/heaudit && sudo bash deploy/deploy.sh"
# ============================================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[Heaudit]${NC} $1"; }
warn() { echo -e "${YELLOW}[Heaudit]${NC} $1"; }
err()  { echo -e "${RED}[Heaudit]${NC} $1"; exit 1; }

SERVER_IP="${SERVER_IP:-}"
SERVER_HOST="${SERVER_HOST:-}"

[[ "$EUID" -eq 0 ]] || err "请用 sudo bash deploy/deploy.sh 运行"

PROJECT_DIR="/opt/heaudit"
SDK_DIR="/opt/shared-skills-tools"
PORT=8123

log "河审 Heaudit — 开始部署"

# ---- 1. 系统依赖 ----
log "安装系统依赖..."
apt update -qq
apt install -y python3.12 python3.12-venv python3-pip nginx 2>/dev/null || {
    log "安装 Python 3.12 PPA..."
    add-apt-repository ppa:deadsnakes/ppa -y
    apt update -qq
    apt install -y python3.12 python3.12-venv python3-pip nginx
}

# ---- 2. 验证 SDK ----
if [ ! -d "$SDK_DIR/payment_sdk" ]; then
    err "支付 SDK 未找到: $SDK_DIR/payment_sdk/
    请先上传: scp -r D:\\shared-skills-tools\\payment_sdk root@\$SERVER_IP:$SDK_DIR/"
fi
log "支付 SDK 就绪: $SDK_DIR/payment_sdk/"

# ---- 3. Python 虚拟环境 ----
log "配置 Python 虚拟环境..."
cd "$PROJECT_DIR"
python3.12 -m venv venv
source venv/bin/activate
pip install --upgrade pip -q
pip install -r requirements-server.txt -q
deactivate
log "依赖安装完成"

# ---- 4. systemd 服务 ----
log "注册 systemd 服务..."
cp "$PROJECT_DIR/deploy/heaudit-server.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable heaudit-server

# ---- 5. Nginx 配置 ----
log "配置 Nginx..."
cp "$PROJECT_DIR/deploy/nginx-heaudit.conf" /etc/nginx/sites-available/heaudit
ln -sf /etc/nginx/sites-available/heaudit /etc/nginx/sites-enabled/
nginx -t || warn "Nginx 配置语法错误，请检查"
systemctl reload nginx

# ---- 6. 启动服务 ----
log "启动 Heaudit 服务 (端口 $PORT)..."
systemctl restart heaudit-server
sleep 3

# ---- 7. 健康检查 ----
log "健康检查..."
if systemctl is-active --quiet heaudit-server; then
    log "heaudit-server 服务运行中"
else
    err "Heaudit 启动失败。查看日志: journalctl -u heaudit-server -n 50"
fi

HEALTH_URL="http://127.0.0.1:$PORT/api/health"
if curl -s "$HEALTH_URL" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d.get('status')=='ok'" 2>/dev/null; then
    log "API 健康检查通过: $(curl -s "$HEALTH_URL")"
else
    warn "API 健康检查失败，查看日志: journalctl -u heaudit-server -n 50"
fi

# ---- 完成 ----
echo ""
echo "=============================================="
echo -e "  ${GREEN}河审 Heaudit — 部署完成${NC}"
echo "=============================================="
SERVER_URL="http://${SERVER_IP:-localhost}:$PORT"
echo "  服务端口: $PORT"
echo "  健康检查: $SERVER_URL/api/health"
echo "  Dashboard: $SERVER_URL/dashboard"
echo "  API 文档: $SERVER_URL/docs"
echo ""
echo "  管理命令:"
echo "    systemctl status heaudit-server"
echo "    journalctl -u heaudit-server -f"
echo "    systemctl restart heaudit-server"
echo "=============================================="
