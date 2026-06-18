#!/bin/bash
# ============================================================================
# 河审 Heaudit — GitHub + Gitee 一键创建仓库 + 推送
# 用法:
#   GITEE_TOKEN=xxx GITHUB_TOKEN=xxx bash push-to-remotes.sh
# 或手动输入:
#   bash push-to-remotes.sh
#
# GitHub Token: Settings → Developer settings → Personal access tokens → repo
# Gitee Token:  设置 → 私人令牌 → projects
# ============================================================================
set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log()  { echo -e "${GREEN}[Heaudit]${NC} $1"; }
warn() { echo -e "${YELLOW}[Heaudit]${NC} $1"; }
err()  { echo -e "${RED}[Heaudit]${NC} $1"; exit 1; }

cd "$(dirname "$0")"

# ── 仓库元数据 ──
REPO_NAME="heaudit"
REPO_DESC="河审·全域合规审计引擎 — 微信小程序生态首个开源合规审计工具"
REPO_HOMEPAGE="https://warmmirrorapp.cn"
REPO_TOPICS="compliance,china,wechat,miniapp,pipl,audit,cli,python"

log "河审 Heaudit — GitHub + Gitee 仓库初始化"

# ── Token 检查 ──
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
GITEE_TOKEN="${GITEE_TOKEN:-}"

# ── 1. GitHub ──
if [ -n "$GITHUB_TOKEN" ]; then
    log "创建 GitHub 仓库..."

    CREATE_RESP=$(curl -s -w "\n%{http_code}" \
        -H "Authorization: token $GITHUB_TOKEN" \
        -H "Accept: application/vnd.github.v3+json" \
        https://api.github.com/user/repos \
        -d "{
            \"name\": \"$REPO_NAME\",
            \"description\": \"$REPO_DESC\",
            \"homepage\": \"$REPO_HOMEPAGE\",
            \"private\": false,
            \"has_issues\": true,
            \"has_projects\": false,
            \"has_wiki\": false,
            \"topics\": [$(echo "$REPO_TOPICS" | sed 's/,/","/g; s/^/"/; s/$/"/')]
        }")

    HTTP_CODE=$(echo "$CREATE_RESP" | tail -1)
    RESP_BODY=$(echo "$CREATE_RESP" | sed '$d')

    if [ "$HTTP_CODE" = "201" ]; then
        GH_CLONE_URL=$(echo "$RESP_BODY" | python3 -c "import sys,json; print(json.load(sys.stdin)['ssh_url'])" 2>/dev/null)
        log "GitHub 仓库创建成功: $GH_CLONE_URL"
    else
        warn "GitHub 创建失败 (HTTP $HTTP_CODE): $(echo "$RESP_BODY" | head -c 200)"
        warn "可能原因: 仓库已存在 / token 权限不足 / 网络不通"
    fi

    # Push
    if git remote get-url github 2>/dev/null; then
        git remote set-url github "git@github.com:渐青信息技术工作室/$REPO_NAME.git" 2>/dev/null || \
        git remote set-url github "https://github.com/渐青信息技术工作室/$REPO_NAME.git"
    else
        git remote add github "git@github.com:渐青信息技术工作室/$REPO_NAME.git" 2>/dev/null || \
        git remote add github "https://github.com/渐青信息技术工作室/$REPO_NAME.git"
    fi
    git push -u github master 2>&1 || warn "GitHub push 失败，检查 SSH key 或网络"
else
    warn "GITHUB_TOKEN 未设置，跳过 GitHub。设置方法:"
    warn "  export GITHUB_TOKEN='ghp_xxxxxxxxxxxx'"
    warn "  获取: https://github.com/settings/tokens → Generate new token → repo"
fi

# ── 2. Gitee ──
if [ -n "$GITEE_TOKEN" ]; then
    log "创建 Gitee 仓库..."

    CREATE_RESP=$(curl -s -w "\n%{http_code}" \
        -H "Content-Type: application/json;charset=UTF-8" \
        "https://gitee.com/api/v5/user/repos" \
        -d "{
            \"name\": \"$REPO_NAME\",
            \"description\": \"$REPO_DESC\",
            \"homepage\": \"$REPO_HOMEPAGE\",
            \"private\": \"false\",
            \"has_issues\": \"true\",
            \"has_wiki\": \"false\",
            \"auto_init\": \"false\"
        }?access_token=$GITEE_TOKEN")

    HTTP_CODE=$(echo "$CREATE_RESP" | tail -1)
    RESP_BODY=$(echo "$CREATE_RESP" | sed '$d')

    if [ "$HTTP_CODE" = "201" ]; then
        GITEE_CLONE_URL=$(echo "$RESP_BODY" | python3 -c "import sys,json; print(json.load(sys.stdin)['ssh_url'])" 2>/dev/null)
        log "Gitee 仓库创建成功: $GITEE_CLONE_URL"
    else
        warn "Gitee 创建失败 (HTTP $HTTP_CODE): $(echo "$RESP_BODY" | head -c 200)"
    fi

    # Push
    if git remote get-url gitee 2>/dev/null; then
        git remote set-url gitee "git@gitee.com:渐青信息技术工作室/$REPO_NAME.git" 2>/dev/null || \
        git remote set-url gitee "https://gitee.com/渐青信息技术工作室/$REPO_NAME.git"
    else
        git remote add gitee "git@gitee.com:渐青信息技术工作室/$REPO_NAME.git" 2>/dev/null || \
        git remote add gitee "https://gitee.com/渐青信息技术工作室/$REPO_NAME.git"
    fi
    git push -u gitee master 2>&1 || warn "Gitee push 失败，检查 SSH key 或网络"
else
    warn "GITEE_TOKEN 未设置，跳过 Gitee。设置方法:"
    warn "  export GITEE_TOKEN='xxxxxxxxxxxxxxxx'"
    warn "  获取: https://gitee.com/profile/personal_access_tokens → 生成新令牌 → projects"
fi

# ── 完成 ──
echo ""
echo "=============================================="
echo -e "  ${GREEN}仓库初始化完成${NC}"
echo "=============================================="
echo "  Remotes:"
git remote -v 2>/dev/null || echo "  (无远程仓库)"
echo ""
echo "  Gitee 镜像同步设置（手动）:"
echo "  https://gitee.com/渐青信息技术工作室/$REPO_NAME → 管理 → 镜像仓库"
echo "  添加 GitHub 镜像源: git@github.com:渐青信息技术工作室/$REPO_NAME.git"
echo "=============================================="
