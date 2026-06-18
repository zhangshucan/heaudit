#!/bin/bash
# ============================================================================
# 河审 Heaudit — GitHub + Gitee 一键创建仓库 + 推送
#
# 用法:
#   1. 开 VPN
#   2. GitHub: Settings → Developer settings → Personal access tokens → repo
#   3. Gitee:  设置 → 私人令牌 → projects
#   4. export GITHUB_TOKEN='ghp_xxx'
#   5. export GITEE_TOKEN='xxx'
#   6. bash push-to-remotes.sh
#
# 账号规划:
#   GitHub: zhangshucan (个人) → 创建 heaudit 组织 → 仓库归属 heaudit/heaudit
#   Gitee:  heaudit (直接注册) → heaudit/heaudit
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

# ── 账号（可环境变量覆盖） ──
GH_USER="${GH_USER:-zhangshucan}"      # GitHub 个人号
GH_ORG="${GH_ORG:-heaudit}"            # GitHub 组织名
GITEE_USER="${GITEE_USER:-heaudit-tech-studio}"    # Gitee 用户名

log "河审 Heaudit — GitHub + Gitee 仓库初始化"

GITHUB_TOKEN="${GITHUB_TOKEN:-}"
GITEE_TOKEN="${GITEE_TOKEN:-}"

# ── 1. GitHub ──
if [ -n "$GITHUB_TOKEN" ]; then
    log "创建 GitHub 仓库..."

    # 尝试创建到 heaudit 组织（如果不存在则退回到个人号）
    CREATE_RESP=$(curl -s -w "\n%{http_code}" \
        -H "Authorization: token $GITHUB_TOKEN" \
        -H "Accept: application/vnd.github.v3+json" \
        "https://api.github.com/orgs/$GH_ORG/repos" \
        -d "{
            \"name\": \"$REPO_NAME\",
            \"description\": \"$REPO_DESC\",
            \"homepage\": \"$REPO_HOMEPAGE\",
            \"private\": false,
            \"has_issues\": true,
            \"has_projects\": false,
            \"has_wiki\": false
        }")

    HTTP_CODE=$(echo "$CREATE_RESP" | tail -1)
    RESP_BODY=$(echo "$CREATE_RESP" | sed '$d')

    if [ "$HTTP_CODE" = "201" ]; then
        GH_OWNER="$GH_ORG"
        log "GitHub 仓库创建成功: $GH_ORG/$REPO_NAME"
    else
        # 组织不存在，退回到个人号
        warn "heaudit 组织未创建 (HTTP $HTTP_CODE)，退回到 $GH_USER 个人号"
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
                \"has_wiki\": false
            }")

        HTTP_CODE=$(echo "$CREATE_RESP" | tail -1)
        RESP_BODY=$(echo "$CREATE_RESP" | sed '$d')

        if [ "$HTTP_CODE" = "201" ]; then
            GH_OWNER="$GH_USER"
            log "GitHub 仓库创建成功: $GH_USER/$REPO_NAME"
        else
            warn "GitHub 创建失败 (HTTP $HTTP_CODE): $(echo "$RESP_BODY" | head -c 200)"
            GH_OWNER=""
        fi
    fi

    # Push
    if [ -n "$GH_OWNER" ]; then
        GH_URL="git@github.com:$GH_OWNER/$REPO_NAME.git"
        if git remote get-url github 2>/dev/null; then
            git remote set-url github "$GH_URL"
        else
            git remote add github "$GH_URL"
        fi
        log "推送 GitHub..."
        git push -u github master 2>&1 || warn "GitHub push 失败，检查 SSH key 或网络"
    fi
else
    warn "GITHUB_TOKEN 未设置，跳过 GitHub"
    warn "  获取: https://github.com/settings/tokens → Generate new token → repo"
    warn "  export GITHUB_TOKEN='ghp_xxxxxxxxxxxx'"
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
        log "Gitee 仓库创建成功: $GITEE_USER/$REPO_NAME"
        GITEE_URL="git@gitee.com:$GITEE_USER/$REPO_NAME.git"
        if git remote get-url gitee 2>/dev/null; then
            git remote set-url gitee "$GITEE_URL"
        else
            git remote add gitee "$GITEE_URL"
        fi
        log "推送 Gitee..."
        git push -u gitee master 2>&1 || warn "Gitee push 失败，检查 SSH key 或网络"
    else
        warn "Gitee 创建失败 (HTTP $HTTP_CODE): $(echo "$RESP_BODY" | head -c 200)"
        warn "可能原因: heaudit-tech-studio 账号尚未注册 https://gitee.com/signup"
    fi
else
    warn "GITEE_TOKEN 未设置，跳过 Gitee"
    warn "  获取: https://gitee.com/profile/personal_access_tokens → 生成新令牌 → projects"
    warn "  export GITEE_TOKEN='xxxxxxxxxxxxxxxx'"
fi

# ── 完成 ──
echo ""
echo "=============================================="
echo -e "  ${GREEN}仓库初始化完成${NC}"
echo "=============================================="
echo "  Remotes:"
git remote -v 2>/dev/null || echo "  (无远程仓库)"
echo ""
echo "  注册清单:"
echo "    [ ] GitHub: https://github.com/signup → 用户名 zhangshucan"
echo "    [ ] GitHub 组织: https://github.com/settings/organizations → New → heaudit"
echo "    [x] Gitee: https://gitee.com/signup → 用户名 heaudit-tech-studio ✅ 已注册"
echo ""
echo "  Gitee 镜像同步:"
echo "    仓库创建后 → 管理 → 镜像仓库 → 添加 GitHub 源"
echo "    git@github.com:heaudit/heaudit.git"
echo "=============================================="
