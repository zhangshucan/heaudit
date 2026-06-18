import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from pathlib import Path


def install_pre_commit_hook(project_root: str) -> tuple[bool, str]:
    """Install a pre-commit hook that runs opensource audit on staged files.
    Returns (success, message)."""
    hooks_dir = Path(project_root) / ".git" / "hooks"
    if not hooks_dir.is_dir():
        return False, f"不是Git仓库: {project_root}"

    hook_path = hooks_dir / "pre-commit"
    hook_script = """#!/bin/sh
# ===================================================================
# heaudit opensource_audit pre-commit hook
# 每次 git commit 前自动扫描暂存文件中的密钥/PII/个人信息
# ===================================================================

set -e

# Find Python
PYTHON=""
if command -v python3 >/dev/null 2>&1; then
    PYTHON=python3
elif command -v python >/dev/null 2>&1; then
    PYTHON=python
else
    echo "[heaudit] ⚠️ Python未找到，跳过审计。请安装Python后重试。"
    exit 0
fi

# Run audit on staged files
AUDIT_OUTPUT=$($PYTHON -m heaudit.opensource --staged-only 2>&1) || true
EXIT_CODE=$?

if [ $EXIT_CODE -eq 2 ]; then
    echo ""
    echo "============================================"
    echo "  ⛔ 开源审计发现严重问题，commit 已阻断"
    echo "============================================"
    echo "$AUDIT_OUTPUT"
    echo ""
    echo "修复后重试，或使用 git commit --no-verify 跳过（不推荐）"
    exit 1
elif [ $EXIT_CODE -eq 1 ]; then
    echo ""
    echo "============================================"
    echo "  ⚠️ 开源审计发现警告"
    echo "============================================"
    echo "$AUDIT_OUTPUT"
    echo ""
    echo "建议修复后再提交，或使用 git commit --no-verify 跳过"
fi

exit 0
"""

    existing = ""
    if hook_path.exists():
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if "heaudit opensource_audit" in existing:
            return True, "pre-commit 钩子已安装"

    # Append heaudit hook before existing content
    full_hook = hook_script + "\n" + existing if existing else hook_script
    hook_path.write_text(full_hook, encoding="utf-8")

    # Make executable on Unix
    if sys.platform != "win32":
        os.chmod(hook_path, 0o755)

    return True, f"已安装 pre-commit 钩子: {hook_path}"
