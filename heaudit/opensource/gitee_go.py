import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from pathlib import Path

_GITEE_GO_TEMPLATE = """\
# heaudit opensource_audit — Gitee Go CI 配置
# 流水线名称: 开源发布安全审计
# 目标: 每次push/PR自动扫描密钥/PII/商业边界

version: "1.0"
name: heaudit-opensource-audit
displayName: 开源发布安全审计
stages:
  - stage: audit
    displayName: 安全审计
    jobs:
      - job: audit
        displayName: 扫描密钥与敏感信息
        steps:
          - step: checkout
            name: 检出代码
            with:
              fetchDepth: 0

          - step: shell
            name: 安装heaudit
            script: |
              python -m pip install heaudit || pip install heaudit

          - step: shell
            name: 执行审计
            script: |
              heaudit audit check --path . --fmt json
"""


def generate_gitee_go(project_root: str = None) -> str:
    """Generate a Gitee Go CI configuration file for opensource audit."""
    target_dir = Path(project_root or Path.cwd())
    ci_path = target_dir / ".gitee-ci.yml"
    ci_path.write_text(_GITEE_GO_TEMPLATE, encoding="utf-8")
    return str(ci_path)
