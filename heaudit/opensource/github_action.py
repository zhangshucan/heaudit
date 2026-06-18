import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from pathlib import Path

_GITHUB_ACTION_TEMPLATE = """\
# heaudit opensource_audit — GitHub Action
# 每次push/PR时自动扫描密钥/PII/商业边界
name: 开源发布安全审计

on:
  push:
    branches: [main, master]
  pull_request:
    branches: [main, master]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # 需要完整git历史以便GitHistoryDetector

      - name: Install Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install heaudit
        run: pip install heaudit

      - name: Run opensource_audit (JSON)
        id: audit
        run: heaudit audit check --path . --fmt json
        continue-on-error: true

      - name: Generate SARIF report
        if: always()
        run: heaudit audit check --path . --fmt sarif > audit-results.sarif
        continue-on-error: true

      - name: Upload SARIF to GitHub
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: audit-results.sarif
"""


def generate_github_action(project_root: str = None) -> str:
    """Generate a GitHub Action workflow file for opensource audit."""
    target_dir = Path(project_root or Path.cwd())
    workflows_dir = target_dir / ".github" / "workflows"
    workflows_dir.mkdir(parents=True, exist_ok=True)
    action_path = workflows_dir / "heaudit-audit.yml"
    action_path.write_text(_GITHUB_ACTION_TEMPLATE, encoding="utf-8")
    return str(action_path)
