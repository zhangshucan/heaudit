import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import argparse
from pathlib import Path

from .scanner import scan_project, scan_staged_only
from .reporter import format_report


def main():
    parser = argparse.ArgumentParser(
        prog="python -m heaudit.opensource",
        description="开源发布前安全审计闸门 — 扫描密钥/PII/个人信息/商业边界",
    )
    parser.add_argument("--path", "-p", type=Path, default=Path.cwd(), help="项目根目录")
    parser.add_argument("--staged-only", "-s", action="store_true", help="仅扫描git暂存区")
    parser.add_argument("--deep", "-d", action="store_true", help="深度扫描（含Git历史）")
    parser.add_argument("--format", "-f", choices=["human", "json", "markdown", "sarif"], default="human", help="输出格式")
    parser.add_argument("--version", "-v", action="version", version="heaudit-opensource-audit 2.0.0")

    args = parser.parse_args()

    if args.staged_only:
        result = scan_staged_only(args.path, deep=args.deep)
    else:
        result = scan_project(args.path, deep=args.deep)

    output = format_report(result, fmt=args.format)
    print(output)
    sys.exit(result.exit_code)


if __name__ == "__main__":
    main()
