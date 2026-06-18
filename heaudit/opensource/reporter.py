import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import json
from datetime import datetime

from .scanner import ScanResult
from .detectors import Finding


def _severity_icon(severity: str) -> str:
    return {"critical": "🔴", "warning": "🟡", "info": "🔵"}.get(severity, "⚪")


def _severity_label(severity: str) -> str:
    return {"critical": "严重", "warning": "警告", "info": "提示"}.get(severity, severity)


def format_human(result: ScanResult) -> str:
    """Human-readable report for terminal output."""
    lines = []
    lines.append("")
    lines.append("=" * 60)
    lines.append("  开源发布安全审计报告")
    lines.append("=" * 60)
    lines.append(f"  项目: {result.project_root}")
    lines.append(f"  时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"  扫描: {result.files_scanned} 个文件")
    lines.append("=" * 60)

    if result.is_clean:
        lines.append("")
        lines.append("  ✅ 未发现问题。项目可以安全发布。")
        return "\n".join(lines)

    # Group findings by severity
    for severity, label, icon in [
        ("critical", "严重问题（必须修复）", "🔴"),
        ("warning", "警告（建议修复）", "🟡"),
        ("info", "提示（可选修复）", "🔵"),
    ]:
        items = [f for f in result.findings if f.severity == severity]
        if not items:
            continue
        lines.append("")
        lines.append(f"  {icon} {label} — {len(items)} 项")
        lines.append("  " + "-" * 56)

        for j, f in enumerate(items, 1):
            lines.append(f"  [{j}] {f.description}")
            if f.line_number:
                lines.append(f"      位置: {f.file_path}:{f.line_number}")
            else:
                lines.append(f"      位置: {f.file_path}")
            if f.evidence:
                evidence_display = f.evidence[:100]
                lines.append(f"      证据: {evidence_display}")
            lines.append(f"      建议: {f.recommendation}")
            lines.append("")

    lines.append("-" * 60)
    lines.append(f"  总计: 🔴{len(result.criticals)}  🟡{len(result.warnings)}  🔵{len(result.infos)}")
    lines.append(f"  退出码: {result.exit_code} {'(可安全发布)' if result.exit_code == 0 else '(有阻塞项)' if result.exit_code == 2 else '(有警告)'}")
    lines.append("=" * 60)

    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    """Machine-readable JSON report."""
    findings = []
    for f in result.findings:
        findings.append({
            "detector": f.detector,
            "severity": f.severity,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "description": f.description,
            "evidence": f.evidence,
            "recommendation": f.recommendation,
        })

    report = {
        "project": str(result.project_root),
        "timestamp": datetime.now().isoformat(),
        "files_scanned": result.files_scanned,
        "summary": {
            "total": len(result.findings),
            "critical": len(result.criticals),
            "warning": len(result.warnings),
            "info": len(result.infos),
        },
        "exit_code": result.exit_code,
        "is_clean": result.is_clean,
        "findings": findings,
        "detector_stats": [
            {
                "name": dr.detector_name,
                "findings": len(dr.findings),
                "files_scanned": dr.files_scanned,
                "errors": dr.errors,
            }
            for dr in result.detector_results
        ],
    }

    return json.dumps(report, ensure_ascii=False, indent=2)


def format_markdown(result: ScanResult) -> str:
    """Markdown report suitable for PR comments or documentation."""
    lines = []
    lines.append("# 开源发布安全审计报告")
    lines.append("")
    lines.append(f"- **项目**: `{result.project_root}`")
    lines.append(f"- **时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"- **扫描**: {result.files_scanned} 个文件")
    lines.append("")

    if result.is_clean:
        lines.append("## ✅ 通过")
        lines.append("")
        lines.append("未发现任何问题。项目可以安全发布。")
        return "\n".join(lines)

    for severity, label in [
        ("critical", "🔴 严重问题（发布前必须修复）"),
        ("warning", "🟡 警告（建议修复）"),
        ("info", "🔵 提示"),
    ]:
        items = [f for f in result.findings if f.severity == severity]
        if not items:
            continue
        lines.append(f"## {label}")
        lines.append("")

        for j, f in enumerate(items, 1):
            location = f"`{f.file_path}`"
            if f.line_number:
                location += f":{f.line_number}"
            lines.append(f"### {j}. {f.description}")
            lines.append("")
            lines.append(f"| 字段 | 内容 |")
            lines.append(f"|------|------|")
            lines.append(f"| 位置 | {location} |")
            if f.evidence:
                lines.append(f"| 证据 | `{f.evidence[:80]}` |")
            lines.append(f"| 建议 | {f.recommendation} |")
            lines.append("")

    lines.append("---")
    lines.append(f"| 🔴 严重 | 🟡 警告 | 🔵 提示 | 退出码 |")
    lines.append(f"|---------|---------|---------|--------|")
    lines.append(f"| {len(result.criticals)} | {len(result.warnings)} | {len(result.infos)} | {result.exit_code} |")

    return "\n".join(lines)


def format_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0 format for GitHub Advanced Security integration."""
    rules = {}
    rule_idx = {}
    idx = 0
    for f in result.findings:
        rule_id = f"{f.detector.upper()}-{f.severity.upper()}"
        if rule_id not in rules:
            idx += 1
            rules[rule_id] = {
                "id": rule_id,
                "name": f"{f.detector}",
                "shortDescription": {"text": f"{f.detector} detector finding"},
                "defaultConfiguration": {
                    "level": "error" if f.severity == "critical" else "warning" if f.severity == "warning" else "note",
                },
                "properties": {"precision": "very-high"},
            }
            rule_idx[rule_id] = idx

    results = []
    for f in result.findings:
        rule_id = f"{f.detector.upper()}-{f.severity.upper()}"
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                "region": {},
            }
        }
        if f.line_number:
            location["physicalLocation"]["region"]["startLine"] = f.line_number
        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_idx.get(rule_id, 0) - 1,
            "level": "error" if f.severity == "critical" else "warning" if f.severity == "warning" else "note",
            "message": {"text": f.description},
            "locations": [location],
            "properties": {
                "evidence": f.evidence or "",
                "recommendation": f.recommendation or "",
            },
        })

    sarif = {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "heaudit opensource_audit",
                        "version": "2.0.0",
                        "informationUri": "https://gitee.com/heaudit",
                        "rules": [rules[r] for r in sorted(rules, key=lambda r: rule_idx.get(r, 0))],
                    }
                },
                "results": results,
                "properties": {
                    "project": str(result.project_root),
                    "files_scanned": result.files_scanned,
                    "exit_code": result.exit_code,
                },
            }
        ],
    }

    return json.dumps(sarif, ensure_ascii=False, indent=2)


def format_report(result: ScanResult, fmt: str = "human") -> str:
    """Dispatch to the appropriate formatter."""
    formatters = {
        "human": format_human,
        "json": format_json,
        "markdown": format_markdown,
        "sarif": format_sarif,
    }
    return formatters.get(fmt, format_human)(result)
