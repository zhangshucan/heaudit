import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import json
import time
import os
from pathlib import Path
from datetime import datetime, timezone, timedelta


AUDIT_LOG_DIR = Path.home() / ".opensource-audit"
AUDIT_LOG_FILE = AUDIT_LOG_DIR / "audit.jsonl"
RETENTION_DAYS = 180


def log_audit(project_root: Path, scan_result) -> None:
    """Append a scan summary line to the JSONL audit log."""
    AUDIT_LOG_DIR.mkdir(parents=True, exist_ok=True)

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "project": str(project_root),
        "total_findings": len(scan_result.findings),
        "critical": len(scan_result.criticals),
        "warning": len(scan_result.warnings),
        "info": len(scan_result.infos),
        "files_scanned": scan_result.files_scanned,
        "exit_code": scan_result.exit_code,
        "detectors": [
            {
                "name": dr.detector_name,
                "findings": len(dr.findings),
                "files_scanned": dr.files_scanned,
                "errors": len(dr.errors),
            }
            for dr in scan_result.detector_results
        ],
    }

    with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def cleanup_old_logs() -> int:
    """Remove entries older than RETENTION_DAYS. Returns number of entries removed."""
    if not AUDIT_LOG_FILE.exists():
        return 0

    cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
    kept = []
    removed = 0

    with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                ts = datetime.fromisoformat(entry.get("timestamp", ""))
                if ts >= cutoff:
                    kept.append(line)
                else:
                    removed += 1
            except (json.JSONDecodeError, ValueError, KeyError):
                removed += 1

    if removed > 0:
        with open(AUDIT_LOG_FILE, "w", encoding="utf-8") as f:
            for line in kept:
                f.write(line + "\n")

    return removed


def get_audit_stats() -> dict:
    """Return summary statistics from the audit log."""
    if not AUDIT_LOG_FILE.exists():
        return {"total_scans": 0, "projects": {}, "recent_issues": 0}

    projects = {}
    total = 0
    recent_issues = 0
    seven_days_ago = datetime.now(timezone.utc) - timedelta(days=7)

    with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                total += 1
                proj = entry.get("project", "unknown")
                if proj not in projects:
                    projects[proj] = {"scans": 0, "last_critical": 0, "last_clean": None}
                projects[proj]["scans"] += 1
                if entry.get("critical", 0) > 0:
                    projects[proj]["last_critical"] = entry.get("timestamp", "")
                else:
                    projects[proj]["last_clean"] = entry.get("timestamp", "")

                ts = datetime.fromisoformat(entry.get("timestamp", ""))
                if ts >= seven_days_ago and entry.get("critical", 0) > 0:
                    recent_issues += 1
            except (json.JSONDecodeError, ValueError, KeyError):
                continue

    return {
        "total_scans": total,
        "projects": projects,
        "recent_issues": recent_issues,
    }
