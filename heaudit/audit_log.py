import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import json
import hashlib
import threading
from datetime import datetime, timedelta
from pathlib import Path


class AuditLogger:
    """结构化操作日志 — JSONL格式，SHA-256身份哈希（PIPL合规）。
    日志保留≥180天，自动轮转清理过期文件。
    """

    def __init__(self, log_dir: str = None, retention_days: int = 180):
        if log_dir is None:
            log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "logs")
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.retention_days = retention_days
        self._lock = threading.Lock()
        self._current_date = None
        self._log_path = None
        self._rotate()

    def _rotate(self):
        today = datetime.now().strftime("%Y-%m-%d")
        if today != self._current_date:
            self._current_date = today
            self._log_path = self.log_dir / f"oplog-{today}.jsonl"

    def _hash_identity(self, identity: str) -> str:
        return hashlib.sha256(identity.encode()).hexdigest()[:16]

    def log(self, action: str, identity: str = "", identity_type: str = "user",
            detail: str = "", resource: str = "", status: str = "ok",
            extra: dict = None):
        """写入一条操作日志。identity会被SHA-256哈希处理。"""
        with self._lock:
            self._rotate()
            record = {
                "ts": datetime.now().isoformat(timespec="seconds"),
                "action": action,
                "identity_hash": self._hash_identity(identity) if identity else "",
                "identity_type": identity_type,
                "detail": detail,
                "resource": resource,
                "status": status,
                "extra": extra or {},
            }
            with open(self._log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def cleanup(self):
        """清理超过保留期的日志文件。"""
        cutoff = datetime.now() - timedelta(days=self.retention_days)
        removed = 0
        with self._lock:
            for f in self.log_dir.glob("oplog-*.jsonl"):
                try:
                    date_str = f.stem.replace("oplog-", "")
                    file_date = datetime.strptime(date_str, "%Y-%m-%d")
                    if file_date < cutoff:
                        f.unlink()
                        removed += 1
                except (ValueError, OSError):
                    pass
        return removed

    def stats(self) -> dict:
        """返回日志统计信息。"""
        files = sorted(self.log_dir.glob("oplog-*.jsonl"))
        if not files:
            return {"total_files": 0, "earliest": None, "latest": None, "total_lines": 0}
        total_lines = 0
        for f in files:
            with open(f, "r", encoding="utf-8") as fh:
                total_lines += sum(1 for _ in fh)
        return {
            "total_files": len(files),
            "earliest": files[0].stem.replace("oplog-", ""),
            "latest": files[-1].stem.replace("oplog-", ""),
            "total_lines": total_lines,
        }


# 全局单例
_audit_logger: AuditLogger = None


def get_audit_logger() -> AuditLogger:
    global _audit_logger
    if _audit_logger is None:
        _audit_logger = AuditLogger()
    return _audit_logger
