import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

__version__ = "2.0.0"

from .detectors import (
    Finding, DetectionResult, BaseDetector,
    KeyDetector, PIIDetector, IPDetector, PathDetector,
    UsernameDetector, CommercialBoundaryDetector,
    GitignoreDetector, GitHistoryDetector,
    get_detectors, ALL_DETECTORS,
    shannon_entropy, luhn_checksum, validate_chinese_id,
    is_private_ip, redact_key,
)

try:
    from .scanner import ScanResult, scan_project, scan_staged_only
except ImportError:
    ScanResult = None  # type: ignore
    scan_project = None  # type: ignore
    scan_staged_only = None  # type: ignore

try:
    from .reporter import format_report, format_human, format_json, format_markdown, format_sarif
except ImportError:
    format_report = None  # type: ignore
    format_human = None  # type: ignore
    format_json = None  # type: ignore
    format_markdown = None  # type: ignore
    format_sarif = None  # type: ignore

try:
    from .config import AuditConfig, load_config, merge_configs, load_project_config, load_personal_patterns
except ImportError:
    AuditConfig = None  # type: ignore
    load_config = None  # type: ignore
    merge_configs = None  # type: ignore
    load_project_config = None  # type: ignore
    load_personal_patterns = None  # type: ignore

try:
    from .audit_logger import log_audit, get_audit_stats, cleanup_old_logs
except ImportError:
    log_audit = None  # type: ignore
    get_audit_stats = None  # type: ignore
    cleanup_old_logs = None  # type: ignore

try:
    from .pre_commit import install_pre_commit_hook
except ImportError:
    install_pre_commit_hook = None  # type: ignore

try:
    from .github_action import generate_github_action
except ImportError:
    generate_github_action = None  # type: ignore

try:
    from .gitee_go import generate_gitee_go
except ImportError:
    generate_gitee_go = None  # type: ignore

__all__ = [
    "Finding", "DetectionResult", "ScanResult", "AuditConfig",
    "BaseDetector", "KeyDetector", "PIIDetector", "IPDetector",
    "PathDetector", "UsernameDetector", "CommercialBoundaryDetector",
    "GitignoreDetector", "GitHistoryDetector",
    "get_detectors", "ALL_DETECTORS",
    "scan_project", "scan_staged_only",
    "format_report", "format_human", "format_json", "format_markdown",
    "format_sarif",
    "load_config", "merge_configs", "load_project_config", "load_personal_patterns",
    "get_audit_stats", "cleanup_old_logs", "log_audit",
    "install_pre_commit_hook", "generate_github_action", "generate_gitee_go",
    "shannon_entropy", "luhn_checksum", "validate_chinese_id", "is_private_ip",
    "redact_key",
]
