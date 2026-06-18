import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import subprocess
from pathlib import Path
from dataclasses import dataclass, field

from .config import load_config, AuditConfig
from .detectors import (
    Finding, DetectionResult, BaseDetector, get_detectors,
    KeyDetector, PIIDetector, IPDetector, PathDetector, UsernameDetector,
    CommercialBoundaryDetector, GitignoreDetector, GitHistoryDetector,
    _TEXT_EXTENSIONS, _SKIP_DIRS, _SKIP_FILES,
)
from .audit_logger import log_audit


@dataclass
class ScanResult:
    project_root: Path
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    detector_results: list[DetectionResult] = field(default_factory=list)

    @property
    def criticals(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "critical"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "warning"]

    @property
    def infos(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "info"]

    @property
    def has_critical(self) -> bool:
        return any(f.severity == "critical" for f in self.findings)

    @property
    def has_warnings(self) -> bool:
        return any(f.severity == "warning" for f in self.findings)

    @property
    def is_clean(self) -> bool:
        return not self.findings

    @property
    def exit_code(self) -> int:
        if self.has_critical:
            return 2
        if self.has_warnings:
            return 1
        return 0


def _discover_files(project_root: Path, exclude_paths: list[str] | None = None) -> list[Path]:
    """Discover text files in project, skipping binary and noise directories."""
    files = []
    for fp in project_root.rglob("*"):
        if fp.is_dir():
            continue
        # Skip paths matching exclude_paths config
        if exclude_paths:
            try:
                rel = fp.relative_to(project_root)
                rel_str = rel.as_posix()
                if any(rel_str == ep or rel_str.startswith(ep.rstrip("/") + "/") for ep in exclude_paths):
                    continue
            except ValueError:
                pass
        # Skip hidden directories
        parts = set(fp.relative_to(project_root).parts)
        if parts & _SKIP_DIRS:
            continue
        # Skip non-text extensions
        if fp.suffix.lower() not in _TEXT_EXTENSIONS:
            # Also include files with no extension (Makefile, Dockerfile, etc.)
            if fp.suffix:
                continue
        # Skip lock files and binaries by name
        if fp.name in _SKIP_FILES:
            continue
        if any(fp.name.endswith(ext) for ext in _SKIP_FILES if ext.startswith(".")):
            continue
        # Skip files larger than 5MB
        try:
            if fp.stat().st_size > 5 * 1024 * 1024:
                continue
        except OSError:
            continue
        files.append(fp)
    return files


def _discover_staged(project_root: Path) -> list[Path]:
    """Discover staged files via git diff --cached --name-only."""
    git_dir = project_root / ".git"
    if not git_dir.is_dir():
        return _discover_files(project_root)

    try:
        output = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            cwd=str(project_root),
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        files = []
        for line in output.strip().split("\n"):
            if not line.strip():
                continue
            fp = project_root / line.strip()
            if fp.exists() and fp.is_file():
                files.append(fp)
        return files
    except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
        return _discover_files(project_root)


def _run_detectors(
    project_root: Path,
    detectors: list[BaseDetector],
    config: AuditConfig,
    staged_only: bool = False,
) -> ScanResult:
    """Run all detectors against the project and collect findings."""

    # Content-based detectors (scan file contents)
    content_detectors = [
        d for d in detectors
        if d.name not in ("commercial_boundary", "gitignore", "git_history")
    ]
    # Context-based detectors (scan project structure)
    context_detectors = [
        d for d in detectors
        if d.name in ("commercial_boundary", "gitignore", "git_history")
    ]

    if staged_only:
        all_files = _discover_staged(project_root)
    else:
        all_files = _discover_files(project_root, exclude_paths=config.exclude_paths)

    result = ScanResult(project_root=project_root)

    # Run content detectors against each file
    for detector in content_detectors:
        try:
            dr = detector.scan(project_root, all_files, config)
            result.detector_results.append(dr)
            result.findings.extend(dr.findings)
            result.files_scanned += dr.files_scanned
        except Exception as e:
            result.detector_results.append(DetectionResult(
                detector_name=detector.name,
                errors=[f"检测器崩溃: {e}"],
            ))

    # Run context detectors
    for detector in context_detectors:
        try:
            dr = detector.scan(project_root, [], config)
            result.detector_results.append(dr)
            result.findings.extend(dr.findings)
        except Exception as e:
            result.detector_results.append(DetectionResult(
                detector_name=detector.name,
                errors=[f"检测器崩溃: {e}"],
            ))

    return result


def scan_project(project_root: Path = None, deep: bool = False) -> ScanResult:
    """Full audit scan of all text files in the project."""
    if project_root is None:
        project_root = Path.cwd()
    elif isinstance(project_root, str):
        project_root = Path(project_root)

    project_root = project_root.resolve()
    config = load_config(project_root)
    detectors = get_detectors(deep=deep)

    result = _run_detectors(project_root, detectors, config, staged_only=False)
    log_audit(project_root, result)
    return result


def scan_staged_only(project_root: Path = None, deep: bool = False) -> ScanResult:
    """Scan staged files only (for pre-commit hooks)."""
    if project_root is None:
        project_root = Path.cwd()
    elif isinstance(project_root, str):
        project_root = Path(project_root)

    project_root = project_root.resolve()
    config = load_config(project_root)
    detectors = get_detectors(deep=deep)

    result = _run_detectors(project_root, detectors, config, staged_only=True)
    log_audit(project_root, result)
    return result
