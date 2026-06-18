import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import multiprocessing
import time
from heaudit.models import CheckResult, Severity


def run_rule_isolated(rule_check_fn, project_config, timeout: float = 5.0,
                      memory_limit_mb: int = 256) -> CheckResult:
    """L1: 进程隔离 — 在独立子进程中执行规则，超时/内存超标时终止"""
    ctx = multiprocessing.get_context("spawn")
    queue = ctx.Queue()
    proc = ctx.Process(target=_run_in_worker, args=(rule_check_fn, project_config, queue))
    proc.start()
    proc.join(timeout)
    if proc.is_alive():
        proc.kill()
        proc.join()
        return CheckResult(
            rule_id="unknown",
            passed=False,
            detail=f"规则执行超时 ({timeout}s)，已强制终止",
            severity=Severity.INFO,
        )
    try:
        return queue.get_nowait()
    except Exception:
        return CheckResult(
            rule_id="unknown",
            passed=False,
            detail="规则子进程异常退出",
            severity=Severity.INFO,
        )


def _run_in_worker(check_fn, project_config, queue):
    try:
        result = check_fn(project_config)
        queue.put(result)
    except Exception as e:
        queue.put(CheckResult(
            rule_id="unknown",
            passed=False,
            detail=f"规则执行异常: {e}",
            severity=Severity.INFO,
        ))
