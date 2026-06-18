import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import time
import threading
from datetime import datetime
from heaudit.db import ComplianceDB
from heaudit.scanner import Scanner
from heaudit.watcher import RegulationWatcher


class ComplianceScheduler:
    """合规定时调度 — 线程实现，零外部依赖"""

    def __init__(self, db: ComplianceDB = None):
        self.db = db or ComplianceDB()
        self.scanner = Scanner()
        self.watcher = RegulationWatcher()
        self._jobs = {}
        self._running = False
        self._thread = None

    def schedule_project_scan(self, project_id: str, interval_hours: int = 24):
        """为项目注册定时扫描"""
        self._jobs[project_id] = {
            "type": "scan",
            "interval_hours": interval_hours,
            "last_run": None,
        }

    def schedule_regulation_check(self, interval_hours: int = 12):
        """注册法规源变更检查"""
        self._jobs["__regulation_check__"] = {
            "type": "regulation_check",
            "interval_hours": interval_hours,
            "last_run": None,
        }

    def start(self):
        """启动调度循环（后台线程）"""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)

    def run_once(self):
        """手动触发一次所有调度任务"""
        for job_id, job in list(self._jobs.items()):
            if job["type"] == "scan":
                self._run_scan(job_id)
            elif job["type"] == "regulation_check":
                self._run_regulation_check()
            job["last_run"] = datetime.now().isoformat()

    def _loop(self):
        while self._running:
            self.run_once()
            time.sleep(60)  # 每分钟检查一次

    def _run_scan(self, project_id: str):
        project = self.db.get_project(project_id)
        if not project:
            return
        t0 = time.time()
        scan_id = self.db.create_scan(project_id)
        try:
            results = self.scanner.scan(project["path"])
            passed = [r for r in results if r.passed]
            failed = [r for r in results if not r.passed]
            hard = [r for r in failed if r.severity.value == "hard_block"]
            soft = [r for r in failed if r.severity.value == "soft_block"]
            duration_ms = int((time.time() - t0) * 1000)
            self.db.finish_scan(scan_id, len(results), len(passed), len(failed), len(hard), len(soft), duration_ms)
            for r in results:
                law = r.provenance.law if r.provenance else ""
                article = r.provenance.article if r.provenance else ""
                self.db.add_scan_result(scan_id, r.rule_id, r.passed, r.detail, r.severity.value, law, article, r.fix_hint)
            prev = self.db.get_scan_history(project_id, limit=2)
            if len(prev) >= 2 and hard:
                new_hard_ids = {r.rule_id for r in hard}
                old_hard_ids = set()
                prev_scan_id = prev[1]["id"]
                for sr in self.db.get_scan_results(prev_scan_id):
                    if not sr["passed"]:
                        old_hard_ids.add(sr["rule_id"])
                new_blocks = new_hard_ids - old_hard_ids
                if new_blocks:
                    self.db.add_notification(
                        project_id, "new_hard_block",
                        f"{project['name']} 发现 {len(new_blocks)} 个新硬阻断",
                        f"新增阻断项: {', '.join(sorted(new_blocks))}\n"
                        f"总计: {len(passed)}通过 / {len(failed)}失败 / {len(hard)}硬阻断"
                    )
        except Exception as e:
            duration_ms = int((time.time() - t0) * 1000)
            self.db.finish_scan(scan_id, 0, 0, 1, 1, 0, duration_ms)
            self.db.add_scan_result(scan_id, "scan_error", False, str(e), "hard_block")

    def _run_regulation_check(self):
        sources = self.db.list_regulation_sources()
        if not sources:
            return
        for src in sources:
            self.watcher.register_source(src["name"], src["url"])
        changes = self.watcher.check_updates()
        for change in changes:
            self.db.update_regulation_hash(change["source"], change["new_hash"])
            projects = self.db.list_projects()
            for proj in projects:
                self.db.add_notification(
                    proj["id"], "regulation_change",
                    f"法规源 {change['source']} 发生变更",
                    f"监测到法规源内容变化，可能影响合规检查结果。\n"
                    f"URL: {change['url']}\n建议重新运行合规扫描。"
                )
