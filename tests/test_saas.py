import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import tempfile
import pytest
from heaudit.db import ComplianceDB


class TestComplianceDB:
    @pytest.fixture
    def db(self):
        d = tempfile.mkdtemp()
        db_path = os.path.join(d, "test.db")
        db = ComplianceDB(db_path)
        yield db
        db.close()

    def test_upsert_project(self, db):
        pid = db.upsert_project("proj-1", "测试项目", "/tmp/test", "tool")
        assert pid == "proj-1"
        p = db.get_project("proj-1")
        assert p["name"] == "测试项目"
        assert p["category"] == "tool"

    def test_update_project(self, db):
        db.upsert_project("proj-1", "原始名称", "/tmp/test")
        db.upsert_project("proj-1", "新名称", "/tmp/test2", "finance")
        p = db.get_project("proj-1")
        assert p["name"] == "新名称"
        assert p["category"] == "finance"

    def test_list_projects(self, db):
        db.upsert_project("a", "A项目", "/tmp/a")
        db.upsert_project("b", "B项目", "/tmp/b")
        assert len(db.list_projects()) == 2

    def test_delete_project(self, db):
        db.upsert_project("proj-1", "测试", "/tmp/test")
        db.delete_project("proj-1")
        assert db.get_project("proj-1") is None

    def test_create_and_finish_scan(self, db):
        db.upsert_project("proj-1", "测试", "/tmp/test")
        scan_id = db.create_scan("proj-1")
        assert scan_id > 0
        db.finish_scan(scan_id, 50, 40, 10, 3, 5, 1234)
        latest = db.get_latest_scan("proj-1")
        assert latest["total_rules"] == 50
        assert latest["passed"] == 40
        assert latest["hard_blocks"] == 3

    def test_scan_results(self, db):
        db.upsert_project("proj-1", "测试", "/tmp/test")
        scan_id = db.create_scan("proj-1")
        db.add_scan_result(scan_id, "rule_a", True, "ok", "info")
        db.add_scan_result(scan_id, "rule_b", False, "bad", "hard_block", "《广告法》", "第9条", "修复提示")
        results = db.get_scan_results(scan_id)
        assert len(results) == 2
        assert results[1]["rule_id"] == "rule_b"
        assert results[1]["law"] == "《广告法》"

    def test_scan_history(self, db):
        db.upsert_project("proj-1", "测试", "/tmp/test")
        for _ in range(5):
            sid = db.create_scan("proj-1")
            db.finish_scan(sid, 10, 10, 0, 0, 0, 100)
        history = db.get_scan_history("proj-1")
        assert len(history) == 5

    def test_regulation_sources(self, db):
        db.upsert_regulation_source("网信办", "https://example.com/law", "abc123")
        sources = db.list_regulation_sources()
        assert len(sources) == 1
        assert sources[0]["name"] == "网信办"
        db.update_regulation_hash("网信办", "def456")
        sources = db.list_regulation_sources()
        assert sources[0]["last_hash"] == "def456"

    def test_notifications(self, db):
        db.upsert_project("proj-1", "测试", "/tmp/test")
        nid = db.add_notification("proj-1", "new_hard_block", "新阻断", "详情")
        assert nid > 0
        pending = db.get_pending_notifications("proj-1")
        assert len(pending) == 1
        assert pending[0]["title"] == "新阻断"
        db.mark_notification_read(nid)
        pending = db.get_pending_notifications("proj-1")
        assert len(pending) == 0

    def test_compliance_trend(self, db):
        db.upsert_project("proj-1", "测试", "/tmp/test")
        sid = db.create_scan("proj-1")
        db.finish_scan(sid, 50, 40, 10, 3, 5, 100)
        trend = db.get_compliance_trend("proj-1", 90)
        assert len(trend) == 1

    def test_migrate_idempotent(self, db):
        db._migrate()
        db._migrate()


class TestScheduler:
    @pytest.fixture
    def sched(self):
        from heaudit.scheduler import ComplianceScheduler
        d = tempfile.mkdtemp()
        db = ComplianceDB(os.path.join(d, "test.db"))
        s = ComplianceScheduler(db)
        yield s
        s.stop()
        db.close()

    def test_schedule_project_scan(self, sched):
        sched.schedule_project_scan("proj-1")
        assert "proj-1" in sched._jobs
        assert sched._jobs["proj-1"]["type"] == "scan"

    def test_schedule_regulation_check(self, sched):
        sched.schedule_regulation_check(12)
        assert "__regulation_check__" in sched._jobs

    def test_stop_cleans_up(self, sched):
        sched.start()
        sched.stop()
        assert not sched._running


# Manual run
if __name__ == "__main__":
    pytest.main([__file__, "-v"])
