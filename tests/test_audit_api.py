import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

"""API 端点集成测试 — 直接测试 db 层的审计方法（不依赖 server）"""
import os
import hashlib
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heaudit.db import ComplianceDB


def _fake_hash(pw: str) -> str:
    return hashlib.sha256(f"salt:{pw}".encode()).hexdigest()


@pytest.fixture
def db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db = ComplianceDB(path)
    yield db
    db.close()
    os.unlink(path)


@pytest.fixture
def test_user(db):
    email = "test_audit@example.com"
    existing = db.get_user_by_email(email)
    if existing:
        return existing["id"]
    uid = db.create_user(email, _fake_hash("test123"), "测试用户")
    return uid


class TestAuditAPI:
    def test_create_audit_project(self, db, test_user):
        uid = test_user
        pid = db.upsert_audit_project("test-pid-api1", uid, "test-repo", "/tmp/test-repo")
        assert pid == "test-pid-api1"
        proj = db.get_audit_project(pid)
        assert proj["name"] == "test-repo"
        assert proj["user_id"] == uid

    def test_create_audit_scan_and_findings(self, db, test_user):
        uid = test_user
        pid = db.upsert_audit_project("test-pid-api2", uid, "test-repo", "/tmp/test-repo")
        sid = db.create_audit_scan(pid, 100, 2, 3, 1, 2, deep_mode=True, staged_only=False)
        assert sid
        db.add_audit_finding(sid, "key", "critical", "test.py", 1, "API key found", "sk-abc****", "remove it")
        findings = db.get_audit_findings(sid)
        assert len(findings) == 1
        assert findings[0]["severity"] == "critical"

    def test_audit_dashboard(self, db, test_user):
        uid = test_user
        pid = db.upsert_audit_project("test-pid-api3", uid, "test-repo", "/tmp/test-repo")
        db.create_audit_scan(pid, 50, 1, 0, 0, 2, deep_mode=False, staged_only=False)
        dash = db.get_audit_dashboard(uid)
        assert dash["total_projects"] >= 1
        assert dash["total_criticals"] >= 1
        assert "projects" in dash

    def test_list_audit_projects(self, db, test_user):
        uid = test_user
        db.upsert_audit_project("test-pid-api4", uid, "test-repo", "/tmp/test-repo")
        projects = db.list_audit_projects(uid)
        assert len(projects) >= 1
        assert projects[0]["id"] == "test-pid-api4"

    def test_delete_audit_project_cascade(self, db, test_user):
        uid = test_user
        pid = db.upsert_audit_project("test-pid-api5", uid, "to-delete", "/tmp/to-delete")
        sid = db.create_audit_scan(pid, 10, 0, 0, 0, 0, deep_mode=False, staged_only=False)
        db.add_audit_finding(sid, "key", "critical", "x.py", 1, "test", "", "")
        db.delete_audit_project(pid)
        assert db.get_audit_project(pid) is None
        assert db.get_audit_scan(sid) is None
        assert len(db.get_audit_findings(sid)) == 0
