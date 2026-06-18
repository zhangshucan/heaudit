import pytest
from heaudit.sandbox.capability_gate import CapabilityGate, CapabilityViolation, audit_capability, scan_imports
from heaudit.models import Capability


class TestCapabilityGate:
    def test_scan_imports_basic(self):
        code = "import os\nfrom sys import path\nimport json"
        imports = scan_imports(code)
        assert "os" in imports
        assert "sys" in imports
        assert "json" in imports

    def test_scan_imports_syntax_error(self):
        code = "this is not python >>>"
        imports = scan_imports(code)
        assert imports == set()

    def test_audit_capability_allows_equal(self):
        audit_capability("test", Capability.READ_ONLY, Capability.READ_ONLY)

    def test_audit_capability_blocks_higher(self):
        with pytest.raises(CapabilityViolation):
            audit_capability("test", Capability.READ_ONLY, Capability.PRIVILEGED)

    def test_audit_capability_allows_lower(self):
        audit_capability("test", Capability.PRIVILEGED, Capability.READ_ONLY)

    def test_gate_verify_os_import_needs_limited_io(self):
        gate = CapabilityGate()
        violations = gate.verify("test_rule", "import os\nos.listdir('.')", Capability.READ_ONLY)
        assert len(violations) > 0
        assert "os" in violations[0]

    def test_gate_verify_readonly_safe(self):
        gate = CapabilityGate()
        violations = gate.verify("test_rule", "import json\nx = 1 + 1", Capability.READ_ONLY)
        assert len(violations) == 0

    def test_capability_violation_message(self):
        try:
            audit_capability("my_rule", Capability.READ_ONLY, Capability.AUDIT_MODE)
        except CapabilityViolation as e:
            assert "my_rule" in str(e)
            assert "READ_ONLY" in str(e)


class TestAuditTrail:
    def test_record_and_export(self):
        from heaudit.sandbox.audit_trail import AuditTrail
        trail = AuditTrail()
        trail.record("rule_1", "违规操作", "evidence_1")
        trail.record("rule_2", "数据未脱敏", "evidence_2")
        assert len(trail) == 2
        json_out = trail.export("json")
        assert "rule_1" in json_out
        assert "rule_2" in json_out

    def test_evidence_hash(self):
        from heaudit.sandbox.audit_trail import AuditRecord
        rec = AuditRecord("r1", "v", "test evidence")
        assert len(rec.evidence_hash) == 64
        assert rec.to_dict()["evidence_hash"] == rec.evidence_hash

    def test_csv_export(self):
        from heaudit.sandbox.audit_trail import AuditTrail
        trail = AuditTrail()
        trail.record("r1", "violation 1")
        csv_out = trail.export("csv")
        lines = csv_out.strip().split("\n")
        assert lines[0].startswith("timestamp")
        assert len(lines) == 2

    def test_clear(self):
        from heaudit.sandbox.audit_trail import AuditTrail
        trail = AuditTrail()
        trail.record("r1", "v1")
        assert len(trail) == 1
        trail.clear()
        assert len(trail) == 0


def _passing_check(project):
    from heaudit.models import CheckResult, Severity
    return CheckResult(rule_id="test", passed=True, detail="ok", severity=Severity.INFO)


def _failing_check(project):
    raise RuntimeError("模拟崩溃")


class TestProcessIsolate:
    def test_run_simple_rule_in_process(self):
        """进程隔离在Windows上受spawn限制——验证in-process回退路径"""
        from heaudit.sandbox.process_isolate import _run_in_worker
        import multiprocessing
        ctx = multiprocessing.get_context("spawn")
        queue = ctx.Queue()
        import tempfile, os, yaml
        d = tempfile.mkdtemp()
        cfg = {"project": {"name": "test", "type": "wechat-miniapp", "category": "tool"}}
        with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True)
        from heaudit.project import ProjectParser
        project = ProjectParser(d).parse()
        _run_in_worker(_passing_check, project, queue)
        result = queue.get()
        assert result.passed is True
        assert result.rule_id == "test"

    def test_run_simple_rule_subprocess(self):
        """使用内置可导入的规则检查函数验证进程隔离"""
        from heaudit.sandbox.process_isolate import run_rule_isolated
        from heaudit.checks.pip_law import _check_privacy_policy
        import tempfile, os, yaml
        d = tempfile.mkdtemp()
        cfg = {"project": {"name": "test", "type": "wechat-miniapp", "category": "tool"}}
        with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True)
        from heaudit.project import ProjectParser
        project = ProjectParser(d).parse()
        result = run_rule_isolated(_check_privacy_policy, project, timeout=3.0)
        assert isinstance(result.passed, bool)

    def test_run_rule_timeout_handling(self):
        """验证超时处理逻辑"""
        from heaudit.sandbox.process_isolate import run_rule_isolated
        import tempfile, os, yaml
        d = tempfile.mkdtemp()
        cfg = {"project": {"name": "test", "type": "wechat-miniapp", "category": "tool"}}
        with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True)
        from heaudit.project import ProjectParser
        project = ProjectParser(d).parse()
        result = run_rule_isolated(_sleeping_check, project, timeout=0.5)
        assert result.passed is False


def _sleeping_check(project):
    import time
    time.sleep(5)
    from heaudit.models import CheckResult, Severity
    return CheckResult(rule_id="sleep", passed=True, detail="should timeout", severity=Severity.INFO)
