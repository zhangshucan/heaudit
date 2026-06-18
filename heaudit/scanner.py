import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from heaudit.registry import RuleRegistry
from heaudit.project import ProjectParser, ProjectConfig
from heaudit import checks as builtin_checks
from heaudit.models import CheckResult, Severity
from heaudit.sandbox.capability_gate import CapabilityGate, CapabilityViolation
from heaudit.sandbox.process_isolate import run_rule_isolated
from heaudit.sandbox.audit_trail import AuditTrail
from heaudit.sandbox.syscall_filter import SyscallFilter


class Scanner:
    def __init__(self, registry: RuleRegistry = None):
        self.registry = registry or RuleRegistry()
        if not self.registry.list_all():
            builtin_checks.register_builtin_rules(self.registry)
        self.gate = CapabilityGate()
        self.audit = AuditTrail()
        self.filter = SyscallFilter()
        self._skipped: list[str] = []
        self._screenshots_override: str = ""

    def scan(self, project_path: str) -> list:
        parser = ProjectParser(project_path)
        config = parser.parse()
        if self._screenshots_override:
            config.screenshots = self._screenshots_override
        rules = self.registry.filter_enabled(config.enabled_laws)
        self.audit.clear()
        self._skipped = []

        results = []
        for rule in rules:
            if not rule.check_fn:
                continue

            if not self._pass_l0(rule):
                self._skipped.append(rule.id)
                results.append(CheckResult(
                    rule_id=rule.id, passed=False,
                    detail=f"[L0 能力网关] 规则被拦截: 能力声明与导入不匹配",
                    severity=Severity.INFO,
                ))
                continue

            result = run_rule_isolated(rule.check_fn, config)

            if not result.passed:
                self.audit.record(
                    rule.id, result.detail,
                    evidence=result.evidence if hasattr(result, 'evidence') else "",
                    rule_trust=rule.trust_level.name if rule.trust_level else "L3",
                )

            results.append(result)

        return results

    def _pass_l0(self, rule) -> bool:
        try:
            return self.gate.verify_rule(rule)
        except CapabilityViolation:
            return False

    @property
    def sandbox_status(self) -> dict:
        return {
            "l0_capability_gate": "active",
            "l1_process_isolation": "active",
            "l2_syscall_filter": self.filter.sandbox_hint(),
            "l3_audit_trail": f"{len(self.audit)} records",
            "l0_skipped": list(self._skipped),
        }
