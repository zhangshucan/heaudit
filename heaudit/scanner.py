import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from heaudit.registry import RuleRegistry
from heaudit.project import ProjectParser, ProjectConfig
from heaudit import checks as builtin_checks
from heaudit.models import CheckResult, Severity


class Scanner:
    def __init__(self, registry: RuleRegistry = None):
        self.registry = registry or RuleRegistry()
        if not self.registry.list_all():
            builtin_checks.register_builtin_rules(self.registry)

    def scan(self, project_path: str) -> list:
        parser = ProjectParser(project_path)
        config = parser.parse()
        rules = self.registry.filter_enabled(config.enabled_laws)
        results = []
        for rule in rules:
            if rule.check_fn:
                try:
                    result = rule.check_fn(config)
                    results.append(result)
                except Exception as e:
                    results.append(CheckResult(
                        rule_id=rule.id, passed=False,
                        detail=f"规则执行错误: {e}", severity=Severity.INFO,
                    ))
        return results
