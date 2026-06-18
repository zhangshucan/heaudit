import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import ast
from heaudit.models import Capability


class CapabilityViolation(Exception):
    def __init__(self, rule_id: str, declared: Capability, attempted: str):
        self.rule_id = rule_id
        self.declared = declared
        self.attempted = attempted
        super().__init__(f"Rule '{rule_id}' declared {declared.name} but attempted {attempted}")


def audit_capability(rule_id: str, declared: Capability, capability: Capability):
    """静态声明检查 — 规则尝试的操作不能超过声明的能力等级"""
    if capability.level > declared.level:
        raise CapabilityViolation(rule_id, declared, capability.name)


def scan_imports(source_code: str) -> set:
    """静态扫描Python源码中导入的模块"""
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return set()
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imports.add(node.module.split(".")[0])
    return imports


class CapabilityGate:
    """L0: 能力声明网关 — 验证规则的能力声明是否匹配其实际操作"""

    _DANGEROUS_IMPORTS = {
        "os": Capability.LIMITED_IO,
        "sys": Capability.LIMITED_IO,
        "subprocess": Capability.AUDIT_MODE,
        "socket": Capability.AUDIT_MODE,
        "requests": Capability.AUDIT_MODE,
        "urllib": Capability.AUDIT_MODE,
        "http": Capability.AUDIT_MODE,
        "ctypes": Capability.PRIVILEGED,
        "multiprocessing": Capability.PRIVILEGED,
    }

    def verify(self, rule_id: str, source_code: str, declared: Capability) -> list:
        violations = []
        imports = scan_imports(source_code)
        for imp in imports:
            if imp in self._DANGEROUS_IMPORTS:
                required = self._DANGEROUS_IMPORTS[imp]
                if required.level > declared.level:
                    violations.append(
                        f"Rule '{rule_id}' imports '{imp}' (requires {required.name}) but declares {declared.name}"
                    )
        return violations

    def verify_rule(self, rule) -> bool:
        if not rule.check_fn:
            return True
        try:
            import inspect
            source = inspect.getsource(rule.check_fn)
            violations = self.verify(rule.id, source, rule.capability)
            if violations:
                raise CapabilityViolation(rule.id, rule.capability, violations[0])
            return True
        except (OSError, TypeError):
            return True
