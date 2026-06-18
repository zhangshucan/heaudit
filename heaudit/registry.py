import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import re, yaml
from heaudit.models import Rule, Severity, Provenance, Capability, TrustLevel


class RuleRegistry:
    def __init__(self):
        self._rules: dict[str, Rule] = {}

    def register(self, rule: Rule):
        if rule.id in self._rules:
            raise ValueError(f"Rule '{rule.id}' already registered")
        self._rules[rule.id] = rule

    def get(self, rule_id: str) -> Rule:
        return self._rules.get(rule_id)

    def list_all(self) -> list:
        return list(self._rules.values())

    def list_by_law(self, law: str) -> list:
        return [r for r in self._rules.values() if r.law == law]

    def list_by_capability(self, cap: Capability) -> list:
        return [r for r in self._rules.values() if r.capability == cap]

    def filter_enabled(self, enabled_laws: list) -> list:
        return [r for r in self._rules.values() if r.law in enabled_laws]

    def load_yaml_plugin(self, path: str):
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        for rdata in data.get("rules", []):
            prov = rdata.get("provenance", {})
            rule = Rule(
                id=rdata["id"],
                name=rdata.get("name", rdata["id"]),
                law=rdata.get("law", ""),
                severity=Severity(rdata.get("severity", "soft_block")),
                capability=Capability.READ_ONLY,
                provenance=Provenance(
                    law=prov.get("law", ""),
                    article=prov.get("article", ""),
                    article_text=prov.get("article_text", ""),
                    penalty=prov.get("penalty", ""),
                    last_verified=prov.get("last_verified", ""),
                    effective_date=prov.get("effective_date", ""),
                    regulator=prov.get("regulator", ""),
                ) if prov else None,
                trust_level=TrustLevel.L1_COMMUNITY,
                description=rdata.get("description", ""),
                fix_hint=rdata.get("fix", ""),
            )
            rule.pattern = rdata.get("pattern", "")
            self.register(rule)

    def __len__(self):
        return len(self._rules)
