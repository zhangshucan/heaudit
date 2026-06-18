import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from datetime import date
from heaudit.registry import RuleRegistry


class ComplianceDiffBridge:
    """法规→规则传导桥 — 法规变更时找出受影响的检查规则"""

    def __init__(self, registry: RuleRegistry = None):
        self.registry = registry or RuleRegistry()

    def diff(self, regulation_changes: list) -> dict:
        result = {"affected_rules": [], "stale_rules": [], "panel": []}
        for change in regulation_changes:
            law_name = change.get("law", "")
            rules = self.registry.list_by_law(law_name) if self.registry else []
            if rules:
                result["affected_rules"].extend([r.id for r in rules])
            else:
                affected_ids = self._match_by_law_name(law_name)
                result["affected_rules"].extend(affected_ids)
        result["affected_rules"] = list(set(result["affected_rules"]))
        today = date.today()
        for rule in self.registry.list_all():
            if rule.provenance and rule.provenance.is_stale(90):
                result["stale_rules"].append(rule.id)
        for change in regulation_changes:
            result["panel"].append({
                "regulation": change.get("regulation", ""),
                "law": change.get("law", ""),
                "article": change.get("article", ""),
                "change_type": change.get("change_type", "updated"),
                "effective_date": change.get("effective_date", ""),
                "affected_checks": len(result["affected_rules"]),
            })
        return result

    def _match_by_law_name(self, law_name: str) -> list:
        matched = []
        for rule in self.registry.list_all():
            if rule.provenance and law_name in rule.provenance.law:
                matched.append(rule.id)
        return matched

    def panel(self) -> dict:
        """输出项目合规守护面板数据"""
        today = date.today()
        projects = {}
        return {
            "date": today.isoformat(),
            "projects": projects,
            "fresh_rules": sum(1 for r in self.registry.list_all()
                               if r.provenance and not r.provenance.is_stale(90)),
            "stale_rules": sum(1 for r in self.registry.list_all()
                               if r.provenance and r.provenance.is_stale(90)),
            "total_rules": len(self.registry),
        }
