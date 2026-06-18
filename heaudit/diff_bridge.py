import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from datetime import date
from heaudit.registry import RuleRegistry


def _parse_regulator(law_name: str) -> str:
    mapping = {
        "广告法": "国家市场监督管理总局",
        "个人信息保护法": "国家互联网信息办公室",
        "数据安全法": "国家互联网信息办公室",
        "网络安全法": "国家互联网信息办公室",
        "生成式人工智能": "国家互联网信息办公室",
        "深度合成": "国家互联网信息办公室",
        "消费者权益": "国家市场监督管理总局",
        "未成年人保护": "国家互联网信息办公室",
        "老年人": "工业和信息化部",
        "互联网信息服务": "国家互联网信息办公室",
        "网络信息内容": "国家互联网信息办公室",
        "微信": "微信团队",
        "互联网广告": "国家市场监督管理总局",
    }
    for key, regulator in mapping.items():
        if key in law_name:
            return regulator
    return ""


class ComplianceDiffBridge:
    """法规→规则传导桥 — 法规变更时找出受影响的检查规则"""

    def __init__(self, registry: RuleRegistry = None):
        self.registry = registry or RuleRegistry()

    def diff(self, regulation_changes: list) -> dict:
        result: dict[str, list] = {"affected_rules": [], "stale_rules": [], "panel": []}
        for change in regulation_changes:
            law_name = change.get("law", "")
            rules = self.registry.list_by_law(law_name) if self.registry else []
            change_affected = []
            if rules:
                change_affected = [r.id for r in rules]
            else:
                change_affected = self._match_by_law_name(law_name)
            result["affected_rules"].extend(change_affected)
            result["panel"].append({
                "regulation": change.get("regulation", ""),
                "law": law_name,
                "article": change.get("article", ""),
                "change_type": change.get("change_type", "updated"),
                "effective_date": change.get("effective_date", ""),
                "affected_checks": len(change_affected),
            })
        result["affected_rules"] = list(set(result["affected_rules"]))
        today = date.today()
        for rule in self.registry.list_all():
            if rule.provenance and rule.provenance.is_stale(90):
                result["stale_rules"].append(rule.id)
        return result

    def _match_by_law_name(self, law_name: str) -> list:
        """模糊匹配法规名称，使用关键词而非子串匹配"""
        keywords = {
            "广告法": ["广告法", "广告管理办法"],
            "个人信息保护法": ["个人信息保护法", "PIPL"],
            "数据安全法": ["数据安全法"],
            "网络安全法": ["网络安全法"],
            "生成式人工智能": ["生成式人工智能", "暂行办法"],
            "深度合成": ["深度合成", "深度伪造"],
            "消费者权益": ["消费者权益", "消费者"],
            "未成年人保护": ["未成年人", "儿童", "青少年"],
            "老年人": ["老年人", "适老化"],
            "互联网信息服务": ["互联网信息服务"],
            "网络信息内容": ["网络信息内容", "内容生态"],
            "微信": ["微信"],
            "互联网广告": ["互联网广告"],
        }
        matched = []
        kws = keywords.get(law_name, [law_name])
        for rule in self.registry.list_all():
            if not rule.provenance:
                continue
            for kw in kws:
                if kw in rule.provenance.law:
                    matched.append(rule.id)
                    break
        return matched

    def panel(self) -> dict:
        today = date.today()
        rules = self.registry.list_all()
        projects = {}
        for rule in rules:
            if rule.provenance:
                law_name = rule.provenance.law
                regulator = _parse_regulator(law_name)
                if law_name not in projects:
                    projects[law_name] = {
                        "law": law_name,
                        "regulator": regulator,
                        "rule_count": 0,
                        "stale_count": 0,
                        "fresh_count": 0,
                    }
                projects[law_name]["rule_count"] += 1
                if rule.provenance.is_stale(90):
                    projects[law_name]["stale_count"] += 1
                else:
                    projects[law_name]["fresh_count"] += 1

        return {
            "date": today.isoformat(),
            "projects": projects,
            "fresh_rules": sum(1 for r in rules
                               if r.provenance and not r.provenance.is_stale(90)),
            "stale_rules": sum(1 for r in rules
                               if r.provenance and r.provenance.is_stale(90)),
            "total_rules": len(self.registry),
        }
