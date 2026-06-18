import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass


class InheritanceChain:
    """信任继承链 — Fork项目可继承上游已审规则，标注来源"""

    def __init__(self):
        self._chains: dict[str, list] = {}

    def add_inheritance(self, rule_id: str, source_project: str, original_rule_id: str,
                        trust_override: str = ""):
        if rule_id not in self._chains:
            self._chains[rule_id] = []
        self._chains[rule_id].append({
            "source_project": source_project,
            "original_rule_id": original_rule_id,
            "trust_override": trust_override,
        })

    def get_chain(self, rule_id: str) -> list:
        return self._chains.get(rule_id, [])

    def is_inherited(self, rule_id: str) -> bool:
        return rule_id in self._chains and len(self._chains[rule_id]) > 0

    def provenance_summary(self, rule_id: str) -> str:
        chain = self.get_chain(rule_id)
        if not chain:
            return ""
        sources = [f"{c['source_project']}/{c['original_rule_id']}" for c in chain]
        return f"继承自: {' → '.join(sources)}"
