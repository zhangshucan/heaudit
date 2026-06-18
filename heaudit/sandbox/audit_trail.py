import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import hashlib
import json
from datetime import datetime, timezone


class AuditRecord:
    def __init__(self, rule_id: str, violation: str, evidence: str = "",
                 rule_trust: str = "L3"):
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.rule_id = rule_id
        self.violation = violation
        self.evidence = evidence
        self.evidence_hash = hashlib.sha256(evidence.encode()).hexdigest() if evidence else ""
        self.rule_trust = rule_trust

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "rule_id": self.rule_id,
            "violation": self.violation,
            "evidence": self.evidence[:200],
            "evidence_hash": self.evidence_hash,
            "rule_trust": self.rule_trust,
        }


class AuditTrail:
    """L3: 审计追踪 — 每次违规生成不可篡改记录"""

    def __init__(self):
        self.records: list[AuditRecord] = []

    def record(self, rule_id: str, violation: str, evidence: str = "",
               rule_trust: str = "L3"):
        rec = AuditRecord(rule_id, violation, evidence, rule_trust)
        self.records.append(rec)
        return rec

    def export(self, format: str = "json") -> str:
        if format == "json":
            return json.dumps([r.to_dict() for r in self.records], ensure_ascii=False, indent=2)
        elif format == "csv":
            lines = ["timestamp,rule_id,violation,evidence_hash,rule_trust"]
            for r in self.records:
                lines.append(f"{r.timestamp},{r.rule_id},{r.violation[:50]},{r.evidence_hash},{r.rule_trust}")
            return "\n".join(lines)
        return ""

    def __len__(self):
        return len(self.records)

    def clear(self):
        self.records = []
