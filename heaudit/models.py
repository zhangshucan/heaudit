import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from datetime import date
from typing import Optional


class Severity(str, Enum):
    HARD_BLOCK = "hard_block"
    SOFT_BLOCK = "soft_block"
    INFO = "info"


class Capability(IntEnum):
    READ_ONLY = 0
    LIMITED_IO = 1
    AUDIT_MODE = 2
    PRIVILEGED = 3

    @property
    def level(self) -> int:
        return self.value


class TrustLevel(str, Enum):
    L0_UNVERIFIED = "L0"
    L1_COMMUNITY = "L1"
    L2_VERIFIED = "L2"
    L3_CERTIFIED = "L3"


@dataclass
class Provenance:
    law: str
    article: str
    article_text: str
    penalty: str
    last_verified: str
    effective_date: str = ""
    regulator: str = ""
    verified_by: str = "渐青工作室"
    verification_method: str = "manual_review"

    def is_stale(self, days_threshold: int = 90) -> bool:
        try:
            vd = date.fromisoformat(self.last_verified)
            return (date.today() - vd).days > days_threshold
        except Exception:
            return True

    def to_dict(self) -> dict:
        return {
            "law": self.law, "article": self.article,
            "article_text": self.article_text, "penalty": self.penalty,
            "last_verified": self.last_verified, "effective_date": self.effective_date,
            "regulator": self.regulator, "verified_by": self.verified_by,
            "verification_method": self.verification_method,
        }


@dataclass
class CheckResult:
    rule_id: str
    passed: bool
    detail: str
    severity: Severity
    fix_hint: str = ""
    provenance: Optional[Provenance] = None
    ai_generated: bool = False

    def to_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id, "passed": self.passed,
            "detail": self.detail, "severity": self.severity.value,
            "fix_hint": self.fix_hint, "ai_generated": self.ai_generated,
        }
        if self.provenance:
            d["provenance"] = self.provenance.to_dict()
        return d


@dataclass
class Rule:
    id: str
    name: str
    law: str
    severity: Severity
    capability: Capability = Capability.READ_ONLY
    check_fn: Optional[callable] = None
    provenance: Optional[Provenance] = None
    trust_level: TrustLevel = TrustLevel.L3_CERTIFIED
    description: str = ""
    fix_hint: str = ""
    tags: list = field(default_factory=list)
