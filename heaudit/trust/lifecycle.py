import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from datetime import date, timedelta
from heaudit.models import Rule, TrustLevel


class LifecycleManager:
    """信任四态生命周期管理: 授权→生效→即将过期→已过期（自动降权）"""

    def __init__(self, rules: list = None):
        self._states: dict[str, dict] = {}
        if rules:
            for rule in rules:
                self.register(rule)

    def register(self, rule: Rule):
        self._states[rule.id] = {
            "rule_id": rule.id,
            "trust_level": rule.trust_level,
            "authorized_at": date.today().isoformat(),
            "fingerprint": _rule_fingerprint(rule),
        }

    def check_state(self, rule: Rule, today: date = None) -> str:
        today = today or date.today()
        state = self._states.get(rule.id)
        if not state:
            return "unregistered"
        current_fp = _rule_fingerprint(rule)
        if state["fingerprint"] != current_fp:
            return "fingerprint_changed"
        if rule.provenance and rule.provenance.is_stale(180):
            return "expired"
        if rule.provenance and rule.provenance.is_stale(90):
            return "expiring_soon"
        if rule.provenance and rule.provenance.is_stale(30):
            return "expiring_soon"
        return "active"

    def auto_degrade(self, rule: Rule) -> Rule:
        state = self.check_state(rule)
        if state == "expired":
            if rule.trust_level in (TrustLevel.L3_CERTIFIED, TrustLevel.L2_VERIFIED):
                rule.trust_level = TrustLevel.L1_COMMUNITY
        elif state == "fingerprint_changed":
            rule.trust_level = TrustLevel.L0_UNVERIFIED
        return rule

    def summary(self, rules: list, today: date = None) -> dict:
        today = today or date.today()
        counts = {"active": 0, "expiring_soon": 0, "expired": 0, "unregistered": 0}
        for rule in rules:
            s = self.check_state(rule, today)
            counts[s] = counts.get(s, 0) + 1
        return counts


def _rule_fingerprint(rule: Rule) -> str:
    import hashlib
    parts = f"{rule.id}|{rule.law}|{rule.severity.value}"
    if rule.provenance:
        parts += f"|{rule.provenance.law}|{rule.provenance.article}"
    return hashlib.sha256(parts.encode()).hexdigest()[:16]
