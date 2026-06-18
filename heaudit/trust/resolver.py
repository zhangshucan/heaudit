import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from datetime import date
from heaudit.models import TrustLevel


def resolve_trust(rule) -> dict:
    """解析规则的信任等级及关联元数据"""
    result = {
        "level": str(rule.trust_level),
        "level_name": _level_name(rule.trust_level),
        "can_auto_fix": rule.trust_level in (TrustLevel.L3_CERTIFIED, TrustLevel.L2_VERIFIED),
        "needs_review": rule.trust_level in (TrustLevel.L0_UNVERIFIED, TrustLevel.L1_COMMUNITY),
    }
    if rule.provenance:
        result["verified_by"] = rule.provenance.verified_by
        try:
            vd = date.fromisoformat(rule.provenance.last_verified)
            days = (date.today() - vd).days
            result["days_since_verification"] = days
        except Exception:
            result["days_since_verification"] = None
    return result


def trust_rank(level: TrustLevel) -> int:
    """L3=3, L2=2, L1=1, L0=0"""
    mapping = {
        TrustLevel.L3_CERTIFIED: 3,
        TrustLevel.L2_VERIFIED: 2,
        TrustLevel.L1_COMMUNITY: 1,
        TrustLevel.L0_UNVERIFIED: 0,
    }
    return mapping.get(level, 0)


def _level_name(level: TrustLevel) -> str:
    names = {
        TrustLevel.L3_CERTIFIED: "官方认证/律所发布",
        TrustLevel.L2_VERIFIED: "社区验证(3+L3用户review过)",
        TrustLevel.L1_COMMUNITY: "社区默认",
        TrustLevel.L0_UNVERIFIED: "新提交/未验证",
    }
    return names.get(level, "未知")
