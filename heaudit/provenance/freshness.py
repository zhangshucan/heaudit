import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from datetime import date
from heaudit.models import Rule


def check_freshness(rules: list, today: date = None) -> dict:
    if today is None:
        today = date.today()
    result = {"fresh": [], "stale_90": [], "stale_180": [], "stale_365": []}
    for rule in rules:
        if not rule.provenance:
            result["stale_180"].append(rule)
            continue
        try:
            vd = date.fromisoformat(rule.provenance.last_verified)
            days = (today - vd).days
        except Exception:
            result["stale_180"].append(rule)
            continue
        if days > 365:
            result["stale_365"].append(rule)
        elif days > 180:
            result["stale_180"].append(rule)
        elif days > 90:
            result["stale_90"].append(rule)
        else:
            result["fresh"].append(rule)
    return result


def freshness_summary(freshness: dict) -> str:
    total = sum(len(v) for v in freshness.values())
    lines = [
        f"  [OK] {len(freshness['fresh'])}条在90天内验证",
        f"  [WARN] {len(freshness['stale_90'])}条超过90天",
        f"  [FAIL] {len(freshness['stale_180'])}条超过180天",
    ]
    if freshness["stale_365"]:
        lines.append(f"  [CRITICAL] {len(freshness['stale_365'])}条超过365天")
    return "\n".join(lines)
