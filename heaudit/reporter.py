import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from datetime import date
from heaudit.models import CheckResult


def terminal_report(results: list, project_name: str, registry=None) -> int:
    passed = [r for r in results if r.passed]
    failed = [r for r in results if not r.passed]
    hard = [r for r in failed if r.severity.value == "hard_block"]
    soft = [r for r in failed if r.severity.value == "soft_block"]
    score = len(passed) * 100 // max(len(results), 1)

    print("=" * 62)
    print(f"  [搜索] {project_name} — 合规扫描{' ' * 20}{date.today()}")
    print("=" * 62)
    print()

    if not failed:
        print("  [PASS] 全部通过 — 未发现合规问题")
        print(f"  [OK] {len(passed)} | [FAIL] 0 | 评分 {score}/100")
        return 0

    if hard:
        print(f"  [FAIL] 硬阻断 ({len(hard)}) — 必须修复")
        print()
        for r in hard:
            _print_result(r, "FAIL")
    if soft:
        print(f"  [WARN] 软阻断 ({len(soft)}) — 建议修复")
        print()
        for r in soft:
            _print_result(r, "WARN")

    print("-" * 62)
    print(f"  [OK] {len(passed)} | [FAIL] {len(hard)} | [WARN] {len(soft)} | 评分 {score}/100")
    print()

    if registry:
        _print_freshness(results)
        _print_trust_summary(results)

    print("=" * 62)
    return len(hard)


def _print_result(r: CheckResult, level: str):
    icon = "[FAIL]" if level == "FAIL" else "[WARN]"
    print(f"  {icon} {r.rule_id} — {r.detail}")
    if r.provenance:
        print(f"     法规: {r.provenance.law} {r.provenance.article}")
        print(f"     原文: {r.provenance.article_text[:100]}...")
        print(f"     罚款: {r.provenance.penalty}")
    if r.fix_hint:
        print(f"     修复: {r.fix_hint}")
    print()


def _print_freshness(results):
    today = date.today()
    fresh = 0
    stale_90 = 0
    stale_180 = 0
    for r in results:
        if r.provenance:
            try:
                vd = date.fromisoformat(r.provenance.last_verified)
                days = (today - vd).days
                if days > 180:
                    stale_180 += 1
                elif days > 90:
                    stale_90 += 1
                else:
                    fresh += 1
            except Exception:
                stale_90 += 1
        else:
            fresh += 1
    total = fresh + stale_90 + stale_180
    print(f"  [FRESH] 规则新鲜度")
    print(f"  [OK] {fresh}条在90天内  [WARN] {stale_90}条超过90天  [FAIL] {stale_180}条超过180天")
    if stale_180:
        print(f"  运行: heaudit rules --refresh")
    print()


def _print_trust_summary(results):
    l3 = sum(1 for r in results if getattr(r, 'trust_level', None) and str(r.trust_level) == "TrustLevel.L3_CERTIFIED")
    l2 = sum(1 for r in results if getattr(r, 'trust_level', None) and str(r.trust_level) == "TrustLevel.L2_VERIFIED")
    l1 = sum(1 for r in results if getattr(r, 'trust_level', None) and str(r.trust_level) == "TrustLevel.L1_COMMUNITY")
    print(f"  [TRUST] 规则来源")
    print(f"  L3: {l3}条  L2: {l2}条  L1: {l1}条")
    print()
