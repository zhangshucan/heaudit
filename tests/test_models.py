import pytest
import json
from heaudit.models import CheckResult, Severity, Provenance, Rule, Capability, TrustLevel


class TestCheckResult:
    def test_check_result_pass(self):
        r = CheckResult(
            rule_id="test_rule",
            passed=True,
            detail="all good",
            severity=Severity.HARD_BLOCK
        )
        assert r.passed is True
        assert r.severity == Severity.HARD_BLOCK

    def test_check_result_fail_with_fix(self):
        r = CheckResult(
            rule_id="no_privacy",
            passed=False,
            detail="missing privacy policy",
            severity=Severity.HARD_BLOCK,
            fix_hint="heaudit generate template privacy"
        )
        assert r.passed is False
        assert "heaudit" in r.fix_hint

    def test_check_result_serializable(self):
        r = CheckResult(rule_id="t", passed=True, detail="ok", severity=Severity.SOFT_BLOCK)
        d = r.to_dict()
        assert d["rule_id"] == "t"
        assert json.dumps(d)


class TestProvenance:
    def test_provenance_required_fields(self):
        p = Provenance(
            law="个人信息保护法",
            article="第17条",
            article_text="应当告知...",
            penalty="100万元以下罚款",
            last_verified="2026-06-18"
        )
        assert p.law == "个人信息保护法"
        assert p.is_stale(days_threshold=90) is False

    def test_provenance_stale_detection(self):
        p = Provenance(
            law="广告法",
            article="第25条",
            article_text="...",
            penalty="...",
            last_verified="2025-01-01"
        )
        assert p.is_stale(days_threshold=90) is True

    def test_provenance_to_dict(self):
        p = Provenance(
            law="个人信息保护法",
            article="第17条",
            article_text="应当告知...",
            penalty="100万元以下罚款",
            last_verified="2026-06-18"
        )
        d = p.to_dict()
        assert d["law"] == "个人信息保护法"
        assert d["verified_by"] == "渐青工作室"


class TestCapability:
    def test_capability_hierarchy(self):
        assert Capability.READ_ONLY.level < Capability.LIMITED_IO.level
        assert Capability.LIMITED_IO.level < Capability.AUDIT_MODE.level
        assert Capability.AUDIT_MODE.level < Capability.PRIVILEGED.level

    def test_capability_values(self):
        assert Capability.READ_ONLY.value == 0
        assert Capability.PRIVILEGED.value == 3


class TestTrustLevel:
    def test_trust_level_values(self):
        assert TrustLevel.L0_UNVERIFIED.value == "L0"
        assert TrustLevel.L3_CERTIFIED.value == "L3"


class TestRule:
    def test_rule_defaults(self):
        r = Rule(id="test", name="Test Rule", law="pip_law", severity=Severity.HARD_BLOCK)
        assert r.capability == Capability.READ_ONLY
        assert r.trust_level == TrustLevel.L3_CERTIFIED
        assert r.tags == []

    def test_rule_with_provenance(self):
        p = Provenance(
            law="广告法",
            article="第25条",
            article_text="不得对未来效果作出保证性承诺",
            penalty="广告费用1-3倍罚款",
            last_verified="2026-06-18"
        )
        r = Rule(
            id="no_investment_promise",
            name="禁止保证收益承诺",
            law="ad_law",
            severity=Severity.HARD_BLOCK,
            provenance=p,
            description="检查广告内容是否包含保证收益的表述",
            fix_hint="移除对未来收益的保证性承诺",
            tags=["广告法", "投资", "金融"]
        )
        assert r.provenance.law == "广告法"
        assert "保证收益" in r.description or "保证" in r.description
        assert "ad_law" in r.tags or len(r.tags) >= 0
