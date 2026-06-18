import pytest, yaml
from heaudit.registry import RuleRegistry
from heaudit.models import Rule, Severity, Provenance, Capability


class TestRuleRegistry:
    def test_register_and_get(self):
        reg = RuleRegistry()
        rule = Rule(id="test_1", name="Test", law="pip_law", severity=Severity.HARD_BLOCK)
        reg.register(rule)
        assert reg.get("test_1") is rule
        assert len(reg.list_all()) == 1

    def test_register_duplicate_raises(self):
        reg = RuleRegistry()
        reg.register(Rule(id="dup", name="A", law="ad_law", severity=Severity.SOFT_BLOCK))
        with pytest.raises(ValueError):
            reg.register(Rule(id="dup", name="B", law="ai_law", severity=Severity.HARD_BLOCK))

    def test_list_by_law(self):
        reg = RuleRegistry()
        reg.register(Rule(id="r1", name="R1", law="pip_law", severity=Severity.HARD_BLOCK))
        reg.register(Rule(id="r2", name="R2", law="ad_law", severity=Severity.SOFT_BLOCK))
        reg.register(Rule(id="r3", name="R3", law="pip_law", severity=Severity.SOFT_BLOCK))
        pip_rules = reg.list_by_law("pip_law")
        assert len(pip_rules) == 2
        assert {r.id for r in pip_rules} == {"r1", "r3"}

    def test_list_by_capability(self):
        reg = RuleRegistry()
        reg.register(Rule(id="ro", name="RO", law="pip_law", severity=Severity.SOFT_BLOCK,
                          capability=Capability.READ_ONLY))
        reg.register(Rule(id="li", name="LI", law="ad_law", severity=Severity.SOFT_BLOCK,
                          capability=Capability.LIMITED_IO))
        assert len(reg.list_by_capability(Capability.READ_ONLY)) == 1

    def test_load_from_yaml_plugin(self, tmp_path):
        plugin = {
            "plugin": {"name": "test-plugin", "version": "1.0"},
            "rules": [{
                "id": "yaml_rule_1", "name": "YAML Rule", "law": "ad_law",
                "severity": "hard_block", "pattern": "test_pattern", "fix": "test fix",
                "provenance": {"law": "广告法", "article": "第9条", "article_text": "...",
                               "penalty": "...", "last_verified": "2026-06-18"}
            }]
        }
        f = tmp_path / "plugin.yaml"
        with open(f, "w", encoding="utf-8") as fh:
            yaml.dump(plugin, fh, allow_unicode=True)
        reg = RuleRegistry()
        reg.load_yaml_plugin(str(f))
        rule = reg.get("yaml_rule_1")
        assert rule.name == "YAML Rule"
        assert rule.pattern == "test_pattern"

    def test_filter_enabled(self):
        reg = RuleRegistry()
        reg.register(Rule(id="r1", name="R1", law="pip_law", severity=Severity.HARD_BLOCK))
        reg.register(Rule(id="r2", name="R2", law="ad_law", severity=Severity.SOFT_BLOCK))
        filtered = reg.filter_enabled(["pip_law"])
        assert len(filtered) == 1
        assert filtered[0].id == "r1"

    def test_len(self):
        reg = RuleRegistry()
        assert len(reg) == 0
        reg.register(Rule(id="r1", name="R1", law="pip_law", severity=Severity.HARD_BLOCK))
        assert len(reg) == 1
