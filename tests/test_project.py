import pytest
import tempfile, os, yaml
from heaudit.project import ProjectParser, ProjectConfig


class TestProjectParser:
    def test_parse_minimal_config(self):
        cfg = {"project": {"name": "test", "type": "wechat-miniapp"}}
        d = tempfile.mkdtemp()
        with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True)
        parser = ProjectParser(d)
        result = parser.parse()
        assert result.name == "test"
        assert result.type == "wechat-miniapp"
        assert isinstance(result.enabled_rules, list)

    def test_parse_with_rule_overrides(self):
        cfg = {
            "project": {"name": "t2", "type": "wechat-miniapp"},
            "rules": {
                "pip_law": {"privacy_policy": "hard_block"},
                "ad_law": {"medical_disclaimer": "soft_block"},
            }
        }
        d = tempfile.mkdtemp()
        with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True)
        parser = ProjectParser(d)
        result = parser.parse()
        assert result.rules["pip_law"]["privacy_policy"] == "hard_block"

    def test_missing_config_raises(self):
        d = tempfile.mkdtemp()
        parser = ProjectParser(d)
        with pytest.raises(FileNotFoundError):
            parser.parse()

    def test_category_defaults(self):
        cfg = {"project": {"name": "t3", "type": "wechat-miniapp", "category": "ai-mental-health"}}
        d = tempfile.mkdtemp()
        with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True)
        parser = ProjectParser(d)
        result = parser.parse()
        assert "ai_law" in result.enabled_laws

    def test_enabled_laws_default(self):
        cfg = {"project": {"name": "t4", "type": "wechat-miniapp"}}
        d = tempfile.mkdtemp()
        with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True)
        parser = ProjectParser(d)
        result = parser.parse()
        assert "pip_law" in result.enabled_laws
        assert "ad_law" in result.enabled_laws
