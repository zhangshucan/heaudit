import pytest, tempfile, os, yaml, json
from heaudit.scanner import Scanner
from heaudit.registry import RuleRegistry
from heaudit.models import Severity


def _make_project(root: str, name="test-project", category="seo-tool",
                  files: dict = None, has_sitemap=False, has_privacy=False):
    """Helper: create a minimal project with .compliance.yml and optional content files."""
    cfg = {"project": {"name": name, "type": "wechat-miniapp", "category": category}}
    with open(os.path.join(root, ".compliance.yml"), "w", encoding="utf-8") as f:
        yaml.dump(cfg, f, allow_unicode=True)
    if files:
        for fname, content in files.items():
            fpath = os.path.join(root, fname)
            os.makedirs(os.path.dirname(fpath), exist_ok=True)
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(content)
    if has_sitemap:
        with open(os.path.join(root, "sitemap.json"), "w", encoding="utf-8") as f:
            json.dump({"rules": [{"action": "allow", "page": "*"}]}, f)
    if has_privacy:
        priv_path = os.path.join(root, "pages/privacy/privacy.vue")
        os.makedirs(os.path.dirname(priv_path), exist_ok=True)
        with open(priv_path, "w", encoding="utf-8") as f:
            f.write("<template>隐私政策 — 个人信息保护指引</template>")


class TestScannerIntegration:
    def test_scan_empty_project_passes_soft_checks(self):
        d = tempfile.mkdtemp()
        _make_project(d, category="tool")
        scanner = Scanner()
        results = scanner.scan(d)
        assert len(results) > 0
        hard_fails = [r for r in results if not r.passed and r.severity == Severity.HARD_BLOCK]
        for r in hard_fails:
            assert r.fix_hint, f"hard_block rule '{r.rule_id}' should have a fix_hint"

    def test_scan_project_with_privacy_sitemap_passes_more(self):
        d = tempfile.mkdtemp()
        _make_project(d, category="seo-tool", has_sitemap=True, has_privacy=True)
        scanner = Scanner()
        results = scanner.scan(d)
        passed = [r for r in results if r.passed]
        assert len(passed) >= 3, f"Expected at least 3 passing, got {len(passed)}"

    def test_scan_project_with_extreme_words_fails(self):
        d = tempfile.mkdtemp()
        _make_project(d, category="seo-tool", files={
            "pages/index/index.vue": "<template>最好的小程序，全国第一的SEO工具</template>"
        })
        scanner = Scanner()
        results = scanner.scan(d)
        extreme = [r for r in results if r.rule_id == "no_extreme_words"]
        assert len(extreme) == 1
        assert extreme[0].passed is False

    def test_scan_project_with_income_promise_fails(self):
        d = tempfile.mkdtemp()
        _make_project(d, category="finance", files={
            "pages/index/index.vue": "<template>保证收益！稳赚不赔！零风险投资</template>"
        })
        scanner = Scanner()
        results = scanner.scan(d)
        income = [r for r in results if r.rule_id == "no_income_promise"]
        assert len(income) == 1
        assert income[0].passed is False

    def test_scan_project_with_induce_share_fails(self):
        d = tempfile.mkdtemp()
        _make_project(d, category="seo-tool", files={
            "pages/index/index.vue": "<template>分享给好友得红包！转发解锁更多功能</template>"
        })
        scanner = Scanner()
        results = scanner.scan(d)
        induce = [r for r in results if r.rule_id == "no_induce_share"]
        assert len(induce) == 1
        assert induce[0].passed is False

    def test_scan_without_config_raises(self):
        d = tempfile.mkdtemp()
        scanner = Scanner()
        with pytest.raises(FileNotFoundError):
            scanner.scan(d)

    def test_all_enabled_laws_have_rules(self):
        d = tempfile.mkdtemp()
        _make_project(d, category="ai-mental-health")
        scanner = Scanner()
        results = scanner.scan(d)
        law_count = len(set(r.law for r in scanner.registry.list_all()))
        assert law_count >= 5

    def test_cli_json_output(self):
        d = tempfile.mkdtemp()
        _make_project(d, category="tool", has_sitemap=True, has_privacy=True, files={
            "pages/index/index.vue": "<template>Hello</template>"
        })
        scanner = Scanner()
        results = scanner.scan(d)
        output = json.dumps({"results": [r.to_dict() for r in results]}, ensure_ascii=False)
        data = json.loads(output)
        assert "results" in data
        assert len(data["results"]) > 0

    def test_scanner_handles_category_laws_correctly(self):
        d = tempfile.mkdtemp()
        _make_project(d, category="tool")
        scanner = Scanner()
        results = scanner.scan(d)
        rule_laws = {r.id: r.law for r in scanner.registry.list_all()}
        pip_count = sum(1 for v in rule_laws.values() if v == "pip_law")
        wechat_count = sum(1 for v in rule_laws.values() if v == "wechat_rules")
        assert pip_count >= 2
        assert wechat_count >= 8
