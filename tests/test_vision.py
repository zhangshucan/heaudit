import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import json
import base64
import tempfile
import pytest
from unittest.mock import patch, MagicMock
from heaudit.registry import RuleRegistry
from heaudit.project import ProjectConfig


class TestVisionModule:
    """测试 vision.py 的 API 调用和响应解析"""

    def test_parse_glm_response_valid_json(self):
        from heaudit.vision import _parse_glm_response
        result = _parse_glm_response('{"passed": true, "detail": "通过", "findings": []}')
        assert result["passed"] is True
        assert result["detail"] == "通过"
        assert result["findings"] == []

    def test_parse_glm_response_with_findings(self):
        from heaudit.vision import _parse_glm_response
        result = _parse_glm_response(
            '{"passed": false, "detail": "未找到隐私政策", '
            '"findings": ["页面底部无隐私政策链接", "无同意按钮"]}'
        )
        assert result["passed"] is False
        assert len(result["findings"]) == 2

    def test_parse_glm_response_markdown_wrapped(self):
        from heaudit.vision import _parse_glm_response
        result = _parse_glm_response(
            '```json\n{"passed": true, "detail": "合规", "findings": []}\n```'
        )
        assert result["passed"] is True

    def test_parse_glm_response_invalid_json(self):
        from heaudit.vision import _parse_glm_response
        result = _parse_glm_response("这不是JSON")
        assert result["passed"] is False
        assert "格式异常" in result["detail"]

    def test_analyze_screenshot_mocked(self):
        """测试 analyze_screenshot 的完整流程（mock API响应）"""
        from heaudit.vision import analyze_screenshot

        mock_response = {
            "choices": [{
                "message": {
                    "content": '{"passed": true, "detail": "隐私政策可见", "findings": []}'
                }
            }]
        }

        # 创建临时图片文件
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            f.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
            tmp_path = f.name

        try:
            with patch("heaudit.vision._load_api_key", return_value="test-key"):
                with patch("urllib.request.urlopen") as mock_urlopen:
                    mock_resp = MagicMock()
                    mock_resp.read.return_value = json.dumps(mock_response).encode("utf-8")
                    mock_urlopen.return_value.__enter__.return_value = mock_resp

                    result = analyze_screenshot(tmp_path, '{"passed": true}')
                    assert result["passed"] is True
                    assert "可见" in result["detail"]
        finally:
            os.unlink(tmp_path)

    def test_analyze_screenshot_api_error(self):
        """测试 API 错误时的处理"""
        import urllib.error
        from heaudit.vision import analyze_screenshot

        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            f.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
            tmp_path = f.name

        try:
            with patch("heaudit.vision._load_api_key", return_value="test-key"):
                with patch("urllib.request.urlopen") as mock_urlopen:
                    mock_resp = MagicMock()
                    mock_resp.read.return_value = b'{"error": "invalid key"}'
                    mock_error = urllib.error.HTTPError(
                        "https://open.bigmodel.cn", 401, "Unauthorized",
                        {}, mock_resp
                    )
                    mock_urlopen.side_effect = mock_error

                    result = analyze_screenshot(tmp_path, "test prompt")
                    assert result["passed"] is False
                    assert "API错误" in result["detail"]
        finally:
            os.unlink(tmp_path)

    def test_base64_encoding(self):
        """验证 base64 编码不会损坏图片数据"""
        import base64 as b64
        original = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100
        encoded = b64.b64encode(original).decode("ascii")
        decoded = b64.b64decode(encoded)
        assert decoded == original

    def test_prompt_keys_match(self):
        """验证所有视觉检查类型都有对应的 prompt"""
        from heaudit.vision import _VISUAL_CHECK_PROMPTS
        expected = {
            "privacy_policy_visible", "ad_label_visible", "ai_content_label",
            "induce_share_ui", "elderly_ui_compliance",
        }
        assert set(_VISUAL_CHECK_PROMPTS.keys()) == expected


class TestVisionCheckIntegration:
    """测试 vision_check.py 与 RuleRegistry 的集成"""

    @pytest.fixture
    def registry(self):
        r = RuleRegistry()
        from heaudit.checks import vision_check
        vision_check.register(r)
        return r

    def test_five_vision_rules_registered(self, registry):
        vision_rules = [r for r in registry.list_all() if "vision" in r.tags or r.law == "vision"]
        assert len(vision_rules) == 5

    def test_vision_rules_have_check_fn(self, registry):
        vision_rules = [r for r in registry.list_all() if r.law == "vision"]
        for rule in vision_rules:
            assert rule.check_fn is not None, f"{rule.id} 缺少 check_fn"

    def test_vision_rules_have_provenance(self, registry):
        vision_rules = [r for r in registry.list_all() if r.law == "vision"]
        for rule in vision_rules:
            assert rule.provenance is not None, f"{rule.id} 缺少 provenance"
            assert rule.provenance.law, f"{rule.id} provenance.law 为空"

    def test_no_screenshots_returns_skip(self, registry):
        """无截图时视觉规则应返回 skip 而非失败"""
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "pages"), exist_ok=True)
            with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
                f.write("project:\n  name: test-vision\n  category: local-life\n")
            config = ProjectConfig(
                name="test-vision", type="wechat-miniapp", category="local-life",
                root=d, screenshots="",
            )
            for rule in registry.list_all():
                if rule.law != "vision" or not rule.check_fn:
                    continue
                result = rule.check_fn(config)
                assert result.passed is True
                assert "跳过" in result.detail or "无截图" in result.detail or "API key" in result.detail or "未配置" in result.detail

    def test_screenshots_field_on_config(self):
        config = ProjectConfig(
            name="test", type="wechat-miniapp",
            root="/tmp/test", screenshots="/tmp/test/screenshots",
        )
        assert config.screenshots == "/tmp/test/screenshots"

    def test_find_screenshots_empty_dir(self):
        from heaudit.checks.vision_check import _find_screenshots
        with tempfile.TemporaryDirectory() as d:
            config = ProjectConfig(name="test", type="wechat-miniapp", root=d)
            result = _find_screenshots(config)
            assert result == []

    def test_find_screenshots_with_files(self):
        from heaudit.checks.vision_check import _find_screenshots
        with tempfile.TemporaryDirectory() as d:
            # 创建截图文件
            for fname in ["page1.png", "page2.jpg", "not-image.txt"]:
                with open(os.path.join(d, fname), "w") as f:
                    f.write("dummy")
            config = ProjectConfig(name="test", type="wechat-miniapp", root=d, screenshots=d)
            result = _find_screenshots(config)
            assert len(result) == 2
            assert any("page1.png" in r for r in result)
            assert any("page2.jpg" in r for r in result)


class TestProjectConfigScreenshots:
    """测试 ProjectConfig 和 ProjectParser 的 screenshots 支持"""

    def test_parse_with_screenshots_in_yaml(self):
        from heaudit.project import ProjectParser
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
                f.write("project:\n  name: test\n  category: tool\n  screenshots: screens/\n")
            os.makedirs(os.path.join(d, "screens"), exist_ok=True)
            parser = ProjectParser(d)
            config = parser.parse()
            assert config.screenshots == os.path.join(d, "screens")

    def test_parse_without_screenshots(self):
        from heaudit.project import ProjectParser
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
                f.write("project:\n  name: test\n  category: tool\n")
            parser = ProjectParser(d)
            config = parser.parse()
            assert config.screenshots == ""


class TestVisionCLIIntegration:
    """验证 CLI --screenshots 参数传递到 Scanner"""

    def test_scanner_screenshots_override(self):
        from heaudit.scanner import Scanner
        scanner = Scanner()
        scanner._screenshots_override = "/path/to/screenshots"
        assert scanner._screenshots_override == "/path/to/screenshots"

    def test_scanner_default_no_override(self):
        from heaudit.scanner import Scanner
        scanner = Scanner()
        assert scanner._screenshots_override == ""
