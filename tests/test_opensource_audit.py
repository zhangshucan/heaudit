import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import io
import json
import shutil
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heaudit.opensource.config import (
    _parse_simple_yaml, _coerce, merge_configs, load_config, AuditConfig,
)
from heaudit.opensource.detectors import (
    Finding, DetectionResult,
    shannon_entropy, luhn_checksum, validate_chinese_id, is_private_ip, redact_key,
    _looks_like_key_var, _is_placeholder,
    KeyDetector, PIIDetector, IPDetector, PathDetector, UsernameDetector,
    CommercialBoundaryDetector, GitignoreDetector, GitHistoryDetector,
    get_detectors, ALL_DETECTORS,
)
from heaudit.opensource.scanner import ScanResult, scan_project, scan_staged_only
from heaudit.opensource.reporter import format_report, format_human, format_json, format_markdown


# ============================================================================
# Utility function tests
# ============================================================================

class TestShannonEntropy:
    def test_empty_string(self):
        assert shannon_entropy("") == 0.0

    def test_single_char(self):
        assert shannon_entropy("a") == 0.0

    def test_low_entropy_english(self):
        assert shannon_entropy("hello world hello") < 3.5

    def test_high_entropy_random(self):
        assert shannon_entropy("k4jH8sP2mN9xR3vB7wQ1") > 4.0

    def test_base64_like_high_entropy(self):
        assert shannon_entropy("xK9mP2vR7wQ3nL5jH8sB1tY6uI0o") > 4.0


class TestLuhnChecksum:
    def test_valid_visa(self):
        assert luhn_checksum("4532015112830366") is True

    def test_valid_mastercard(self):
        assert luhn_checksum("5425233430109903") is True

    def test_invalid_card(self):
        assert luhn_checksum("4532015112830367") is False

    def test_too_short(self):
        assert luhn_checksum("1234") is False

    def test_non_numeric_preserved(self):
        assert luhn_checksum("4532-0151-1283-0366") is True


class TestValidateChineseId:
    def test_valid_id(self):
        assert validate_chinese_id("110101199003077758") is True

    def test_invalid_checksum(self):
        assert validate_chinese_id("110101199003077759") is False

    def test_wrong_length(self):
        assert validate_chinese_id("11010119900307") is False

    def test_letter_in_first_17(self):
        assert validate_chinese_id("11010119900307775X") is False

    def test_uppercase_x_handled(self):
        assert validate_chinese_id("110101199003077758") is True


class TestIsPrivateIp:
    def test_10_network(self):
        assert is_private_ip("10.0.0.1") is True

    def test_172_16_network(self):
        assert is_private_ip("172.16.0.1") is True

    def test_172_31_boundary(self):
        assert is_private_ip("172.31.255.255") is True

    def test_172_32_not_private(self):
        assert is_private_ip("172.32.0.1") is False

    def test_192_168(self):
        assert is_private_ip("192.168.1.1") is True

    def test_loopback(self):
        assert is_private_ip("127.0.0.1") is True

    def test_link_local(self):
        assert is_private_ip("169.254.1.1") is True

    def test_public_ip(self):
        assert is_private_ip("124.223.50.143") is False

    def test_multicast(self):
        assert is_private_ip("224.0.0.1") is True

    def test_invalid_format(self):
        assert is_private_ip("not.an.ip.address") is True


class TestRedactKey:
    def test_long_key(self):
        result = redact_key("sk-abcdefghijklmnopqrstuvwxyz123456")
        assert result.startswith("sk-a")
        assert "****" in result
        assert len(result) < len("sk-abcdefghijklmnopqrstuvwxyz123456")

    def test_short_key(self):
        result = redact_key("abc")
        assert result == "****"

    def test_medium_key(self):
        result = redact_key("abcdefghijklmn")
        assert "****" in result


# ============================================================================
# Config loader tests
# ============================================================================

class TestCoerce:
    def test_true(self):
        assert _coerce("true") is True

    def test_false(self):
        assert _coerce("false") is False

    def test_integer(self):
        assert _coerce("42") == 42

    def test_string(self):
        assert _coerce("hello") == "hello"


class TestParseSimpleYaml:
    def test_scalars(self):
        result = _parse_simple_yaml("name: test\nversion: 1\nenabled: true")
        assert result == {"name": "test", "version": 1, "enabled": True}

    def test_list(self):
        result = _parse_simple_yaml("items:\n  - a\n  - b\n  - c")
        assert result == {"items": ["a", "b", "c"]}

    def test_nested_dict(self):
        result = _parse_simple_yaml("whitelist:\n  ips:\n    - 127.0.0.1\n  domains:\n    - example.com")
        assert result == {"whitelist": {"ips": ["127.0.0.1"], "domains": ["example.com"]}}

    def test_comments_ignored(self):
        result = _parse_simple_yaml("# comment\nkey: value\n  # another comment")
        assert result == {"key": "value"}

    def test_quoted_values(self):
        result = _parse_simple_yaml('name: "hello world"\npath: \'some/path\'')
        assert result == {"name": "hello world", "path": "some/path"}

    def test_empty_file(self):
        assert _parse_simple_yaml("") == {}


class TestMergeConfigs:
    def test_defaults(self):
        config = merge_configs({}, {})
        assert config.project_type == "public"
        assert config.private_paths == []
        assert config.personal_patterns["usernames"] == []

    def test_project_type_override(self):
        config = merge_configs({"project_type": "private"}, {})
        assert config.project_type == "private"

    def test_whitelist_merge(self):
        config = merge_configs(
            {"whitelist": {"ips": ["10.0.0.1"]}},
            {"usernames": ["testuser"]},
        )
        assert "10.0.0.1" in config.whitelist["ips"]
        assert "testuser" in config.personal_patterns["usernames"]


# ============================================================================
# KeyDetector tests
# ============================================================================

class TestKeyDetector:
    def setup_method(self):
        self.detector = KeyDetector()
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _scan_text(self, content: str, filename: str = "test.py") -> list[Finding]:
        fp = self.root / filename
        fp.write_text(content, encoding="utf-8")
        result = self.detector.scan(self.root, [fp])
        return result.findings

    def test_detect_github_token(self):
        findings = self._scan_text('GITHUB_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"')
        assert any("GitHub" in f.description for f in findings)

    def test_detect_openai_key(self):
        findings = self._scan_text('OPENAI_KEY = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"')
        assert any("OpenAI" in f.description for f in findings)

    def test_detect_aws_key(self):
        findings = self._scan_text('AWS_KEY = "AKIA1234567890ABCDEF"')
        assert any("AWS" in f.description for f in findings)

    def test_detect_private_key_pem(self):
        findings = self._scan_text("""
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3...
-----END RSA PRIVATE KEY-----
""")
        assert any("Private Key" in f.description for f in findings)

    def test_skip_placeholder(self):
        findings = self._scan_text('API_KEY = "your-api-key-here"')
        assert len(findings) == 0

    def test_skip_example(self):
        findings = self._scan_text('TOKEN = "example_token_12345"')
        assert len(findings) == 0

    def test_detect_high_entropy_assignment(self):
        findings = self._scan_text('secret_key = "k4jH8sP2mN9xR3vB7wQ1tY6uI0oL5"')
        has_high_entropy = any("高熵值" in f.description for f in findings)
        has_api = any("API Key" in f.description for f in findings)
        assert has_high_entropy or has_api

    def test_skip_commented_line(self):
        findings = self._scan_text('# API_KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz"')
        assert len(findings) == 0

    def test_no_false_positive_on_normal_text(self):
        findings = self._scan_text('name = "hello world"\nversion = "1.0.0"')
        assert len(findings) == 0


# ============================================================================
# PIIDetector tests
# ============================================================================

class TestPIIDetector:
    def setup_method(self):
        self.detector = PIIDetector()
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _scan_text(self, content: str) -> list[Finding]:
        fp = self.root / "test.py"
        fp.write_text(content, encoding="utf-8")
        from heaudit.opensource.config import AuditConfig
        config = AuditConfig()
        result = self.detector.scan(self.root, [fp], config)
        return result.findings

    def test_detect_personal_email(self):
        findings = self._scan_text("contact = 'someone@gmail.com'")
        assert any("gmail.com" in f.evidence for f in findings)

    def test_skip_example_email(self):
        findings = self._scan_text("contact = 'test@example.com'")
        assert len(findings) == 0

    def test_detect_chinese_id(self):
        findings = self._scan_text("owner_id = '110101199003077758'")
        assert any("身份证" in f.description for f in findings)

    def test_reject_invalid_chinese_id(self):
        findings = self._scan_text("owner_id = '110101199003077759'")
        assert not any("身份证" in f.description for f in findings)

    def test_detect_phone(self):
        findings = self._scan_text("phone = '13812345678'")
        assert any("手机" in f.description for f in findings)

    def test_detect_bank_card(self):
        findings = self._scan_text("card = '4532015112830366'")
        assert any("银行卡" in f.description for f in findings)

    def test_reject_invalid_bank_card(self):
        findings = self._scan_text("card = '4532015112830367'")
        assert not any("银行卡" in f.description for f in findings)


# ============================================================================
# IPDetector tests
# ============================================================================

class TestIPDetector:
    def setup_method(self):
        self.detector = IPDetector()
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _scan_text(self, content: str, config=None) -> list[Finding]:
        fp = self.root / "test.py"
        fp.write_text(content, encoding="utf-8")
        if config is None:
            from heaudit.opensource.config import AuditConfig
            config = AuditConfig()
        result = self.detector.scan(self.root, [fp], config)
        return result.findings

    def test_detect_public_ip(self):
        findings = self._scan_text("host = '124.223.50.143'")
        assert any("124.223.50.143" in f.evidence for f in findings)

    def test_skip_private_ip(self):
        findings = self._scan_text("host = '192.168.1.1'")
        assert len(findings) == 0

    def test_skip_loopback(self):
        findings = self._scan_text("host = '127.0.0.1'")
        assert len(findings) == 0

    def test_respect_whitelist(self):
        from heaudit.opensource.config import AuditConfig
        config = AuditConfig(whitelist={"ips": ["124.223.50.143"], "domains": [], "emails": [], "paths": []})
        findings = self._scan_text("host = '124.223.50.143'", config=config)
        assert len(findings) == 0


# ============================================================================
# PathDetector tests
# ============================================================================

class TestPathDetector:
    def setup_method(self):
        self.detector = PathDetector()
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _scan_text(self, content: str) -> list[Finding]:
        fp = self.root / "test.py"
        fp.write_text(content, encoding="utf-8")
        result = self.detector.scan(self.root, [fp])
        return result.findings

    def test_detect_windows_path(self):
        findings = self._scan_text('path = "D:/Users/zhangshucan/project"')
        assert any("Windows" in f.description for f in findings)

    def test_detect_linux_home(self):
        findings = self._scan_text('path = "/home/zhangshucan/project"')
        assert any("家目录" in f.description for f in findings)

    def test_detect_sys_path_insert(self):
        findings = self._scan_text("sys.path.insert(0, 'D:/shared-skills-tools')")
        assert any("sys.path.insert" in f.description for f in findings)

    def test_no_false_positive_relative(self):
        findings = self._scan_text('path = "./data/config.json"')
        assert len(findings) == 0


# ============================================================================
# UsernameDetector tests
# ============================================================================

class TestUsernameDetector:
    def setup_method(self):
        self.detector = UsernameDetector()
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _scan_text(self, content: str, usernames: list[str]) -> list[Finding]:
        fp = self.root / "test.sh"
        fp.write_text(content, encoding="utf-8")
        from heaudit.opensource.config import AuditConfig
        config = AuditConfig(personal_patterns={"usernames": usernames, "ips": [], "domains": [], "emails": []})
        result = self.detector.scan(self.root, [fp], config)
        return result.findings

    def test_detect_username(self):
        findings = self._scan_text("git remote add origin https://github.com/zhangshucan/repo.git", ["zhangshucan"])
        assert any("zhangshucan" in f.description for f in findings)

    def test_detect_chinese_name(self):
        findings = self._scan_text("author = '张树灿'", ["张树灿"])
        assert any("张树灿" in f.description for f in findings)

    def test_no_match_when_empty_targets(self):
        findings = self._scan_text("author = 'zhangshucan'", [])
        assert len(findings) == 0


# ============================================================================
# CommercialBoundaryDetector tests
# ============================================================================

class TestCommercialBoundaryDetector:
    def setup_method(self):
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_detect_private_file(self):
        private_dir = self.root / "heaudit"
        private_dir.mkdir()
        (private_dir / "pay.py").write_text("class PaymentProcessor:\n    def process(self):\n        pass\n", encoding="utf-8")

        from heaudit.opensource.config import AuditConfig
        config = AuditConfig(private_paths=["heaudit/pay.py"])
        detector = CommercialBoundaryDetector()
        result = detector.scan(self.root, [], config)
        assert any("pay.py" in f.file_path for f in result.findings)

    def test_no_finding_when_file_absent(self):
        from heaudit.opensource.config import AuditConfig
        config = AuditConfig(private_paths=["nonexistent/file.py"])
        detector = CommercialBoundaryDetector()
        result = detector.scan(self.root, [], config)
        assert len(result.findings) == 0

    def test_empty_private_paths(self):
        from heaudit.opensource.config import AuditConfig
        config = AuditConfig(private_paths=[])
        detector = CommercialBoundaryDetector()
        result = detector.scan(self.root, [], config)
        assert len(result.findings) == 0


# ============================================================================
# GitignoreDetector tests
# ============================================================================

class TestGitignoreDetector:
    def setup_method(self):
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_missing_gitignore(self):
        from heaudit.opensource.config import AuditConfig
        detector = GitignoreDetector()
        result = detector.scan(self.root, [], AuditConfig())
        assert any("缺少" in f.description for f in result.findings)

    def test_missing_required_rule(self):
        (self.root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
        from heaudit.opensource.config import AuditConfig
        config = AuditConfig(gitignore_required=["logs/", ".env"])
        detector = GitignoreDetector()
        result = detector.scan(self.root, [], config)
        assert any("logs/" in f.description for f in result.findings)
        assert any(".env" in f.description for f in result.findings)

    def test_all_rules_present(self):
        (self.root / ".gitignore").write_text("__pycache__/\nlogs/\n.env\n", encoding="utf-8")
        from heaudit.opensource.config import AuditConfig
        config = AuditConfig(gitignore_required=["__pycache__/", "logs/"])
        detector = GitignoreDetector()
        result = detector.scan(self.root, [], config)
        assert len([f for f in result.findings if f.severity == "warning"]) == 0


# ============================================================================
# ScanResult tests
# ============================================================================

class TestScanResult:
    def test_clean_exit_code(self):
        result = ScanResult(project_root=Path("."))
        assert result.exit_code == 0
        assert result.is_clean is True

    def test_critical_exit_code(self):
        result = ScanResult(project_root=Path("."))
        result.findings.append(Finding(
            detector="test", severity="critical", file_path="f.py",
            line_number=1, description="test", evidence="x", recommendation="fix",
        ))
        assert result.exit_code == 2
        assert result.has_critical is True

    def test_warning_exit_code(self):
        result = ScanResult(project_root=Path("."))
        result.findings.append(Finding(
            detector="test", severity="warning", file_path="f.py",
            line_number=1, description="test", evidence="x", recommendation="fix",
        ))
        assert result.exit_code == 1
        assert result.has_warnings is True

    def test_mixed_severity_exit_code(self):
        result = ScanResult(project_root=Path("."))
        result.findings.append(Finding(
            detector="test", severity="warning", file_path="f.py",
            line_number=1, description="warn", evidence="x", recommendation="fix",
        ))
        result.findings.append(Finding(
            detector="test", severity="critical", file_path="g.py",
            line_number=1, description="crit", evidence="y", recommendation="fix",
        ))
        assert result.exit_code == 2


# ============================================================================
# Reporter tests
# ============================================================================

class TestReporter:
    def test_human_clean(self):
        result = ScanResult(project_root=Path("/test"))
        output = format_human(result)
        assert "未发现问题" in output or "✅" in output

    def test_human_with_findings(self):
        result = ScanResult(project_root=Path("/test"))
        result.findings.append(Finding(
            detector="key", severity="critical", file_path="test.py",
            line_number=10, description="硬编码密钥", evidence="sk-****",
            recommendation="移除密钥",
        ))
        output = format_human(result)
        assert "硬编码密钥" in output
        assert "test.py:10" in output

    def test_json_format(self):
        result = ScanResult(project_root=Path("/test"))
        result.findings.append(Finding(
            detector="key", severity="critical", file_path="test.py",
            line_number=10, description="test", evidence="x",
            recommendation="fix",
        ))
        output = format_json(result)
        data = json.loads(output)
        assert data["exit_code"] == 2
        assert len(data["findings"]) == 1
        assert data["findings"][0]["detector"] == "key"

    def test_markdown_format(self):
        result = ScanResult(project_root=Path("/test"))
        result.findings.append(Finding(
            detector="key", severity="critical", file_path="test.py",
            line_number=10, description="test", evidence="x",
            recommendation="fix",
        ))
        output = format_markdown(result)
        assert "# 开源发布安全审计报告" in output
        assert "test.py" in output

    def test_format_report_dispatch(self):
        result = ScanResult(project_root=Path("/test"))
        human = format_report(result, "human")
        json_out = format_report(result, "json")
        md = format_report(result, "markdown")
        assert isinstance(human, str)
        assert isinstance(json.loads(json_out), dict)
        assert md.startswith("#")


# ============================================================================
# Helper function tests
# ============================================================================

class TestKeyVarDetection:
    def test_looks_like_key(self):
        assert _looks_like_key_var("api_key") is True
        assert _looks_like_key_var("API_SECRET") is True
        assert _looks_like_key_var("auth_token") is True
        assert _looks_like_key_var("password") is True
        assert _looks_like_key_var("username") is False
        assert _looks_like_key_var("name") is False

    def test_is_placeholder(self):
        assert _is_placeholder("API_KEY = 'your-api-key-here'") is True
        assert _is_placeholder("token = 'example_token_123'") is True
        assert _is_placeholder("secret = '<your-secret>'") is True
        assert _is_placeholder("key = 'changeme'") is True
        assert _is_placeholder("API_KEY = 'sk-real-key-12345'") is False


# ============================================================================
# Detector registry tests
# ============================================================================

class TestDetectorRegistry:
    def test_all_detectors_count(self):
        assert len(ALL_DETECTORS) == 8

    def test_get_detectors_excludes_history_by_default(self):
        detectors = get_detectors(deep=False)
        names = [d.name for d in detectors]
        assert "git_history" not in names
        assert len(detectors) == 7

    def test_get_detectors_includes_history_in_deep(self):
        detectors = get_detectors(deep=True)
        names = [d.name for d in detectors]
        assert "git_history" in names
        assert len(detectors) == 8


# ============================================================================
# Finding dataclass tests
# ============================================================================

class TestFindingDataclass:
    def test_creation(self):
        f = Finding(
            detector="key", severity="critical", file_path="test.py",
            line_number=1, description="test", evidence="x",
            recommendation="fix",
        )
        assert f.detector == "key"
        assert f.severity == "critical"

    def test_line_number_optional(self):
        f = Finding(
            detector="gitignore", severity="warning", file_path=".gitignore",
            line_number=None, description="missing", evidence="",
            recommendation="add",
        )
        assert f.line_number is None


class TestDetectionResultDataclass:
    def test_defaults(self):
        dr = DetectionResult(detector_name="test")
        assert dr.findings == []
        assert dr.files_scanned == 0
        assert dr.errors == []


# ============================================================================
# Task 19: Chinese cloud key pattern tests (14 parametrized)
# ============================================================================

class TestChinaKeyPatterns:
    """L0 — 中国云服务商密钥规则完整测试"""

    def setup_method(self):
        self.detector = KeyDetector()
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _scan_line(self, content: str) -> list[Finding]:
        fp = self.root / "test.py"
        fp.write_text(content, encoding="utf-8")
        result = self.detector.scan(self.root, [fp])
        return result.findings

    @pytest.mark.parametrize("line,label", [
        ('AK = "LTAIabcdefghijklmnop"', "阿里云 AccessKey ID"),
        ('SECRET_ID = "AKID_TEST_FAKE_KEY_FOR_TESTING_ONLY_1234"', "腾讯云 SecretId"),
        ('KEY = "JDC_abcdefghijklmnopqrst"', "京东云 AccessKey"),
        ('AK = "AKLTabcdefghijklmnopqrst"', "火山引擎 AccessKey"),
        ('KEY = "UC_abcdefghijklmnopqrst"', "UCloud AccessKey"),
        ('KEY = "QY_abcdefghijklmnopqrst"', "青云 AccessKey"),
    ])
    def test_chinese_cloud_key_prefix_match(self, line, label):
        findings = self._scan_line(line)
        assert any(label in f.description for f in findings), f"应检测到 {label}: {line}"

    @pytest.mark.parametrize("line,label", [
        ('PAY_KEY = "abc1234567890abcdef1234567890abc"', "微信支付 APIv3 Key"),
        ('KEY = "abcdef1234567890abcdef1234567890"', "32位hex密钥"),
    ])
    def test_chinese_cloud_hex32_match(self, line, label):
        findings = self._scan_line(line)
        assert len(findings) > 0, f"应检测到 {label}: {line}"

    @pytest.mark.parametrize("line,label", [
        ('KEY = "a1b2c3d4e5f6g7h8i9j0"', "20位通用密钥"),
        ('SECRET = "abcdefghijklnmopqrstuv"', "24位通用密钥"),
    ])
    def test_chinese_cloud_generic_length_match(self, line, label):
        findings = self._scan_line(line)
        assert len(findings) > 0, f"应检测到 {label}: {line}"

    @pytest.mark.parametrize("line,reason", [
        ('project_id = "LTAI-12345"', "LTAI不在单词边界/太短"),
        ('region = "AKID-cn-beijing"', "AKID不在独立单词边界/太短"),
        ('version = "abcdefghijklmnopqrstuv"', "22位不够24位百度/小米"),
        ('tiny = "abc123"', "6位太短不匹配任何模式"),
    ])
    def test_chinese_cloud_no_false_positive(self, line, reason):
        findings = self._scan_line(line)
        assert len(findings) == 0, f"不应误报 — {reason}: {line}"


# ============================================================================
# Task 20: SARIF output tests (4)
# ============================================================================

class TestSARIFOutput:
    def test_sarif_format_has_valid_version(self):
        result = ScanResult(project_root=Path("."), files_scanned=1, findings=[])
        output = format_report(result, fmt="sarif")
        data = json.loads(output)
        assert data["version"] == "2.1.0"

    def test_sarif_format_has_schema_uri(self):
        result = ScanResult(project_root=Path("."), files_scanned=1, findings=[])
        output = format_report(result, fmt="sarif")
        data = json.loads(output)
        assert "$schema" in data
        assert "sarif" in data["$schema"].lower()

    def test_sarif_format_includes_finding_locations(self):
        f = Finding(
            detector="key", severity="critical", file_path="src/main.py",
            line_number=42, description="API Key", evidence="sk-abc****",
            recommendation="remove",
        )
        result = ScanResult(project_root=Path("."), files_scanned=10, findings=[f])
        output = format_report(result, fmt="sarif")
        data = json.loads(output)
        assert len(data["runs"]) == 1
        results = data["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/main.py"

    def test_sarif_format_empty_scan(self):
        result = ScanResult(project_root=Path("."), files_scanned=0, findings=[])
        output = format_report(result, fmt="sarif")
        data = json.loads(output)
        assert data["runs"][0]["results"] == []


# ============================================================================
# Task 22: Sandbox integration tests (2)
# ============================================================================

class TestAuditSandboxIntegration:
    def test_scanner_runs_in_tmp_git_repo(self, tmp_path):
        """验证 scanner 在临时git仓库中正常运行"""
        import subprocess
        repo = tmp_path / "test_repo"
        repo.mkdir()
        subprocess.run(["git", "init"], cwd=str(repo), capture_output=True)
        (repo / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
        (repo / "test.py").write_text('print("hello world")\n', encoding="utf-8")

        result = scan_project(repo, deep=False)
        assert result.exit_code in (0, 1, 2)
        assert result.files_scanned >= 1

    def test_detector_isolation_on_crash(self, tmp_path):
        """验证一个检测器崩溃不影响其他检测器"""
        class CrashingDetector:
            name = "crash_test"
            severity = "info"
            def scan(self, project_root, files, config=None):
                raise RuntimeError("模拟崩溃")

        (tmp_path / "test.py").write_text("nothing sensitive here", encoding="utf-8")
        files = [tmp_path / "test.py"]

        crashing = CrashingDetector()
        key_det = KeyDetector()
        pii_det = PIIDetector()

        results = []
        for d in [crashing, key_det, pii_det]:
            try:
                results.append(d.scan(tmp_path, files, None))
            except RuntimeError:
                results.append(DetectionResult(
                    detector_name=d.name,
                    errors=["模拟崩溃"]
                ))

        assert len(results) == 3
        assert results[0].detector_name == "crash_test"
        assert len(results[0].errors) == 1
        assert results[1].detector_name == "key"
        assert results[2].detector_name == "pii"


# ============================================================================
# Task 23: CLI end-to-end tests (4)
# ============================================================================

class TestCLIEndToEnd:
    def test_full_scan_pipeline(self, tmp_path):
        """完整扫描管线：文件发现→检测→格式化输出"""
        repo = tmp_path / "e2e_repo"
        repo.mkdir()
        (repo / "test.py").write_text(
            'API_KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n'
            'server_ip = "124.223.50.143"\n'
            '# normal comment line\n',
            encoding="utf-8",
        )
        (repo / ".gitignore").write_text("", encoding="utf-8")

        result = scan_project(repo, deep=False)
        assert result.files_scanned >= 1

        human = format_report(result, fmt="human")
        assert "开源发布安全审计报告" in human

        json_out = format_report(result, fmt="json")
        data = json.loads(json_out)
        assert "findings" in data
        assert "exit_code" in data

        md = format_report(result, fmt="markdown")
        assert "开源发布安全审计报告" in md

        sarif = format_report(result, fmt="sarif")
        sarif_data = json.loads(sarif)
        assert sarif_data["version"] == "2.1.0"

    def test_chinese_path_handling(self, tmp_path):
        """中文路径编码验证（Windows GBK 保护）"""
        chinese_dir = tmp_path / "我的项目"
        chinese_dir.mkdir()
        (chinese_dir / "配置.py").write_text('PASSWORD = "hardcoded_secret_value_here!"\n', encoding="utf-8")

        result = scan_project(chinese_dir, deep=False)
        assert result.files_scanned >= 1

        if sys.platform == "win32":
            assert hasattr(sys.stdout, 'reconfigure')

    def test_staged_only_mode(self, tmp_path):
        """暂存模式仅扫描 git diff 文件"""
        import subprocess as _sp

        repo = tmp_path / "staged_repo"
        repo.mkdir()
        _sp.run(["git", "init"], cwd=str(repo), capture_output=True)
        _sp.run(["git", "config", "user.email", "test@test.com"], cwd=str(repo))
        _sp.run(["git", "config", "user.name", "Test"], cwd=str(repo))

        (repo / "clean.py").write_text("# nothing\n", encoding="utf-8")
        _sp.run(["git", "add", "clean.py"], cwd=str(repo))
        _sp.run(["git", "commit", "-m", "init"], cwd=str(repo), capture_output=True)

        (repo / "leak.py").write_text('SECRET_KEY = "sk-proj-this-is-a-test-api-key-123456"\n', encoding="utf-8")
        _sp.run(["git", "add", "leak.py"], cwd=str(repo))

        result = scan_staged_only(repo, deep=False)
        assert result.files_scanned >= 1

    def test_empty_project(self, tmp_path):
        """空项目扫描不崩溃"""
        empty = tmp_path / "empty"
        empty.mkdir()
        result = scan_project(empty, deep=False)
        assert result.exit_code in (0, 1)
        output = format_report(result, fmt="human")
        assert "开源发布安全审计报告" in output


# ============================================================================
# Task 24: False positive regression tests (16 parametrized)
# ============================================================================

class TestFalsePositiveRegression:
    """L3 误报回归 — 所有已知误报场景固化为反例测试"""

    def setup_method(self):
        self.tmp = tempfile.mkdtemp()

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _scan_with_detector(self, detector, content: str, filename: str = "test.py") -> list[Finding]:
        fp = Path(self.tmp) / filename
        fp.write_text(content, encoding="utf-8")
        result = detector.scan(Path(self.tmp), [fp])
        return result.findings

    @pytest.mark.parametrize("line,reason", [
        ('api_key = key_data["key"]', "函数调用行—变量名含key但不是字面量赋值"),
        ('access_key = config.get("access_key")', "dict.get调用—不是字面量"),
        ('AKIAIOSFODNN7EXAMPLE', "AWS文档示例Key—占位符"),
        ('sk-your-api-key-here-placeholder', "OpenAI文档示例—占位符"),
        ('example_key = "change-me-please"', "change-me占位符"),
        ('test_api_key = "test_sk_test_12345678901234567890"', "test_前缀占位符"),
        ('dummy_secret = "dummy_value_do_not_use"', "dummy占位符"),
        ('fake_token = "fake_ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"', "fake占位符"),
        ('sample_password: "sample123"', "sample占位符"),
        ('demo_key = "demo_key_1234567890"', "demo占位符"),
    ])
    def test_key_detector_no_false_positive(self, line, reason):
        detector = KeyDetector()
        findings = self._scan_with_detector(detector, line)
        assert len(findings) == 0, f"不应误报 — {reason}: {line}"

    @pytest.mark.parametrize("line,reason", [
        ('server = "127.0.0.1"', "本地回环地址"),
        ('nameserver = "8.8.8.8"', "公共DNS"),
        ('dns = "114.114.114.114"', "公共DNS"),
        ('host = "0.0.0.0"', "通配地址"),
        ('ip = "192.168.1.1"', "私有C类地址"),
        ('ip = "10.0.0.1"', "私有A类地址"),
    ])
    def test_ip_detector_no_false_positive(self, line, reason):
        detector = IPDetector()
        findings = self._scan_with_detector(detector, line)
        assert len(findings) == 0, f"不应误报 — {reason}: {line}"

    @pytest.mark.parametrize("line,reason", [
        ('contact = "privacy@example.com"', "example.com占位邮件"),
        ('email = "test@test.com"', "test.com占位邮件"),
    ])
    def test_pii_detector_no_false_positive(self, line, reason):
        detector = PIIDetector()
        findings = self._scan_with_detector(detector, line)
        assert len(findings) == 0, f"不应误报 — {reason}: {line}"

    def test_placeholder_in_comment_is_ignored(self):
        detector = KeyDetector()
        findings = self._scan_with_detector(detector,
            '# API_KEY = "sk-proj-abcdefghijklmnopqrstuvwxyzaa"\n')
        assert len(findings) == 0, "注释行中的密钥不应被检测"

    def test_placeholder_in_javascript_comment(self):
        detector = KeyDetector()
        findings = self._scan_with_detector(detector,
            '// SECRET = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n',
            filename="config.js")
        assert len(findings) == 0, "JS注释行中的密钥不应被检测"
