import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import re
import math
import subprocess
from pathlib import Path
from dataclasses import dataclass, field
from collections import Counter

from .config import AuditConfig


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    detector: str
    severity: str  # critical | warning | info
    file_path: str
    line_number: int | None
    description: str
    evidence: str
    recommendation: str


@dataclass
class DetectionResult:
    detector_name: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------

def shannon_entropy(data: str) -> float:
    """Shannon entropy of a string. Higher = more random = more likely a key."""
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def luhn_checksum(card_number: str) -> bool:
    """Validate a numeric string with the Luhn (mod-10) algorithm."""
    digits = [int(c) for c in card_number if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    for i in range(len(digits) - 2, -1, -2):
        d = digits[i] * 2
        digits[i] = d - 9 if d > 9 else d
    return sum(digits) % 10 == 0


def validate_chinese_id(id_str: str) -> bool:
    """Validate an 18-digit Chinese resident ID with ISO 7064:1983 MOD 11-2."""
    id_str = id_str.strip().upper()
    if len(id_str) != 18:
        return False
    if not id_str[:17].isdigit():
        return False
    if not (id_str[17].isdigit() or id_str[17] == "X"):
        return False
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_chars = "10X98765432"
    total = sum(int(id_str[i]) * weights[i] for i in range(17))
    return check_chars[total % 11] == id_str[17]


def is_private_ip(ip: str) -> bool:
    """Check if an IPv4 address is private, loopback, link-local, or reserved."""
    parts = ip.split(".")
    if len(parts) != 4:
        return True  # can't parse — treat as non-public
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return True
    if not all(0 <= o <= 255 for o in octets):
        return True
    a, b = octets[0], octets[1]
    if a == 10:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 127:
        return True
    if a == 169 and b == 254:
        return True
    if a == 0:
        return True
    if 224 <= a <= 255:
        return True
    return False


def redact_key(key: str, keep: int = 4) -> str:
    """Truncate a key for safe display: show first/last `keep` chars."""
    if len(key) <= keep * 2 + 4:
        return key[:keep] + "****" + key[-keep:] if len(key) > keep + 4 else "****"
    return key[:keep] + "****" + key[-keep:]


# ---------------------------------------------------------------------------
# Regex libraries
# ---------------------------------------------------------------------------

_KEY_PATTERNS = [
    (re.compile(r'sk-[a-zA-Z0-9\-_]{16,}'), "OpenAI API Key"),
    (re.compile(r'ghp_[a-zA-Z0-9]{36}'), "GitHub Personal Access Token (classic)"),
    (re.compile(r'github_pat_[a-zA-Z0-9_]{20,}'), "GitHub Fine-grained PAT"),
    (re.compile(r'glpat-[a-zA-Z0-9\-]{20,}'), "GitLab Personal Access Token"),
    (re.compile(r'hf_[a-zA-Z0-9]{20,}'), "HuggingFace Token"),
    (re.compile(r'AKIA[0-9A-Z]{16}'), "AWS Access Key ID"),
    (re.compile(r'-----BEGIN\s+(?:RSA|OPENSSH|EC|DSA)\s+PRIVATE\s+KEY-----'), "Private Key PEM"),
    (re.compile(r'(api[_-]?key|apikey|api[_-]?secret|secret[_-]?key|access[_-]?key)\s*=\s*["\']([^"\']{8,})["\']', re.IGNORECASE), "API Key assignment"),
    (re.compile(r'(password|passwd|pwd)\s*[:=]\s*["\'][^"\']{3,}["\']', re.IGNORECASE), "Hardcoded password"),
    (re.compile(r'Bearer\s+[a-zA-Z0-9\-._~+/]{20,}=*'), "Bearer token"),
    (re.compile(r'eyJ[a-zA-Z0-9\-_]{20,}\.[a-zA-Z0-9\-_]{20,}\.[a-zA-Z0-9\-_]{10,}'), "JWT token"),
    (re.compile(r'[a-fA-F0-9]{40}'), "40-char hex (potential SHA1 key)"),

    # ---- 中国云服务商密钥规则 (20 rules) ----
    # 阿里云 AccessKey (LTAI + 16-20位)
    (re.compile(r'\bLTAI[a-zA-Z0-9]{16,20}\b'), "阿里云 AccessKey ID"),
    # 腾讯云 SecretId (AKID + 32位)
    (re.compile(r'\bAKID[a-zA-Z0-9]{32}\b'), "腾讯云 SecretId"),
    # 微信支付 APIv3 Key (32位hex)
    (re.compile(r'\b[0-9a-fA-F]{32}\b'), "微信支付 APIv3 Key (疑似)"),
    # 百度AI API Key (24位)
    (re.compile(r'\b[a-zA-Z0-9]{24}\b'), "百度AI API Key (疑似)"),
    # 讯飞 API Key (24位hex)
    (re.compile(r'\b[0-9a-fA-F]{24}\b'), "讯飞 API Key (疑似)"),
    # 华为云 Access Key (20位) + Secret Key (40位)
    (re.compile(r'\b[A-Z0-9]{20}\b'), "华为云 Access Key (疑似)"),
    (re.compile(r'\b[0-9a-fA-F]{40}\b'), "华为云 Secret Key / 通用40位hex (疑似)"),
    # 京东云 AccessKey (JDC_ + 20位)
    (re.compile(r'\bJDC_[a-zA-Z0-9]{20}\b'), "京东云 AccessKey"),
    # 七牛 AK (16位) + SK (32位)
    (re.compile(r'\b[a-zA-Z0-9]{16}\b'), "七牛 AccessKey (疑似)"),
    # 又拍云 (20位)
    (re.compile(r'\b[a-zA-Z0-9]{20}\b'), "又拍云密钥 (疑似)"),
    # 小米云 (24位)
    (re.compile(r'\b[a-zA-Z0-9]{24}\b'), "小米云密钥 (疑似)"),
    # 快手 (32位hex)
    (re.compile(r'\b[0-9a-fA-F]{32}\b'), "快手密钥 (疑似)"),
    # 美团 (32位)
    (re.compile(r'\b[a-zA-Z0-9]{32}\b'), "美团密钥 (疑似)"),
    # 拼多多 (32位)
    (re.compile(r'\b[a-zA-Z0-9]{32}\b'), "拼多多密钥 (疑似)"),
    # 网易云信 AppKey (32位hex)
    (re.compile(r'\b[0-9a-fA-F]{32}\b'), "网易云信 AppKey (疑似)"),
    # 火山引擎 (AK + SK)
    (re.compile(r'\bAKLT[a-zA-Z0-9]{16,24}\b'), "火山引擎 AccessKey"),
    # UCloud (UC_ + 20位)
    (re.compile(r'\bUC_[a-zA-Z0-9]{20}\b'), "UCloud AccessKey"),
    # 青云 (QY_ + 20位)
    (re.compile(r'\bQY_[a-zA-Z0-9]{20}\b'), "青云 AccessKey"),
]

_EMAIL_RE = re.compile(r'[\w.+-]+@[\w-]+\.[\w.-]{2,}')
_PHONE_RE = re.compile(r'1[3-9]\d{9}')
_CHINESE_ID_RE = re.compile(r'\b\d{17}[\dXx]\b')
_BANK_CARD_RE = re.compile(r'\b\d{16,19}\b')
_IP_RE = re.compile(r'\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b')
_WIN_PATH_RE = re.compile(r'[A-Za-z]:[\\/](?:Users|用户|home)[\\/]\S+')
_LINUX_HOME_RE = re.compile(r'/(?:home|Users)/\w+/\S+')
_SYS_PATH_RE = re.compile(r'sys\.path\.(?:insert|append)\s*\(')

# Common file extensions to scan for secrets (text files only)
_TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".kt", ".swift",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".pl", ".sh", ".bash",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".json", ".xml", ".env",
    ".md", ".txt", ".rst", ".html", ".css", ".scss", ".less", ".sql", ".graphql",
    ".proto", ".cmake", ".make", ".dockerfile", ".tf", ".lua", ".vim", ".el",
    ".ps1", ".bat", ".cmd", ".fish", ".zsh",
}

# When scanning for secrets, skip these directories
_SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv", ".tox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build",
    ".egg-info", ".heaudit-backups",
}

# When scanning for secrets, skip these file patterns
_SKIP_FILES = {
    "poetry.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Cargo.lock", "Gemfile.lock", "Pipfile.lock", "composer.lock",
    ".pyc", ".pyo", ".so", ".dll", ".exe", ".bin", ".jpg", ".png",
    ".gif", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".eot", ".mp3",
    ".mp4", ".wav", ".ogg", ".zip", ".tar", ".gz", ".pdf",
}


# ---------------------------------------------------------------------------
# Base detector
# ---------------------------------------------------------------------------

class BaseDetector:
    name: str = "base"
    severity: str = "info"

    def scan(self, project_root: Path, files: list[Path], config: AuditConfig = None) -> DetectionResult:
        result = DetectionResult(detector_name=self.name)
        for fp in files:
            try:
                content = fp.read_text(encoding="utf-8", errors="replace")
                result.files_scanned += 1
                result.findings.extend(self._scan_content(fp, content, config))
            except Exception as e:
                result.errors.append(f"{fp}: {e}")
        return result

    def _scan_content(self, file_path: Path, content: str, config: AuditConfig | None) -> list[Finding]:
        return []


# ---------------------------------------------------------------------------
# Detector 1: KeyDetector
# ---------------------------------------------------------------------------

class KeyDetector(BaseDetector):
    name = "key"
    severity = "critical"

    # Assignment-like patterns: var = "value", var: "value", etc.
    _ASSIGN_RE = re.compile(
        r'(?:^|\s)(\w+(?:_\w+)*)\s*[:=]\s*["\']([^"\']{8,})["\']',
        re.MULTILINE,
    )
    _STANDALONE_TOKEN_RE = re.compile(r'(?:^|\s)([a-zA-Z0-9_\-+/=]{24,})(?:\s|$)', re.MULTILINE)

    def _scan_content(self, file_path: Path, content: str, config: AuditConfig | None) -> list[Finding]:
        findings = []
        filename = file_path.name.lower()

        # Skip common false-positive files
        if any(filename.endswith(ext) for ext in [".lock", ".json", ".svg"]):
            # Still scan json for secrets but with lower priority patterns
            pass

        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            # Skip comment lines
            if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("/*"):
                continue

            # Pass 1: known key format patterns
            # Locate all quoted-string spans for "(疑似)" context filtering
            _quoted_spans = [(m.start(), m.end()) for m in re.finditer(r'''["'][^"']*["']''', line)]
            for pattern, label in _KEY_PATTERNS:
                needs_context = "(疑似)" in label
                for m in pattern.finditer(line):
                    matched = m.group(0)
                    if _is_placeholder(line):
                        continue
                    if needs_context:
                        # 仅在引号内的值才匹配通用长度模式
                        m_start, m_end = m.start(), m.end()
                        if not any(qs <= m_start and m_end <= qe for qs, qe in _quoted_spans):
                            continue
                        # 要求混合字符：至少含一个数字和一个字母，过滤纯单词误报
                        has_digit = bool(re.search(r'\d', matched))
                        has_alpha = bool(re.search(r'[a-zA-Z]', matched))
                        if not (has_digit and has_alpha):
                            continue
                    findings.append(Finding(
                        detector=self.name,
                        severity=self.severity,
                        file_path=str(file_path),
                        line_number=i,
                        description=f"疑似{label}",
                        evidence=redact_key(matched),
                        recommendation="从代码中移除密钥，改用环境变量或DPAPI vault加载",
                    ))

            # Pass 2: assignment with suspicious variable name + high-entropy value
            assigns = self._ASSIGN_RE.findall(line)
            for var_name, value in assigns:
                if _is_placeholder(line):
                    continue
                if _looks_like_key_var(var_name) and shannon_entropy(value) >= 4.0:
                    findings.append(Finding(
                        detector=self.name,
                        severity=self.severity,
                        file_path=str(file_path),
                        line_number=i,
                        description=f"高熵值赋给疑似密钥变量 '{var_name}'",
                        evidence=f'{var_name} = "{redact_key(value)}"',
                        recommendation="从代码中移除密钥，改用环境变量或DPAPI vault加载",
                    ))

            # Pass 3: standalone high-entropy strings (potential raw keys)
            for m in self._STANDALONE_TOKEN_RE.finditer(line):
                token = m.group(1)
                if len(token) < 24:
                    continue
                if _is_placeholder(line):
                    continue
                if shannon_entropy(token) >= 4.5:  # Higher threshold for standalone
                    findings.append(Finding(
                        detector=self.name,
                        severity=self.severity,
                        file_path=str(file_path),
                        line_number=i,
                        description="高熵随机字符串（疑似密钥/Token）",
                        evidence=redact_key(token),
                        recommendation="确认是否为真实密钥，若是则移除并改用环境变量加载",
                    ))

        return findings


def _looks_like_key_var(name: str) -> bool:
    lower = name.lower()
    keywords = [
        "key", "secret", "token", "password", "passwd", "pwd",
        "api_key", "apikey", "api_secret", "access_key", "auth",
        "credential", "private", "signing", "encryption",
    ]
    return any(kw in lower for kw in keywords)


def _is_placeholder(line: str) -> bool:
    lower = line.lower()
    placeholders = [
        "example", "your-", "placeholder", "todo", "xxx",
        "changeme", "replace", "<your", "test_", "dummy",
        "fake", "sample", "demo", "changethis",
    ]
    return any(p in lower for p in placeholders)


# ---------------------------------------------------------------------------
# Detector 2: PIIDetector
# ---------------------------------------------------------------------------

class PIIDetector(BaseDetector):
    name = "pii"
    severity = "critical"

    def _scan_content(self, file_path: Path, content: str, config: AuditConfig | None) -> list[Finding]:
        findings = []
        whitelist_emails = set(config.whitelist.get("emails", []) if config else [])

        lines = content.split("\n")
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue

            # Email
            for m in _EMAIL_RE.finditer(line):
                email = m.group(0)
                if email in whitelist_emails:
                    continue
                if email.endswith("@example.com") or email.endswith("@test.com"):
                    continue
                domain = email.split("@", 1)[1] if "@" in email else ""
                if domain in {"qq.com", "gmail.com", "163.com", "126.com", "outlook.com",
                              "foxmail.com", "sina.com", "sohu.com", "yahoo.com", "icloud.com",
                              "hotmail.com", "live.com", "yeah.net", "139.com", "189.cn"}:
                    findings.append(Finding(
                        detector=self.name,
                        severity=self.severity,
                        file_path=str(file_path),
                        line_number=i,
                        description=f"个人邮箱地址: {email}",
                        evidence=email,
                        recommendation="替换为项目邮箱(如 privacy@example.com)或从代码中移除",
                    ))

            # Chinese ID
            for m in _CHINESE_ID_RE.finditer(line):
                id_str = m.group(0)
                if validate_chinese_id(id_str):
                    findings.append(Finding(
                        detector=self.name,
                        severity=self.severity,
                        file_path=str(file_path),
                        line_number=i,
                        description="中国居民身份证号码（校验和验证通过）",
                        evidence=id_str[:6] + "****" + id_str[-4:],
                        recommendation="立即移除身份证号码，任何人信息不应出现在代码中",
                    ))

            # Phone
            for m in _PHONE_RE.finditer(line):
                phone = m.group(0)
                findings.append(Finding(
                    detector=self.name,
                    severity=self.severity,
                    file_path=str(file_path),
                    line_number=i,
                    description=f"手机号码",
                    evidence=phone[:3] + "****" + phone[-4:],
                    recommendation="移除个人手机号，使用客服电话或400号码替代",
                ))

            # Bank card with Luhn
            for m in _BANK_CARD_RE.finditer(line):
                card = m.group(0)
                if luhn_checksum(card):
                    findings.append(Finding(
                        detector=self.name,
                        severity=self.severity,
                        file_path=str(file_path),
                        line_number=i,
                        description="银行卡号（Luhn校验通过）",
                        evidence=card[:4] + "****" + card[-4:],
                        recommendation="立即移除银行卡信息",
                    ))

        return findings


# ---------------------------------------------------------------------------
# Detector 3: IPDetector
# ---------------------------------------------------------------------------

class IPDetector(BaseDetector):
    name = "ip"
    severity = "critical"

    def _scan_content(self, file_path: Path, content: str, config: AuditConfig | None) -> list[Finding]:
        findings = []
        whitelist_ips = set()
        if config:
            whitelist_ips.update(config.whitelist.get("ips", []))

        # Common cloud metadata / localhost IPs (not real infrastructure leaks)
        _noise_ips = {
            "127.0.0.1", "0.0.0.0", "8.8.8.8", "8.8.4.4", "1.1.1.1",
            "114.114.114.114", "224.0.0.1", "255.255.255.255",
        }

        lines = content.split("\n")
        for i, line in enumerate(lines, 1):
            for m in _IP_RE.finditer(line):
                ip = m.group(0)
                if ip in whitelist_ips or ip in _noise_ips:
                    continue
                if is_private_ip(ip):
                    continue
                findings.append(Finding(
                    detector=self.name,
                    severity=self.severity,
                    file_path=str(file_path),
                    line_number=i,
                    description=f"公网IP地址: {ip}",
                    evidence=ip,
                    recommendation="用占位符(如 <SERVER_IP>)替换真实IP，或添加到白名单",
                ))

        return findings


# ---------------------------------------------------------------------------
# Detector 4: PathDetector
# ---------------------------------------------------------------------------

class PathDetector(BaseDetector):
    name = "path"
    severity = "warning"

    def _scan_content(self, file_path: Path, content: str, config: AuditConfig | None) -> list[Finding]:
        findings = []

        lines = content.split("\n")
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue

            # Windows user paths
            for m in _WIN_PATH_RE.finditer(line):
                findings.append(Finding(
                    detector=self.name,
                    severity=self.severity,
                    file_path=str(file_path),
                    line_number=i,
                    description="Windows用户路径硬编码",
                    evidence=m.group(0),
                    recommendation="使用相对路径或Path(__file__).parent构建路径",
                ))

            # Linux/Mac home paths
            for m in _LINUX_HOME_RE.finditer(line):
                path = m.group(0)
                if "/home/" not in path and "/Users/" not in path:
                    continue
                findings.append(Finding(
                    detector=self.name,
                    severity=self.severity,
                    file_path=str(file_path),
                    line_number=i,
                    description="Linux/macOS用户家目录硬编码",
                    evidence=path,
                    recommendation="使用Path.home()或os.path.expanduser()替代硬编码路径",
                ))

            # sys.path.insert hack
            if _SYS_PATH_RE.search(line):
                path_match = re.search(r'sys\.path\.(?:insert|append)\s*\(\s*(?:\d+\s*,\s*)?["\']([^"\']+)["\']', line)
                if path_match:
                    raw = path_match.group(1)
                    if any(raw.startswith(p) for p in ("D:", "C:", "E:", "/home/", "/Users/")):
                        findings.append(Finding(
                            detector=self.name,
                            severity=self.severity,
                            file_path=str(file_path),
                            line_number=i,
                            description="sys.path.insert/append 硬编码本地路径",
                            evidence=raw,
                            recommendation="使用相对路径或环境变量替代硬编码绝对路径",
                        ))

        return findings


# ---------------------------------------------------------------------------
# Detector 5: UsernameDetector
# ---------------------------------------------------------------------------

class UsernameDetector(BaseDetector):
    name = "username"
    severity = "critical"

    def _scan_content(self, file_path: Path, content: str, config: AuditConfig | None) -> list[Finding]:
        findings = []
        if config is None:
            return findings

        targets = list(config.personal_patterns.get("usernames", []))
        if not targets:
            return findings

        patterns = [re.compile(r'\b' + re.escape(u) + r'\b') for u in targets]

        lines = content.split("\n")
        for i, line in enumerate(lines, 1):
            for target, pat in zip(targets, patterns):
                if pat.search(line):
                    findings.append(Finding(
                        detector=self.name,
                        severity=self.severity,
                        file_path=str(file_path),
                        line_number=i,
                        description=f"个人用户名/姓名: '{target}'",
                        evidence=line.strip()[:120],
                        recommendation="用假名或项目统一账号名替换个人信息",
                    ))

        return findings


# ---------------------------------------------------------------------------
# Detector 6: CommercialBoundaryDetector
# ---------------------------------------------------------------------------

class CommercialBoundaryDetector(BaseDetector):
    name = "commercial_boundary"
    severity = "critical"

    def scan(self, project_root: Path, files: list[Path], config: AuditConfig = None) -> DetectionResult:
        result = DetectionResult(detector_name=self.name)
        if config is None:
            return result

        private_paths = config.private_paths or []
        if not private_paths:
            return result

        # Check git tracking status for each file
        git_dir = project_root / ".git"
        tracked_files = set()
        if git_dir.is_dir():
            try:
                output = subprocess.check_output(
                    ["git", "ls-files", "--cached"],
                    cwd=str(project_root),
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
                tracked_files = set(output.strip().split("\n"))
            except Exception:
                pass

        # Check gitignore patterns
        gitignore_patterns = []
        gi_path = project_root / ".gitignore"
        if gi_path.is_file():
            gitignore_patterns = [
                line.strip().rstrip("/")
                for line in gi_path.read_text(encoding="utf-8", errors="replace").split("\n")
                if line.strip() and not line.strip().startswith("#")
            ]

        for rel in private_paths:
            target = project_root / rel
            if not target.exists():
                result.files_scanned += 1
                continue

            rel_normalized = rel.replace("\\", "/")
            is_tracked = rel_normalized in tracked_files
            is_gitignored = any(
                rel_normalized == p or rel_normalized.startswith(p.rstrip("/*") + "/") or rel_normalized.endswith(p.lstrip("*/"))
                for p in gitignore_patterns
            )

            if is_tracked:
                severity = "critical"
                desc_suffix = "（已纳入Git追踪——推送将泄露此文件！）"
                recommendation = f"立即执行: git rm --cached {rel} && 确认 .gitignore 包含此文件"
            elif is_gitignored:
                severity = "info"
                desc_suffix = "（已gitignored，本地开发安全，不会推送）"
                recommendation = "文件已受保护，无需操作"
            else:
                severity = "warning"
                desc_suffix = "（未被git追踪但也不在.gitignore中——有被意外添加的风险）"
                recommendation = f"将 {rel} 添加到 .gitignore 以确保不会意外提交"

            try:
                content = target.read_text(encoding="utf-8", errors="replace")
                lines = [l for l in content.split("\n") if l.strip() and not l.strip().startswith("#")]
                if len(lines) >= 3:
                    result.findings.append(Finding(
                        detector=self.name,
                        severity=severity,
                        file_path=str(target),
                        line_number=None,
                        description=f"商业/私有代码文件: {rel}（{len(lines)} 行有效代码）{desc_suffix}",
                        evidence=f"文件大小: {len(content)} 字节, 有效行数: {len(lines)}",
                        recommendation=recommendation,
                    ))
            except Exception:
                result.findings.append(Finding(
                    detector=self.name,
                    severity=severity,
                    file_path=str(target),
                    line_number=None,
                    description=f"商业/私有文件: {rel}{desc_suffix}",
                    evidence="无法读取文件内容",
                    recommendation=recommendation,
                ))
            result.files_scanned += 1

        return result


# ---------------------------------------------------------------------------
# Detector 7: GitignoreDetector
# ---------------------------------------------------------------------------

class GitignoreDetector(BaseDetector):
    name = "gitignore"
    severity = "warning"

    def scan(self, project_root: Path, files: list[Path], config: AuditConfig = None) -> DetectionResult:
        result = DetectionResult(detector_name=self.name)

        gi_path = project_root / ".gitignore"
        if not gi_path.exists():
            result.findings.append(Finding(
                detector=self.name,
                severity=self.severity,
                file_path=str(project_root),
                line_number=None,
                description="项目缺少 .gitignore 文件",
                evidence=".gitignore 不存在",
                recommendation="创建 .gitignore 文件，至少排除 __pycache__/、.env、logs/ 等敏感目录",
            ))
            return result

        result.files_scanned = 1
        existing = gi_path.read_text(encoding="utf-8", errors="replace")

        required = config.gitignore_required if config else []
        if config and config.private_paths:
            required = list(required) + [p for p in config.private_paths if p not in required]

        for rule in required:
            if rule not in existing:
                result.findings.append(Finding(
                    detector=self.name,
                    severity=self.severity,
                    file_path=str(gi_path),
                    line_number=None,
                    description=f".gitignore 缺少规则: {rule}",
                    evidence=f"未在 .gitignore 中找到 '{rule}'",
                    recommendation=f'echo "{rule}" >> .gitignore',
                ))

        # Check for common missing patterns
        _common_patterns = {
            "__pycache__/": "Python字节码缓存",
            "*.pyc": "Python编译文件",
            ".env": "环境变量文件",
            ".venv/": "Python虚拟环境",
            "venv/": "Python虚拟环境",
            "node_modules/": "Node依赖",
            ".DS_Store": "macOS系统文件",
            "Thumbs.db": "Windows缩略图缓存",
            "*.log": "日志文件",
            "logs/": "日志目录",
            "dist/": "构建产物",
            "build/": "构建产物",
        }
        for pattern, desc in _common_patterns.items():
            if pattern not in existing:
                result.findings.append(Finding(
                    detector=self.name,
                    severity="info",
                    file_path=str(gi_path),
                    line_number=None,
                    description=f"建议添加 .gitignore 规则: {pattern} ({desc})",
                    evidence=f"未找到规则 '{pattern}'",
                    recommendation=f'echo "{pattern}" >> .gitignore',
                ))

        return result


# ---------------------------------------------------------------------------
# Detector 8: GitHistoryDetector
# ---------------------------------------------------------------------------

class GitHistoryDetector(BaseDetector):
    name = "git_history"
    severity = "info"

    def scan(self, project_root: Path, files: list[Path], config: AuditConfig = None) -> DetectionResult:
        result = DetectionResult(detector_name=self.name)

        git_dir = project_root / ".git"
        if not git_dir.is_dir():
            result.errors.append("不是Git仓库，跳过历史扫描")
            return result

        targets = []
        if config:
            targets.extend(config.personal_patterns.get("usernames", []))
            targets.extend(config.personal_patterns.get("ips", []))
            targets.extend(config.personal_patterns.get("domains", []))
            targets.extend(config.personal_patterns.get("emails", []))

        if not targets:
            return result

        try:
            output = subprocess.check_output(
                ["git", "log", "--all", "--oneline", "--no-merges", "-n", "200"],
                cwd=str(project_root),
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            result.files_scanned = 1

            for target in targets:
                if target in output:
                    # Get specific commits mentioning this target
                    try:
                        commits = subprocess.check_output(
                            ["git", "log", "--all", "--oneline", "--no-merges", "-n", "50",
                             "--grep", target, "-i"],
                            cwd=str(project_root),
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=30,
                        )
                        for line in commits.strip().split("\n"):
                            if line.strip():
                                result.findings.append(Finding(
                                    detector=self.name,
                                    severity="critical",
                                    file_path=f"git history (commit {line.split()[0]})",
                                    line_number=None,
                                    description=f"Git历史中发现敏感信息: '{target}'",
                                    evidence=line.strip(),
                                    recommendation="使用 git filter-branch 或 BFG Repo-Cleaner 清理历史",
                                ))
                    except subprocess.TimeoutExpired:
                        result.errors.append("Git历史扫描超时")
                        break

        except subprocess.TimeoutExpired:
            result.errors.append("Git历史扫描超时")
        except FileNotFoundError:
            result.errors.append("git 命令不可用")
        except Exception as e:
            result.errors.append(f"Git历史扫描失败: {e}")

        return result


# ---------------------------------------------------------------------------
# Detector registry
# ---------------------------------------------------------------------------

ALL_DETECTORS = [
    KeyDetector(),
    PIIDetector(),
    IPDetector(),
    PathDetector(),
    UsernameDetector(),
    CommercialBoundaryDetector(),
    GitignoreDetector(),
    GitHistoryDetector(),
]


def get_detectors(deep: bool = False) -> list[BaseDetector]:
    """Return active detectors. GitHistoryDetector only in deep mode."""
    detectors = [d for d in ALL_DETECTORS if d.name != "git_history"]
    if deep:
        detectors.append(ALL_DETECTORS[-1])  # GitHistoryDetector
    return detectors
