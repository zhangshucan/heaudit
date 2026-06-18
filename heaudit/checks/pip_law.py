import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os, re
from heaudit.models import Rule, Severity, Provenance, CheckResult, Capability
from heaudit.registry import RuleRegistry


_PRIVACY_PROVENANCE = Provenance(
    law="《个人信息保护法》",
    article="第17条",
    article_text="个人信息处理者应当...告知下列事项：(一)个人信息处理者的名称和联系方式(二)个人信息的处理目的、处理方式、处理的个人信息种类、保存期限(三)个人行使本法规定权利的方式和程序",
    penalty="责令改正，拒不改正的处100万元以下罚款",
    last_verified="2026-06-18",
    regulator="国家互联网信息办公室",
)


def _check_privacy_policy(project) -> CheckResult:
    indicators = ["隐私政策", "隐私保护", "privacy", "个人信息处理", "数据保护"]
    found_in_files = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in indicators):
                        found_in_files = True
                        break
                except Exception:
                    continue
        if found_in_files:
            break
    passed = found_in_files
    return CheckResult(
        rule_id="privacy_policy",
        passed=passed,
        detail="隐私政策页面存在" if passed else "缺少隐私政策页面——需告知用户数据收集目的、方式、保存期限",
        severity=Severity.HARD_BLOCK,
        fix_hint="heaudit generate template privacy" if not passed else "",
        provenance=_PRIVACY_PROVENANCE,
    )


def _check_data_minimization(project) -> CheckResult:
    sensitive_patterns = [
        (r"\bgetLocation\b", "位置信息"),
        (r"\bgetPhoneNumber\b", "手机号"),
        (r"\bchooseAddress\b", "地址"),
        (r"\bgetWeRunData\b", "微信运动数据"),
        (r"\bsaveImageToPhotosAlbum\b", "相册写入"),
    ]
    findings = []
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".js", ".ts", ".vue")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    for pat, label in sensitive_patterns:
                        if re.search(pat, content) and not _has_purpose_comment(content, pat):
                            findings.append(f"{fname}: 调用{label}API但未见使用目的说明")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="data_minimization",
        passed=passed,
        detail="数据收集符合最小必要原则" if passed else f"发现{len(findings)}处敏感API调用缺少目的说明: {'; '.join(findings[:3])}",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在调用敏感API处添加注释说明使用目的",
        provenance=Provenance(
            law="《个人信息保护法》", article="第6条",
            article_text="收集个人信息，应当限于实现处理目的的最小范围，不得过度收集个人信息",
            penalty="责令改正，处100万元以下罚款", last_verified="2026-06-18",
        ),
    )


def _has_purpose_comment(content: str, pattern: str) -> bool:
    lines = content.split("\n")
    for i, line in enumerate(lines):
        if re.search(pattern, line):
            start = max(0, i - 2)
            context = "\n".join(lines[start:i + 1])
            if "目的" in context or "purpose" in context.lower() or "说明" in context:
                return True
    return False


def register(registry: RuleRegistry):
    registry.register(Rule(
        id="privacy_policy", name="隐私政策页面", law="pip_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_privacy_policy,
        provenance=_PRIVACY_PROVENANCE,
        description="检查项目是否包含隐私政策页面",
        fix_hint="heaudit generate template privacy",
        tags=["privacy", "pip_law"],
    ))
    registry.register(Rule(
        id="data_minimization", name="数据最小化收集", law="pip_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_data_minimization,
        description="检查敏感API调用是否有明确的使用目的说明",
        tags=["privacy", "pip_law", "data"],
    ))
