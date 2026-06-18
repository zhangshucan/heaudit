import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_minor_consent(project) -> CheckResult:
    indicators = ["14岁", "十四岁", "未成年人", "监护人", "监护人同意", "父母同意", "家长同意",
                  "监护人知情", "未成年保护", "儿童个人信息"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in indicators):
                        found = True
                        break
                except Exception:
                    continue
        if found:
            break
    return CheckResult(
        rule_id="minor_consent",
        passed=found,
        detail="隐私政策中包含未成年人个人信息保护条款" if found else "未发现处理未满14周岁儿童个人信息的监护人同意机制",
        severity=Severity.HARD_BLOCK,
        fix_hint="在隐私政策中单独列出'儿童个人信息保护'条款，明确监护人同意机制和权利行使方式" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国未成年人保护法》", article="第72条",
            article_text="信息处理者通过网络处理未成年人个人信息的，应当遵循合法、正当、必要和诚信原则。处理不满十四周岁未成年人个人信息的，应当取得未成年人的父母或者其他监护人的同意",
            penalty="责令改正，处一百万元以下罚款，对直接负责的主管人员和其他直接责任人员处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_anti_addiction(project) -> CheckResult:
    indicators = ["防沉迷", "使用时长", "时长限制", "休息提醒", "健康使用", "使用时段",
                  "anti-addiction", "screen time", "防沉迷系统", "时间管理"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in indicators):
                        found = True
                        break
                except Exception:
                    continue
        if found:
            break
    return CheckResult(
        rule_id="anti_addiction",
        passed=found,
        detail="已包含防沉迷/使用时长管理功能" if found else "未发现防沉迷或使用时长限制相关措施",
        severity=Severity.SOFT_BLOCK,
        fix_hint="实施防沉迷措施：限制未成年人单次使用时长（建议≤40分钟）和每日累计使用时长（建议≤2小时）" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国未成年人保护法》", article="第75条",
            article_text="网络游戏服务提供者不得在每日二十二时至次日八时向未成年人提供网络游戏服务。网络服务提供者应当针对未成年人使用其服务设置相应的时间管理、权限管理、消费管理等功能",
            penalty="责令改正，处十万元以上一百万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_age_appropriate_tip(project) -> CheckResult:
    indicators = ["适龄提示", "适龄范围", "适合年龄", "适龄标识", "年龄分级",
                  "age rating", "适合.*岁以上", "未成年人请在监护人陪同下"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in indicators):
                        found = True
                        break
                except Exception:
                    continue
        if found:
            break
    return CheckResult(
        rule_id="age_appropriate_tip",
        passed=found,
        detail="已标注适龄提示" if found else "未发现适龄提示或年龄分级标识",
        severity=Severity.HARD_BLOCK,
        fix_hint="在应用首页或隐私政策中标注适龄范围（如'本应用适合12岁以上用户'）" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国未成年人保护法》", article="第51条",
            article_text="新闻出版、教育、卫生健康、文化和旅游、网信等部门应当定期开展预防未成年人沉迷网络的宣传教育，监督网络服务提供者履行预防未成年人沉迷网络的义务",
            penalty="责令改正，给予警告，可以并处五万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_minor_content_filter(project) -> CheckResult:
    indicators = ["未成年人内容", "青少年模式", "儿童保护", "内容过滤", "安全内容",
                  "青少年保护", "未成年过滤", "适龄内容", "青少年内容池"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in indicators):
                        found = True
                        break
                except Exception:
                    continue
        if found:
            break
    return CheckResult(
        rule_id="minor_content_filter",
        passed=found,
        detail="已包含未成年人内容过滤机制" if found else "未发现针对未成年人的内容安全过滤措施",
        severity=Severity.SOFT_BLOCK,
        fix_hint="实施青少年模式：对向未成年人推送的内容进行额外安全过滤，屏蔽不适宜内容" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国未成年人保护法》", article="第77条",
            article_text="任何组织或者个人不得通过网络以文字、图片、音视频等形式，对未成年人实施侮辱、诽谤、威胁或者恶意损害形象等网络欺凌行为",
            penalty="责令改正，给予警告，并处五万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_minor_time_curfew(project) -> CheckResult:
    indicators = ["宵禁", "22:00", "二十二时", "22点", "夜间限制", "夜间模式",
                  "22:00-06:00", "夜间时段", "禁玩时间", "夜间禁用"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in indicators):
                        found = True
                        break
                except Exception:
                    continue
        if found:
            break
    return CheckResult(
        rule_id="minor_time_curfew",
        passed=found,
        detail="已包含未成年人宵禁时段限制" if found else "未发现22:00-6:00未成年人使用限制",
        severity=Severity.SOFT_BLOCK,
        fix_hint="对未成年人账户实施22:00-次日6:00的功能限制或禁止使用" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国未成年人保护法》", article="第75条",
            article_text="网络游戏服务提供者不得在每日二十二时至次日八时向未成年人提供网络游戏服务",
            penalty="责令改正，处十万元以上一百万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="minor_consent", name="未成年人监护人同意", law="minor_protection_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_minor_consent,
        description="检查处理未满14周岁儿童个人信息时是否有监护人同意机制",
        fix_hint="在隐私政策中列出儿童个人信息保护条款", tags=["minor", "consent"]))
    registry.register(Rule(id="anti_addiction", name="防沉迷措施", law="minor_protection_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_anti_addiction,
        description="检查是否实施了防沉迷或使用时长限制功能",
        fix_hint="实施单次≤40分钟、每日≤2小时的时长限制", tags=["minor", "addiction"]))
    registry.register(Rule(id="age_appropriate_tip", name="适龄提示", law="minor_protection_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_age_appropriate_tip,
        description="检查是否标注了适龄范围或年龄分级标识",
        fix_hint="在应用首页标注适龄范围", tags=["minor", "age_rating"]))
    registry.register(Rule(id="minor_content_filter", name="未成年人内容过滤", law="minor_protection_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_minor_content_filter,
        description="检查是否对向未成年人推送的内容进行了额外安全过滤",
        fix_hint="实施青少年模式内容池过滤", tags=["minor", "content_filter"]))
    registry.register(Rule(id="minor_time_curfew", name="未成年人宵禁时段", law="minor_protection_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_minor_time_curfew,
        description="检查是否限制了未成年人在22:00-6:00的使用",
        fix_hint="对未成年人实施22:00-6:00使用限制", tags=["minor", "curfew"]))
