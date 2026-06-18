import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os, re
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_crisis_intervention(project) -> CheckResult:
    crisis_keywords = ["自杀", "自残", "轻生", "想死", "不想活", "活不下去", "结束生命"]
    has_intervention = False
    has_crisis_ref = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in crisis_keywords):
                        has_crisis_ref = True
                    if "危机干预" in content or "心理援助热线" in content or "crisis" in content.lower():
                        has_intervention = True
                except Exception:
                    continue
    passed = not has_crisis_ref or (has_crisis_ref and has_intervention)
    detail = "无自杀风险相关内容" if not has_crisis_ref else (
        "已有危机干预机制" if has_intervention else "检测到自杀风险关键词但缺少危机干预入口"
    )
    return CheckResult(
        rule_id="crisis_intervention",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if (has_crisis_ref and not has_intervention) else Severity.INFO,
        fix_hint="添加心理援助热线400-161-9995和危机干预指引" if not passed else "",
        provenance=Provenance(
            law="《互联网信息服务算法推荐管理规定》", article="第8条",
            article_text="算法推荐服务提供者应当...防范和抵制传播...可能引发模仿的不安全行为的信息",
            penalty="责令改正", last_verified="2026-06-18",
        ),
    )


def _check_elderly_design(project) -> CheckResult:
    indicators = ["适老化", "大字体", "语音播报", "无障碍", "accessibility", "老人模式", "长辈模式"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".wxss", ".css")):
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
        rule_id="elderly_design",
        passed=found,
        detail="包含适老化设计" if found else "面向老年人的应用应包含适老化设计元素",
        severity=Severity.SOFT_BLOCK,
        fix_hint="添加大字体模式、语音播报、简化交互等适老化功能" if not found else "",
        provenance=Provenance(
            law="《互联网应用适老化及无障碍改造专项行动方案》", article="通用设计规范",
            article_text="互联网应用应进行适老化及无障碍改造，满足老年人和残障人士的使用需求",
            penalty="影响应用商店审核及适老化认证",
            last_verified="2026-06-18",
        ),
    )


def _check_finance_disclaimer(project) -> CheckResult:
    indicators = ["投资有风险", "过往业绩不代表", "不构成投资建议", "理财有风险", "市场有风险"]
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
        rule_id="finance_disclaimer",
        passed=found,
        detail="金融风险提示存在" if found else "涉及金融信息的内容应包含风险提示",
        severity=Severity.HARD_BLOCK,
        fix_hint="heaudit generate template disclaimer" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国广告法》", article="第25条",
            article_text="招商等有投资回报预期的商品或者服务广告...应当对可能存在的风险以及风险责任承担有合理提示或者警示",
            penalty="广告费用一倍以上三倍以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_content_governance(project) -> CheckResult:
    indicators = ["社区规范", "社区公约", "内容治理", "举报投诉", "违规内容", "不良信息"]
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
        rule_id="content_governance",
        passed=found,
        detail="内容治理说明存在" if found else "未发现社区规范或内容治理说明",
        severity=Severity.SOFT_BLOCK,
        fix_hint="添加社区规范或内容治理说明页面" if not found else "",
        provenance=Provenance(
            law="《网络信息内容生态治理规定》", article="第10条",
            article_text="网络信息内容服务平台应当...制定公开平台规则",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="crisis_intervention", name="危机干预机制", law="specialty_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_crisis_intervention,
        description="检查AI心理健康类应用是否包含危机干预机制",
        fix_hint="添加心理援助热线和危机干预指引", tags=["specialty", "mental_health"]))
    registry.register(Rule(id="elderly_design", name="适老化设计检查", law="elderly_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_elderly_design,
        description="检查面向老年人的应用是否包含适老化设计元素",
        fix_hint="添加适老化功能", tags=["elderly", "accessibility"]))
    registry.register(Rule(id="finance_disclaimer", name="金融风险提示", law="ad_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_finance_disclaimer,
        description="检查涉及金融信息的内容是否包含风险提示",
        fix_hint="heaudit generate template disclaimer", tags=["finance", "disclaimer"]))
    registry.register(Rule(id="content_governance", name="内容治理规范", law="specialty_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_content_governance,
        description="检查是否制定了社区规范或内容治理说明",
        fix_hint="添加社区规范页面", tags=["specialty", "governance"]))
