import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os, re
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_ai_label(project) -> CheckResult:
    indicators = ["AI生成", "人工智能生成", "AI辅助生成", "内容由AI生成", "本内容由人工智能"]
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
        rule_id="ai_label",
        passed=found,
        detail="已标注AI生成内容" if found else "AI生成内容未标注——需按暂行办法第12条标注",
        severity=Severity.HARD_BLOCK,
        fix_hint="在AI生成内容末尾添加'本内容由AI辅助生成，仅供参考'" if not found else "",
        provenance=Provenance(
            law="《生成式人工智能服务管理暂行办法》", article="第12条",
            article_text="提供者应当按照《互联网信息服务深度合成管理规定》对图片、视频等生成内容进行标识",
            penalty="责令改正，拒不改正的处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
            regulator="国家互联网信息办公室",
        ),
    )


def _check_content_safety(project) -> CheckResult:
    unsafe = [r"暴恐", r"色情", r"赌博", r"毒品", r"枪支", r"爆炸物"]
    findings = []
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    for kw in unsafe:
                        if kw in content:
                            findings.append(f"{fname}: 含有不安全内容关键词'{kw}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="content_safety",
        passed=passed,
        detail="内容安全检查通过" if passed else f"发现{len(findings)}处可能的不安全内容: {'; '.join(findings[:5])}",
        severity=Severity.HARD_BLOCK,
        fix_hint="移除不安全内容或配置内容安全过滤" if not passed else "",
        provenance=Provenance(
            law="《生成式人工智能服务管理暂行办法》", article="第4条",
            article_text="提供和使用生成式人工智能服务，应当遵守法律、行政法规，尊重社会公德和伦理道德",
            penalty="责令改正，拒不改正的处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_algorithm_filing(project) -> CheckResult:
    filed = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".json", ".yml", ".yaml", ".md")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if "算法备案" in content or "algorithm_filing" in content.lower():
                        filed = True
                        break
                except Exception:
                    continue
        if filed:
            break
    return CheckResult(
        rule_id="algorithm_filing",
        passed=filed,
        detail="已标注算法备案信息" if filed else "未找到算法备案信息——使用算法推荐/生成AI服务需备案",
        severity=Severity.INFO,
        fix_hint="在配置文件中添加算法备案编号" if not filed else "",
        provenance=Provenance(
            law="《互联网信息服务算法推荐管理规定》", article="第24条",
            article_text="具有舆论属性或者社会动员能力的算法推荐服务提供者，应当在提供服务之日起十个工作日内履行备案手续",
            penalty="责令改正，拒不改正的处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_ai_personification(project) -> CheckResult:
    pattern = re.compile(r"我是真人|真人客服|人工.*智能|我是真的|我不是机器人|我在.*看到你")
    findings = []
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".js", ".ts", ".py", ".md")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    matches = pattern.findall(content)
                    for m in matches:
                        findings.append(f"{fname}: AI拟人化表述'{m}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="ai_personification",
        passed=passed,
        detail="AI身份声明合规" if passed else f"发现{len(findings)}处拟人化表述: {'; '.join(findings[:5])}",
        severity=Severity.SOFT_BLOCK,
        fix_hint="明确标注AI身份，不使用'我是真人'等误导性表述" if not passed else "",
        provenance=Provenance(
            law="《生成式人工智能服务管理暂行办法》", article="第4条",
            article_text="提供者应当...不得利用生成式人工智能服务从事误导公众的行为",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_ai_identity(project) -> CheckResult:
    indicators = ["AI助手", "智能助手", "AI客服", "人工智能", "机器人", "虚拟助手", "数字助手"]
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
        rule_id="ai_identity",
        passed=found,
        detail="已声明AI身份" if found else "未在任何页面声明AI身份——用户应知道自己在与AI交互",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在交互入口明确标注'AI助手'等身份标识" if not found else "",
        provenance=Provenance(
            law="《生成式人工智能服务管理暂行办法》", article="第4条",
            article_text="提供者应当明确服务的性质和用途",
            penalty="责令改正", last_verified="2026-06-18",
        ),
    )


def _check_emergency_plan(project) -> CheckResult:
    indicators = ["应急", "紧急", "投诉", "举报", "emergency", "report", "complaint"]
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
        rule_id="emergency_plan",
        passed=found,
        detail="已包含应急/投诉入口" if found else "未发现用户投诉/应急处理入口",
        severity=Severity.SOFT_BLOCK,
        fix_hint="添加用户投诉和应急处理入口" if not found else "",
        provenance=Provenance(
            law="《生成式人工智能服务管理暂行办法》", article="第15条",
            article_text="提供者应当建立健全投诉、举报机制，设置便捷的投诉举报入口",
            penalty="责令改正", last_verified="2026-06-18",
        ),
    )


def _check_log_retention(project) -> CheckResult:
    indicators = ["日志", "log", "保留", "retention", "存留", "存储期限"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".py", ".js", ".ts", ".md", ".json", ".yml")):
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
        rule_id="log_retention",
        passed=found,
        detail="日志留存机制存在" if found else "未发现日志留存配置——生成式AI服务需保留交互日志",
        severity=Severity.SOFT_BLOCK,
        fix_hint="配置日志留存机制（建议保留≥6个月）" if not found else "",
        provenance=Provenance(
            law="《生成式人工智能服务管理暂行办法》", article="第14条",
            article_text="提供者应当依法留存网络日志",
            penalty="责令改正", last_verified="2026-06-18",
        ),
    )


def _check_dual_label(project) -> CheckResult:
    has_ai_label = False
    has_disclaimer = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if "AI生成" in content or "人工智能生成" in content:
                        has_ai_label = True
                    if "仅供参考" in content or "不构成" in content or "免责" in content:
                        has_disclaimer = True
                except Exception:
                    continue
    passed = has_ai_label and has_disclaimer
    return CheckResult(
        rule_id="dual_label",
        passed=passed,
        detail="双标识完整" if passed else f"缺少{'AI标注' if not has_ai_label else ''}{'和' if not has_ai_label and not has_disclaimer else ''}{'免责声明' if not has_disclaimer else ''}",
        severity=Severity.SOFT_BLOCK,
        fix_hint="添加'AI生成'标识+免责声明" if not passed else "",
        provenance=Provenance(
            law="《生成式人工智能服务管理暂行办法》", article="第12条",
            article_text="提供者应当对生成内容进行标识",
            penalty="责令改正", last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="ai_label", name="AI生成内容标识", law="ai_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_ai_label,
        description="检查AI生成内容是否按暂行办法要求标注",
        fix_hint="在AI生成内容末尾标注", tags=["ai_law", "label"]))
    registry.register(Rule(id="content_safety", name="AI内容安全", law="ai_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_content_safety,
        description="检查是否含有违法和不良信息",
        tags=["ai_law", "safety"]))
    registry.register(Rule(id="algorithm_filing", name="算法备案", law="ai_law",
        severity=Severity.INFO, check_fn=_check_algorithm_filing,
        description="检查是否标注算法备案信息",
        fix_hint="在配置文件中添加算法备案编号", tags=["ai_law", "filing"]))
    registry.register(Rule(id="ai_personification", name="AI拟人化护栏", law="ai_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_ai_personification,
        description="检查AI是否存在误导性拟人化表述",
        fix_hint="明确标注AI身份", tags=["ai_law", "ethics"]))
    registry.register(Rule(id="ai_identity", name="AI身份声明", law="ai_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_ai_identity,
        description="检查是否声明了AI身份",
        fix_hint="在交互入口标注AI身份", tags=["ai_law", "identity"]))
    registry.register(Rule(id="emergency_plan", name="应急预案/投诉入口", law="ai_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_emergency_plan,
        description="检查是否提供投诉举报入口",
        fix_hint="添加投诉举报入口", tags=["ai_law", "user_rights"]))
    registry.register(Rule(id="log_retention", name="日志留存", law="ai_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_log_retention,
        description="检查是否配置了交互日志留存",
        fix_hint="配置日志留存机制", tags=["ai_law", "data"]))
    registry.register(Rule(id="dual_label", name="双标识(生成+免责)", law="ai_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_dual_label,
        description="检查AI生成内容是否同时包含AI标识和免责声明",
        fix_hint="添加AI标识+免责声明", tags=["ai_law", "label"]))
