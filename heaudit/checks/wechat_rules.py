import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os, re, json
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_sitemap_exists(project) -> CheckResult:
    found = False
    sitemap_path = os.path.join(project.root, "sitemap.json")
    if os.path.isfile(sitemap_path):
        try:
            with open(sitemap_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            found = "rules" in data or isinstance(data, list)
        except Exception:
            found = False
    return CheckResult(
        rule_id="sitemap_exists",
        passed=found,
        detail="sitemap.json存在" if found else "缺少sitemap.json——影响搜一搜收录和SEO排名",
        severity=Severity.HARD_BLOCK,
        fix_hint="heaudit generate template sitemap" if not found else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="搜索接入",
            article_text="小程序需提供sitemap.json文件以配置页面收录规则",
            penalty="影响搜索结果展示，可能导致小程序在搜一搜中不可见",
            last_verified="2026-06-18",
            regulator="微信公众平台",
        ),
    )


def _check_category_match(project) -> CheckResult:
    cfg = getattr(project, "category", "")
    valid_categories = [
        "ai-mental-health", "ai-career", "finance", "local-life",
        "seo-tool", "tool", "ai-health-elderly", "education",
        "healthcare", "ecommerce", "social", "entertainment"
    ]
    passed = cfg in valid_categories or cfg != ""
    return CheckResult(
        rule_id="category_match",
        passed=passed,
        detail=f"项目类目: {cfg}" if cfg else "未设置项目类目——建议在.compliance.yml中设置category字段",
        severity=Severity.INFO,
        fix_hint="在.compliance.yml中设置category字段" if not cfg else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="类目匹配",
            article_text="小程序服务类目应与营业执照和实际服务内容一致",
            penalty="类目不匹配可能导致审核不通过或下架",
            last_verified="2026-06-18",
        ),
    )


def _check_no_induce_share(project) -> CheckResult:
    pattern = re.compile(r"分享.*得|转发.*奖励|分享.*红包|分享.*解锁|转发.*免费|截图.*送|评论.*抽")
    findings = []
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    matches = pattern.findall(content)
                    for m in matches:
                        findings.append(f"{fname}: 诱导分享表述'{m}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="no_induce_share",
        passed=passed,
        detail="未发现诱导分享表述" if passed else f"发现{len(findings)}处诱导分享: {'; '.join(findings[:5])}",
        severity=Severity.HARD_BLOCK,
        fix_hint="移除物质奖励诱导分享的表述" if not passed else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="分享规则",
            article_text="不得以物质奖励诱导用户分享、推送消息",
            penalty="违规分享可能导致搜索能力被暂停或永久关闭",
            last_verified="2026-06-18",
        ),
    )


def _check_search_access(project) -> CheckResult:
    found_sitemap = os.path.isfile(os.path.join(project.root, "sitemap.json"))
    found_privacy = False
    cfg = getattr(project, "type", "")
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if "隐私" in content or "privacy" in content.lower():
                        found_privacy = True
                        break
                except Exception:
                    continue
        if found_privacy:
            break
    issues = []
    if not found_sitemap:
        issues.append("缺少sitemap.json")
    if not found_privacy:
        issues.append("未发现隐私政策引用")
    passed = len(issues) == 0
    return CheckResult(
        rule_id="search_access",
        passed=passed,
        detail="搜索接入条件满足" if passed else f"搜索接入问题: {'; '.join(issues)}",
        severity=Severity.HARD_BLOCK,
        fix_hint="配置sitemap.json并确保有隐私政策页面" if not passed else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="搜索接入",
            article_text="小程序需满足搜索接入条件：sitemap + 隐私政策 + 类目匹配 + 无违规记录",
            penalty="无法被搜索到",
            last_verified="2026-06-18",
        ),
    )


def _check_diversion_rules(project) -> CheckResult:
    pattern = re.compile(r"跳转.*APP|下载.*APP|打开.*微信.*外|http://(?!api\.weixin\.qq\.com)")
    findings = []
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    matches = pattern.findall(content)
                    for m in matches:
                        findings.append(f"{fname}: 可能违规导流'{m[:50]}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="diversion_rules",
        passed=passed,
        detail="导流规则合规" if passed else f"发现{len(findings)}处可能违规导流: {'; '.join(findings[:3])}",
        severity=Severity.SOFT_BLOCK,
        fix_hint="确保外链符合微信运营规范" if not passed else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="导流规则",
            article_text="不得在小程序内引导用户跳转至外部APP或不安全链接",
            penalty="违规外链可能导致小程序被限制",
            last_verified="2026-06-18",
        ),
    )


def _check_privacy_agreement(project) -> CheckResult:
    indicators = ["隐私保护指引", "用户服务协议", "用户协议", "隐私政策", "privacy policy"]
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
        rule_id="privacy_agreement",
        passed=found,
        detail="隐私协议存在" if found else "未发现隐私保护指引或用户服务协议",
        severity=Severity.HARD_BLOCK,
        fix_hint="heaudit generate template privacy" if not found else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="用户隐私",
            article_text="小程序需提供清晰的隐私政策并明确告知用户数据收集范围",
            penalty="可能导致审核不通过或下架",
            last_verified="2026-06-18",
        ),
    )


def _check_wechat_category_valid(project) -> CheckResult:
    category_map = {
        "ai-mental-health": "医疗健康-心理健康",
        "ai-career": "教育-职业培训",
        "finance": "金融-其他金融服务",
        "local-life": "生活服务-本地生活",
        "seo-tool": "工具-信息查询",
        "tool": "工具-效率",
        "ai-health-elderly": "医疗健康-健康管理",
    }
    cfg_category = getattr(project, "category", "")
    wx_category = category_map.get(cfg_category, "")
    passed = wx_category != ""
    return CheckResult(
        rule_id="wechat_category_valid",
        passed=passed,
        detail=f"微信类目: {wx_category}" if passed else "无法从项目category自动映射微信类目——请手动确认",
        severity=Severity.INFO,
        fix_hint="在.compliance.yml中核实category与微信类目一致" if not passed else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="类目规范",
            article_text="小程序需选择正确的服务类目",
            penalty="类目错误可能导致审核不通过",
            last_verified="2026-06-18",
        ),
    )


def _check_dynamic_consent(project) -> CheckResult:
    indicators = ["拒绝", "不同意", "取消", "拒绝授权", "cancel", "deny", "opt-out"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".js", ".ts")):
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
        rule_id="dynamic_consent",
        passed=found,
        detail="动态同意机制存在" if found else "未发现用户拒绝授权的选项——需提供动态同意机制",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在授权弹窗中添加'拒绝'选项，且拒绝后不应影响基本服务" if not found else "",
        provenance=Provenance(
            law="《个人信息保护法》", article="第14条",
            article_text="基于个人同意处理个人信息的，该同意应当由个人在充分知情的前提下自愿、明确作出",
            penalty="责令改正，处一百万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_wechat_miniapp_filing(project) -> CheckResult:
    indicators = ["小程序备案", "微信小程序备案", "miniapp filing", "工信部备案号",
                  "微信备案号", "小程序备案编号", "wechat_filing"]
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
        rule_id="wechat_miniapp_filing",
        passed=found,
        detail="已展示微信小程序工信部备案信息" if found else "未发现微信小程序工信部备案编号——2023年9月起所有小程序必须完成备案才能上架",
        severity=Severity.HARD_BLOCK,
        fix_hint="在微信公众平台完成小程序备案后，在设置页展示备案编号" if not found else "",
        provenance=Provenance(
            law="《微信小程序备案管理规范》", article="备案要求",
            article_text="所有微信小程序必须完成工信部备案后方可发布。备案信息需在小程序设置页显著位置展示",
            penalty="未备案小程序将被限制搜索、支付等功能，逾期未备案将被下架",
            last_verified="2026-06-18",
        ),
    )


def _check_wechat_pay_compliance(project) -> CheckResult:
    pay_indicators = ["微信支付", "wx.requestPayment", "wx.requestOrderPayment", "支付",
                      "购买", "付费", "订单", "order", "payment", "收银台"]
    compliance_indicators = ["退款", "refund", "退款政策", "退款说明", "售后", "消费者权益",
                             "支付安全", "资金安全", "交易保障"]
    has_pay = False
    has_compliance = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if not has_pay and any(kw in content for kw in pay_indicators):
                        has_pay = True
                    if not has_compliance and any(kw in content for kw in compliance_indicators):
                        has_compliance = True
                except Exception:
                    continue
    if not has_pay:
        passed = True
        detail = "未检测到支付功能"
    else:
        passed = has_compliance
        detail = "支付功能包含退款政策和消费者权益说明" if has_compliance else "检测到支付功能但缺少退款政策和消费者权益保障说明"
    return CheckResult(
        rule_id="wechat_pay_compliance",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if (has_pay and not has_compliance) else Severity.INFO,
        fix_hint="在支付页面或用户协议中说明退款政策、售后保障和争议解决机制" if not passed else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="虚拟支付与交易",
            article_text="涉及支付的小程序必须遵守微信支付商户平台规则，提供清晰的退款政策和消费者权益保护说明",
            penalty="违规可能导致支付功能被限制，严重者下架",
            last_verified="2026-06-18",
        ),
    )


def _check_wechat_ad_component(project) -> CheckResult:
    official_ad_indicators = ["wx.createRewardedVideoAd", "wx.createInterstitialAd",
                              "wx.createBannerAd", "wx.createCustomAd", "激励视频",
                              "banner广告", "插屏广告", "原生模板广告", "格子广告",
                              "官方广告组件"]
    custom_ad_indicators = ["自定义广告", "私有广告SDK", "第三方广告", "admob", "穿山甲",
                            "广点通自定义", "非微信广告"]
    has_official = False
    has_custom = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".js", ".ts", ".json")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if not has_official and any(kw in content for kw in official_ad_indicators):
                        has_official = True
                    if not has_custom and any(kw in content for kw in custom_ad_indicators):
                        has_custom = True
                except Exception:
                    continue
    if has_custom:
        passed = False
        detail = "检测到非微信官方广告组件——微信小程序必须使用官方广告组件"
    elif not has_official and not has_custom:
        passed = True
        detail = "未检测到广告组件"
    else:
        passed = True
        detail = "使用微信官方广告组件"
    return CheckResult(
        rule_id="wechat_ad_component",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if not passed else Severity.INFO,
        fix_hint="移除第三方广告SDK，改用微信官方广告组件（Banner/插屏/激励视频/原生模板）" if not passed else "",
        provenance=Provenance(
            law="《微信小程序运营规范》", article="广告组件规范",
            article_text="小程序内展示的广告必须使用微信官方广告组件，不得集成第三方广告SDK或自定义广告系统",
            penalty="违反广告规范的小程序将被限制广告能力，严重者封禁广告功能",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="sitemap_exists", name="sitemap.json检查", law="wechat_rules",
        severity=Severity.HARD_BLOCK, check_fn=_check_sitemap_exists,
        description="检查项目是否包含sitemap.json",
        fix_hint="heaudit generate template sitemap", tags=["wechat", "seo"]))
    registry.register(Rule(id="category_match", name="类目匹配检查", law="wechat_rules",
        severity=Severity.INFO, check_fn=_check_category_match,
        description="检查项目类目设置",
        fix_hint="在.compliance.yml中设置category字段", tags=["wechat", "category"]))
    registry.register(Rule(id="no_induce_share", name="诱导分享检测", law="wechat_rules",
        severity=Severity.HARD_BLOCK, check_fn=_check_no_induce_share,
        description="检测诱导分享表述",
        fix_hint="移除物质奖励诱导分享的表述", tags=["wechat", "share"]))
    registry.register(Rule(id="search_access", name="搜索接入条件", law="wechat_rules",
        severity=Severity.HARD_BLOCK, check_fn=_check_search_access,
        description="检查搜一搜接入条件是否满足",
        fix_hint="配置sitemap.json和隐私政策", tags=["wechat", "seo"]))
    registry.register(Rule(id="diversion_rules", name="导流合规检查", law="wechat_rules",
        severity=Severity.SOFT_BLOCK, check_fn=_check_diversion_rules,
        description="检查外部链接和导流行为是否合规",
        fix_hint="确保外链符合运营规范", tags=["wechat", "link"]))
    registry.register(Rule(id="privacy_agreement", name="隐私协议检查", law="wechat_rules",
        severity=Severity.HARD_BLOCK, check_fn=_check_privacy_agreement,
        description="检查隐私保护指引或用户协议",
        fix_hint="heaudit generate template privacy", tags=["wechat", "privacy"]))
    registry.register(Rule(id="wechat_category_valid", name="微信类目有效性", law="wechat_rules",
        severity=Severity.INFO, check_fn=_check_wechat_category_valid,
        description="检查项目类目与微信类目映射",
        tags=["wechat", "category"]))
    registry.register(Rule(id="dynamic_consent", name="动态同意机制", law="wechat_rules",
        severity=Severity.SOFT_BLOCK, check_fn=_check_dynamic_consent,
        description="检查是否提供用户拒绝授权的选项",
        fix_hint="添加拒绝授权选项，且拒绝后不影响基本服务", tags=["wechat", "privacy"]))
    registry.register(Rule(id="wechat_miniapp_filing", name="微信小程序备案", law="wechat_rules",
        severity=Severity.HARD_BLOCK, check_fn=_check_wechat_miniapp_filing,
        description="检查是否展示微信小程序工信部备案编号（2023年9月起强制）",
        fix_hint="在设置页展示工信部备案编号", tags=["wechat", "filing"]))
    registry.register(Rule(id="wechat_pay_compliance", name="微信支付合规", law="wechat_rules",
        severity=Severity.HARD_BLOCK, check_fn=_check_wechat_pay_compliance,
        description="检查涉及支付功能时是否包含退款政策和消费者权益保护说明",
        fix_hint="在支付页面说明退款政策和争议解决机制", tags=["wechat", "payment"]))
    registry.register(Rule(id="wechat_ad_component", name="微信广告组件规范", law="wechat_rules",
        severity=Severity.HARD_BLOCK, check_fn=_check_wechat_ad_component,
        description="检查广告是否使用微信官方广告组件（禁止第三方广告SDK）",
        fix_hint="移除第三方广告SDK，改用微信官方广告组件", tags=["wechat", "ad"]))
