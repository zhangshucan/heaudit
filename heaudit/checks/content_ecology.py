import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_popup_close_mechanism(project) -> CheckResult:
    close_indicators = ["关闭弹窗", "关闭按钮", "关闭广告", "skip", "跳过", "弹窗关闭",
                        "popup close", "close button", "关闭推送"]
    popup_indicators = ["弹窗", "popup", "广告弹窗", "推送弹窗", "modal", "dialog",
                        "showModal", "wx.showModal", "uni.showModal"]
    has_popup = False
    has_close = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if not has_popup and any(kw in content for kw in popup_indicators):
                        has_popup = True
                    if not has_close and any(kw in content for kw in close_indicators):
                        has_close = True
                except Exception:
                    continue
    if not has_popup:
        passed = True
        detail = "未检测到弹窗功能"
    else:
        passed = has_close
        detail = "弹窗有关闭按钮/跳过机制" if has_close else "检测到弹窗功能但缺少关闭按钮或跳过机制"
    return CheckResult(
        rule_id="popup_close_mechanism",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if (has_popup and not has_close) else Severity.INFO,
        fix_hint="确保所有弹窗有关闭按钮（X按钮或'跳过'链接），且关闭按钮位置显著、易于点击" if not passed else "",
        provenance=Provenance(
            law="《互联网弹窗信息推送服务管理规定》", article="第5条",
            article_text="弹窗推送广告信息的，应当具有可识别性，显著标明'广告'和关闭标志，确保弹窗广告一键关闭",
            penalty="责令改正，处五千元以上三万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_popup_frequency_limit(project) -> CheckResult:
    frequency_indicators = ["弹窗频率", "推送频次", "每日推送", "推送限制", "消息频次",
                            "通知频率", "频次控制", "rate limit", "frequency limit"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in frequency_indicators):
                        found = True
                        break
                except Exception:
                    continue
        if found:
            break
    return CheckResult(
        rule_id="popup_frequency_limit",
        passed=found,
        detail="已声明弹窗推送频次限制" if found else "未发现弹窗推送频次限制说明",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在用户协议或设置中声明弹窗推送频次限制（广告弹窗单次使用≤1次，非广告弹窗合理控制）" if not found else "",
        provenance=Provenance(
            law="《互联网弹窗信息推送服务管理规定》", article="第6条",
            article_text="弹窗信息推送服务提供者应当合理控制弹窗信息推送频次，不得对普通用户和会员用户不合理地实施差别化频次推送",
            penalty="责令改正，给予警告",
            last_verified="2026-06-18",
        ),
    )


def _check_account_name_compliance(project) -> CheckResult:
    indicators = ["昵称过滤", "昵称审核", "用户名规则", "账号命名", "昵称规范", "用户名敏感词",
                  "account name filter", "nickname filter", "username validation",
                  "违规昵称", "昵称检测", "敏感词过滤"]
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
        rule_id="account_name_compliance",
        passed=found,
        detail="已包含账号昵称合规过滤机制" if found else "未发现账号昵称/用户名违规词过滤机制",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在用户注册时对昵称/用户名进行敏感词和违规内容过滤" if not found else "",
        provenance=Provenance(
            law="《互联网用户账号信息管理规定》", article="第8条",
            article_text="互联网用户账号信息不得有下列情形：(一)违反《网络信息内容生态治理规定》第六条、第七条规定；(二)假冒、仿冒、捏造党政军机关、企事业单位和人民团体等组织机构的名称、标识",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_account_auth_display(project) -> CheckResult:
    indicators = ["认证标识", "认证用户", "V认证", "实名认证标识", "蓝V", "黄V",
                  "职业认证", "机构认证", "个人认证", "verified badge", "认证标志"]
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
        rule_id="account_auth_display",
        passed=found,
        detail="已区分认证用户和普通用户的标识展示" if found else "未发现认证用户与普通用户的区分标识机制",
        severity=Severity.INFO,
        fix_hint="在用户信息展示页面区分认证用户标识（如职业认证/机构认证标记）" if not found else "",
        provenance=Provenance(
            law="《互联网用户账号信息管理规定》", article="第12条",
            article_text="互联网信息服务提供者应当在互联网用户账号信息页面展示账号的互联网协议地址归属地信息和认证标识信息",
            penalty="责令改正",
            last_verified="2026-06-18",
        ),
    )


def _check_content_negative_list(project) -> CheckResult:
    indicators = ["禁止发布", "不得发布", "违规内容", "负面清单", "禁止内容", "内容红线",
                  "违禁内容清单", "禁止传播", "信息发布规则", "社区规范", "平台公约",
                  "不得制作", "不得传播"]
    found_count = 0
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    for kw in indicators:
                        if kw in content:
                            found_count += 1
                except Exception:
                    continue
    passed = found_count >= 2
    return CheckResult(
        rule_id="content_negative_list",
        passed=passed,
        detail=f"已包含{found_count}项内容治理关键词" if passed else "内容治理规范不够详细，缺少明确的禁止内容清单",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在社区规范中列出明确的内容负面清单：禁止传播的具体内容类型（如违法信息、虚假信息、侵权内容等）" if not passed else "",
        provenance=Provenance(
            law="《网络信息内容生态治理规定》", article="第6条",
            article_text="网络信息内容生产者不得制作、复制、发布含有下列内容的违法信息：(一)反对宪法所确定的基本原则的；(二)危害国家安全，泄露国家秘密的……",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="popup_close_mechanism", name="弹窗关闭机制", law="content_ecology_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_popup_close_mechanism,
        description="检查弹窗是否有关闭按钮或跳过机制（必须一键关闭）",
        fix_hint="确保所有弹窗有显著关闭按钮且一键关闭", tags=["popup", "close"]))
    registry.register(Rule(id="popup_frequency_limit", name="弹窗推送频次限制", law="content_ecology_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_popup_frequency_limit,
        description="检查是否合理控制了弹窗推送频次",
        fix_hint="在设置中声明弹窗推送频次限制策略", tags=["popup", "frequency"]))
    registry.register(Rule(id="account_name_compliance", name="账号名称合规过滤", law="content_ecology_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_account_name_compliance,
        description="检查是否对用户昵称/账号名称进行了违规词过滤",
        fix_hint="在注册流程中增加昵称敏感词过滤", tags=["account", "name_filter"]))
    registry.register(Rule(id="account_auth_display", name="账号认证标识展示", law="content_ecology_law",
        severity=Severity.INFO, check_fn=_check_account_auth_display,
        description="检查是否区分展示了认证用户和普通用户的标识",
        fix_hint="在用户信息展示页面区分认证用户标识", tags=["account", "auth_badge"]))
    registry.register(Rule(id="content_negative_list", name="内容负面清单", law="content_ecology_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_content_negative_list,
        description="检查社区规范中是否列出了明确的禁止内容类型清单",
        fix_hint="在社区规范中列出明确的内容负面清单", tags=["content", "negative_list"]))
