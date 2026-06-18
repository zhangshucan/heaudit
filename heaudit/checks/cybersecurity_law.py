import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_mlps_compliance(project) -> CheckResult:
    indicators = ["等级保护", "等保", "网络安全等级保护", "信息安全等级保护", "定级备案", "安全等级"]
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
        rule_id="mlps_compliance",
        passed=found,
        detail="隐私政策中包含网络安全等级保护声明" if found else "未发现网络安全等级保护相关声明",
        severity=Severity.HARD_BLOCK,
        fix_hint="在隐私政策中声明网络安全等级保护定级情况和安全保护义务履行情况" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国网络安全法》", article="第21条",
            article_text="国家实行网络安全等级保护制度。网络运营者应当按照网络安全等级保护制度的要求，履行安全保护义务，保障网络免受干扰、破坏或者未经授权的访问，防止网络数据泄露或者被窃取、篡改",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_real_name_auth(project) -> CheckResult:
    indicators = ["实名认证", "实名制", "身份验证", "手机号验证", "身份证", "实人认证", "真实身份信息"]
    has_ugc = False
    has_auth = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if any(kw in content for kw in ["评论", "发布", "留言", "上传", "发帖", "社区", "UGC", "内容创作", "投稿"]):
                        has_ugc = True
                    if any(kw in content for kw in indicators):
                        has_auth = True
                except Exception:
                    continue
    if not has_ugc:
        passed = True
        detail = "未发现UGC功能，实名认证非强制"
    else:
        passed = has_auth
        detail = "已包含实名认证机制" if has_auth else "检测到UGC功能但缺少实名认证机制"
    return CheckResult(
        rule_id="real_name_auth",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if (has_ugc and not has_auth) else Severity.INFO,
        fix_hint="对信息发布/评论功能实施实名认证，遵循'后台实名、前台自愿'原则" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国网络安全法》", article="第24条",
            article_text="网络运营者为用户提供信息发布、即时通讯等服务，在与用户签订协议或者确认提供服务时，应当要求用户提供真实身份信息",
            penalty="责令改正，处五万元以上五十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_security_incident_report(project) -> CheckResult:
    indicators = ["安全事件", "网络安全事件", "数据泄露", "应急响应", "应急预案", "通报", "补救措施",
                  "security incident", "data breach"]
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
        rule_id="security_incident_report",
        passed=found,
        detail="隐私政策中包含安全事件通报机制" if found else "未发现安全事件报告和通报机制说明",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在隐私政策中说明：发生数据安全事件时的通知方式、补救措施和用户可联系渠道" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国网络安全法》", article="第25条",
            article_text="网络运营者应当制定网络安全事件应急预案，及时处置系统漏洞、计算机病毒、网络攻击、网络侵入等安全风险；在发生危害网络安全的事件时，立即启动应急预案，采取相应的补救措施，并按照规定向有关主管部门报告",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_network_security_obligation(project) -> CheckResult:
    indicators = ["技术安全", "安全措施", "加密传输", "HTTPS", "SSL", "TLS", "访问控制", "安全审计",
                  "数据加密", "防火墙", "入侵检测", "漏洞扫描", "安全防护"]
    found_count = 0
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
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
        rule_id="network_security_obligation",
        passed=passed,
        detail=f"发现{found_count}项安全措施关键词" if passed else "未发现足够的技术安全措施说明（需至少提及2项）",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在隐私政策或安全说明中列明技术安全措施（加密传输/访问控制/安全审计等）" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国网络安全法》", article="第22条",
            article_text="网络产品、服务应当符合相关国家标准的强制性要求。网络产品、服务的提供者应当为其产品、服务持续提供安全维护",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="mlps_compliance", name="网络安全等级保护", law="cybersecurity_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_mlps_compliance,
        description="检查是否声明了网络安全等级保护定级和安全保护义务",
        fix_hint="在隐私政策中声明网络安全等级保护定级情况", tags=["cybersecurity", "mlps"]))
    registry.register(Rule(id="real_name_auth", name="实名认证机制", law="cybersecurity_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_real_name_auth,
        description="检查涉及UGC功能时是否实施了实名认证",
        fix_hint="实施'后台实名、前台自愿'的实名认证机制", tags=["cybersecurity", "auth"]))
    registry.register(Rule(id="security_incident_report", name="安全事件报告机制", law="cybersecurity_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_security_incident_report,
        description="检查隐私政策中是否包含安全事件通报机制",
        fix_hint="在隐私政策中说明安全事件的通知方式和补救措施", tags=["cybersecurity", "incident"]))
    registry.register(Rule(id="network_security_obligation", name="网络运营者安全义务", law="cybersecurity_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_network_security_obligation,
        description="检查是否列明了技术安全措施（加密/访问控制/审计等）",
        fix_hint="在隐私政策中列明至少2项技术安全措施", tags=["cybersecurity", "obligation"]))
