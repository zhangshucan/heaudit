import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os, re
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_icp_filing_check(project) -> CheckResult:
    icp_pattern = re.compile(r"ICP[备案证]?\s*[：:]\s*[\w\d]+|[备案号].*[\d]{6,}|闽ICP|京ICP|沪ICP|粤ICP|浙ICP|苏ICP")
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if icp_pattern.search(content):
                        found = True
                        break
                except Exception:
                    continue
        if found:
            break
    return CheckResult(
        rule_id="icp_filing_check",
        passed=found,
        detail="已展示ICP备案号" if found else "未发现ICP备案号展示——所有提供互联网信息服务的主体必须完成ICP备案",
        severity=Severity.HARD_BLOCK,
        fix_hint="在应用底部或'关于'页面展示ICP备案编号（格式：XICP备XXXXXXXX号）" if not found else "",
        provenance=Provenance(
            law="《互联网信息服务管理办法》", article="第4条",
            article_text="国家对经营性互联网信息服务实行许可制度；对非经营性互联网信息服务实行备案制度。未取得许可或者未履行备案手续的，不得从事互联网信息服务",
            penalty="责令关闭，处违法所得三倍以上五倍以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_content_review_mechanism(project) -> CheckResult:
    indicators = ["内容审核", "信息审核", "先审后发", "内容审查", "审核机制", "内容过滤",
                  "违禁内容", "人工审核", "自动审核", "内容安全审核", "审核团队"]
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
        rule_id="content_review_mechanism",
        passed=found,
        detail="已声明信息内容审核制度" if found else "未发现信息内容审核机制声明",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在用户协议或平台规则中声明信息内容审核机制（含人工审核流程和违规内容处置规则）" if not found else "",
        provenance=Provenance(
            law="《互联网信息服务管理办法》", article="第15条",
            article_text="互联网信息服务提供者不得制作、复制、发布、传播含有法律、行政法规禁止的信息",
            penalty="责令改正，处一万元以上三万元以下罚款；情节严重的，责令关闭",
            last_verified="2026-06-18",
        ),
    )


def _check_app_filing_mark(project) -> CheckResult:
    indicators = ["APP备案", "小程序备案", "应用备案号", "移动应用备案", "工信部备案",
                  "app_filing", "应用备案编号", "备案编号"]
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
        rule_id="app_filing_mark",
        passed=found,
        detail="已展示APP/小程序备案标识" if found else "未发现移动应用备案编号展示——2023年9月起所有小程序必须完成工信部备案",
        severity=Severity.HARD_BLOCK,
        fix_hint="在应用设置页或关于页展示移动应用程序备案编号" if not found else "",
        provenance=Provenance(
            law="《移动互联网应用程序信息服务管理规定》", article="第5条",
            article_text="应用程序提供者应当依法履行备案手续。从事互联网信息服务的应用程序提供者，应当按照国家有关规定取得电信主管部门的许可或者备案",
            penalty="责令改正，可以处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_user_auth_verification(project) -> CheckResult:
    indicators = ["身份核验", "实人认证", "人脸识别", "实名验证", "身份证验证", "手机号绑定",
                  "二要素认证", "三要素认证"]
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
        rule_id="user_auth_verification",
        passed=found,
        detail="已包含用户身份核验功能" if found else "未发现用户身份核验机制——信息发布类应用必须对用户进行真实身份核验",
        severity=Severity.SOFT_BLOCK,
        fix_hint="通过手机号+验证码或身份证号+姓名比对等方式完成用户真实身份核验" if not found else "",
        provenance=Provenance(
            law="《移动互联网应用程序信息服务管理规定》", article="第7条",
            article_text="应用程序提供者应当建立健全用户信息安全保护机制，对发布信息的用户进行基于移动电话号码、身份证件号码或者统一社会信用代码等方式的真实身份信息认证",
            penalty="责令改正，可以处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="icp_filing_check", name="ICP备案号展示", law="internet_info_service_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_icp_filing_check,
        description="检查是否在应用中展示ICP备案编号",
        fix_hint="在应用底部展示ICP备案编号", tags=["icp", "filing"]))
    registry.register(Rule(id="content_review_mechanism", name="信息内容审核制度", law="internet_info_service_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_content_review_mechanism,
        description="检查是否声明了信息内容审核机制",
        fix_hint="在用户协议中声明内容审核流程", tags=["content", "review"]))
    registry.register(Rule(id="app_filing_mark", name="APP/小程序备案标识", law="internet_info_service_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_app_filing_mark,
        description="检查是否展示移动应用程序备案编号（2023年9月起强制）",
        fix_hint="在应用设置页展示移动应用备案编号", tags=["app", "filing"]))
    registry.register(Rule(id="user_auth_verification", name="用户身份核验", law="internet_info_service_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_user_auth_verification,
        description="检查是否具备用户真实身份核验功能",
        fix_hint="通过手机号+验证码等方式完成用户身份核验", tags=["auth", "verification"]))
