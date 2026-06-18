import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_data_classification(project) -> CheckResult:
    indicators = ["数据分类", "数据分级", "一般数据", "重要数据", "核心数据", "个人信息",
                  "敏感个人信息", "数据资产", "数据目录"]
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
        rule_id="data_classification",
        passed=passed,
        detail=f"隐私政策中包含{found_count}项数据分类分级关键词" if passed else "未发现数据分类分级制度说明",
        severity=Severity.HARD_BLOCK,
        fix_hint="在隐私政策中建立数据分类分级制度，明确一般数据/重要数据/核心数据的保护级别" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国数据安全法》", article="第21条",
            article_text="国家建立数据分类分级保护制度。各地区、各部门应当按照数据分类分级保护制度，确定本地区、本部门以及相关行业、领域的重要数据具体目录，对列入目录的数据进行重点保护",
            penalty="责令改正，处五万元以上五十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_important_data_protection(project) -> CheckResult:
    indicators = ["重要数据", "核心数据", "数据安全负责人", "数据安全官", "风险评估报告",
                  "重要数据保护", "数据安全评估"]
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
        rule_id="important_data_protection",
        passed=found,
        detail="隐私政策中包含重要数据保护措施" if found else "未发现重要数据保护相关声明",
        severity=Severity.HARD_BLOCK,
        fix_hint="在隐私政策中声明：处理重要数据时进行风险评估，指定数据安全负责人，定期报送风险评估报告" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国数据安全法》", article="第30条",
            article_text="重要数据的处理者应当按照规定对其数据处理活动定期开展风险评估，并向有关主管部门报送风险评估报告",
            penalty="责令改正，处五万元以上五十万元以下罚款，对直接负责的主管人员和其他直接责任人员处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_data_export_assessment(project) -> CheckResult:
    overseas_indicators = ["境外", "跨境", "overseas", "cross-border", "GDPR", "境外服务器",
                           "aws", "azure", "google cloud", "cloudflare"]
    assessment_indicators = ["数据出境", "安全评估", "出境评估", "跨境传输", "标准合同",
                             "个人信息保护认证", "data export"]
    has_overseas = False
    has_assessment = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if not has_overseas and any(kw in content for kw in overseas_indicators):
                        has_overseas = True
                    if not has_assessment and any(kw in content for kw in assessment_indicators):
                        has_assessment = True
                except Exception:
                    continue
    if not has_overseas:
        passed = True
        detail = "未检测到境外数据传输迹象"
    else:
        passed = has_assessment
        detail = "已包含数据出境安全评估声明" if has_assessment else "检测到境外数据传输但缺少安全评估机制"
    return CheckResult(
        rule_id="data_export_assessment",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if (has_overseas and not has_assessment) else Severity.INFO,
        fix_hint="向网信部门申报数据出境安全评估，或通过个人信息保护认证/标准合同备案" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国数据安全法》", article="第36条",
            article_text="非经中华人民共和国主管机关批准，境内的组织、个人不得向外国司法或者执法机构提供存储于中华人民共和国境内的数据",
            penalty="责令改正，处十万元以上一百万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_data_security_review(project) -> CheckResult:
    indicators = ["数据安全审查", "安全审计", "合规审计", "安全审查制度", "数据合规", "定期审计"]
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
        rule_id="data_security_review",
        passed=found,
        detail="隐私政策中包含数据安全审查机制" if found else "未发现数据安全审查制度声明",
        severity=Severity.SOFT_BLOCK,
        fix_hint="在隐私政策中声明定期开展数据安全合规审计" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国数据安全法》", article="第22条",
            article_text="国家建立集中统一、高效权威的数据安全风险评估、报告、信息共享、监测预警机制",
            penalty="责令改正",
            last_verified="2026-06-18",
        ),
    )


def _check_cross_border_contract(project) -> CheckResult:
    overseas_api_indicators = ["openai.com", "api.openai", "anthropic.com", "gemini.google",
                               "deepseek.com", "bigmodel.cn", "api.deepseek"]
    contract_indicators = ["个人信息出境", "标准合同", "出境备案", "跨境传输协议",
                           "个人信息保护认证", "出境安全评估通过"]
    uses_overseas_api = False
    has_contract = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".py", ".js", ".ts", ".json", ".yml", ".yaml", ".md")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if not uses_overseas_api and any(kw in content for kw in overseas_api_indicators):
                        uses_overseas_api = True
                    if not has_contract and any(kw in content for kw in contract_indicators):
                        has_contract = True
                except Exception:
                    continue
    if not uses_overseas_api:
        passed = True
        detail = "未检测到境外AI API调用"
    else:
        passed = has_contract
        detail = "已包含个人信息出境标准合同声明" if has_contract else "检测到境外API调用但缺少个人信息出境备案说明"
    return CheckResult(
        rule_id="cross_border_contract",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if (uses_overseas_api and not has_contract) else Severity.INFO,
        fix_hint="与境外接收方签订个人信息出境标准合同，并向省级网信部门备案" if not passed else "",
        provenance=Provenance(
            law="《个人信息出境标准合同办法》", article="第2条",
            article_text="个人信息处理者通过与境外接收方订立标准合同的方式向中华人民共和国境外提供个人信息，应当按照本办法的规定进行备案",
            penalty="责令改正，处一百万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="data_classification", name="数据分类分级", law="data_security_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_data_classification,
        description="检查是否建立了数据分类分级保护制度",
        fix_hint="在隐私政策中建立数据分类分级制度", tags=["data_security", "classification"]))
    registry.register(Rule(id="important_data_protection", name="重要数据保护", law="data_security_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_important_data_protection,
        description="检查是否声明了重要数据处理的风险评估和报送机制",
        fix_hint="指定数据安全负责人，定期报送风险评估报告", tags=["data_security", "important_data"]))
    registry.register(Rule(id="data_export_assessment", name="数据出境安全评估", law="data_security_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_data_export_assessment,
        description="检查是否涉及数据出境并完成了安全评估",
        fix_hint="向网信部门申报数据出境安全评估", tags=["data_security", "export"]))
    registry.register(Rule(id="data_security_review", name="数据安全审查机制", law="data_security_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_data_security_review,
        description="检查是否声明了定期的数据安全合规审计制度",
        fix_hint="在隐私政策中声明定期数据安全审计制度", tags=["data_security", "audit"]))
    registry.register(Rule(id="cross_border_contract", name="个人信息出境标准合同", law="data_security_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_cross_border_contract,
        description="检查使用境外AI API时是否签订并备案了个人信息出境标准合同",
        fix_hint="与境外接收方签订标准合同并完成备案", tags=["data_security", "cross_border"]))
