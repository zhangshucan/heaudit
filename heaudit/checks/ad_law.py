import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os, re
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry

_EXTREME_WORDS = re.compile(
    r"最好|最佳|最大|最新|第一|唯一|独家|首选|顶级|极致|绝对|国家级|世界级|全球首发|全国第一|100%有效|零风险|保证有效|永久有效"
)


def _check_no_extreme_words(project) -> CheckResult:
    findings = []
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    matches = _EXTREME_WORDS.findall(content)
                    for m in matches:
                        findings.append(f"{fname}: 含有极限词'{m}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="no_extreme_words",
        passed=passed,
        detail="未发现广告极限词" if passed else f"发现{len(findings)}处极限词: {'; '.join(findings[:5])}",
        severity=Severity.SOFT_BLOCK,
        fix_hint="将极限词替换为可验证的事实描述" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国广告法》", article="第9条",
            article_text="广告不得有下列情形：...（三）使用'国家级'、'最高级'、'最佳'等用语",
            penalty="处二十万元以上一百万元以下罚款", last_verified="2026-06-18",
        ),
    )


def _check_no_income_promise(project) -> CheckResult:
    pattern = re.compile(r"保证收益|稳赚|零风险|保本|年化.*%以上|收益保证|只赚不赔|稳赢|躺赚")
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
                        findings.append(f"{fname}: 含有保证收益表述'{m}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="no_income_promise",
        passed=passed,
        detail="未发现保证收益承诺" if passed else f"发现{len(findings)}处: {'; '.join(findings[:5])}",
        severity=Severity.HARD_BLOCK,
        fix_hint="移除对未来收益的保证性承诺，改为风险提示" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国广告法》", article="第25条",
            article_text="招商等有投资回报预期的商品或者服务广告...不得对未来效果、收益或者与其相关的情况作出保证性承诺",
            penalty="广告费用一倍以上三倍以下罚款，无法计算的处十万元以上二十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_medical_disclaimer(project) -> CheckResult:
    med_patterns = [r"治疗", r"治愈", r"治愈率", r"有效率", r"痊愈", r"根治", r"疗程", r"疗效"]
    findings = []
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    for p in med_patterns:
                        if re.search(p, content):
                            findings.append(f"{fname}: 含医疗功效声称'{p}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="medical_disclaimer",
        passed=passed,
        detail="未发现医疗功效声称" if passed else f"发现{len(findings)}处: {'; '.join(findings[:5])}",
        severity=Severity.HARD_BLOCK,
        fix_hint="添加医疗免责声明：本内容不构成医疗建议，如有健康问题请咨询专业医生" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国广告法》", article="第17条",
            article_text="除医疗、药品、医疗器械广告外，禁止其他任何广告涉及疾病治疗功能",
            penalty="处广告费用一倍以上三倍以下罚款", last_verified="2026-06-18",
        ),
    )


def _check_no_false_label(project) -> CheckResult:
    pattern = re.compile(r"中老年专用|老人专属|银发.*专用|老年.*特效|抗衰老.*神器")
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
                        findings.append(f"{fname}: 涉老虚假标签'{m}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="no_false_label",
        passed=passed,
        detail="未发现涉老虚假标签" if passed else f"发现{len(findings)}处涉老虚假标签: {'; '.join(findings[:5])}",
        severity=Severity.HARD_BLOCK,
        fix_hint="移除针对老年人的虚假产品标签，改为真实的适用人群描述" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国广告法》", article="第28条",
            article_text="广告以虚假或者引人误解的内容欺骗、误导消费者的，构成虚假广告",
            penalty="处广告费用三倍以上五倍以下罚款，广告费用无法计算或者明显偏低的，处二十万元以上一百万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_seo_claim_compliance(project) -> CheckResult:
    pattern = re.compile(r"保证排名|必上首页|排名第一|搜索.*一定|强制排名|百度.*第.*页.*保证")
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
                        findings.append(f"{fname}: SEO效果保证'{m}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="seo_claim_compliance",
        passed=passed,
        detail="SEO声明合规" if passed else f"发现{len(findings)}处SEO效果保证: {'; '.join(findings[:5])}",
        severity=Severity.SOFT_BLOCK,
        fix_hint="移除SEO排名保证声明，改为'优化搜索可见度'等客观描述" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国广告法》", article="第28条",
            article_text="广告不得含有虚假或者引人误解的内容",
            penalty="处广告费用三倍以上五倍以下罚款", last_verified="2026-06-18",
        ),
    )


def _check_price_compliance(project) -> CheckResult:
    pattern = re.compile(r"原价[0-9]|最低价|出厂价|跳楼价|亏本|全网最低|抄底")
    findings = []
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    matches = pattern.findall(content)
                    for m in matches:
                        findings.append(f"{fname}: 不合规价格标示'{m}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="price_compliance",
        passed=passed,
        detail="价格标示合规" if passed else f"发现{len(findings)}处不合规价格标示: {'; '.join(findings[:5])}",
        severity=Severity.SOFT_BLOCK,
        fix_hint="将价格标示改为明确的实际销售价格" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国价格法》", article="第14条",
            article_text="经营者不得利用虚假的或者使人误解的价格手段，诱骗消费者或者其他经营者与其进行交易",
            penalty="责令改正，没收违法所得，可以并处违法所得五倍以下的罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_income_claim_compliance(project) -> CheckResult:
    pattern = re.compile(r"月入[0-9]万|日入[0-9]|轻松.*赚钱|快速.*致富|躺着.*挣钱")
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
                        findings.append(f"{fname}: 收入诱导声明'{m}'")
                except Exception:
                    continue
    passed = len(findings) == 0
    return CheckResult(
        rule_id="income_claim_compliance",
        passed=passed,
        detail="收入声明合规" if passed else f"发现{len(findings)}处收入诱导声明: {'; '.join(findings[:5])}",
        severity=Severity.HARD_BLOCK,
        fix_hint="移除夸张的收入承诺，如需提及收入请标注'因人而异'" if not passed else "",
        provenance=Provenance(
            law="《中华人民共和国广告法》", article="第25条",
            article_text="教育、培训广告不得对升学、通过考试、获得学位学历或者合格证书，或者对教育、培训的效果作出明示或者暗示的保证性承诺",
            penalty="处广告费用一倍以上三倍以下罚款", last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="no_extreme_words", name="极限词检测", law="ad_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_no_extreme_words,
        description="检测广告内容中的极限用语",
        fix_hint="将极限词替换为可验证的事实描述", tags=["ad_law", "advertising"]))
    registry.register(Rule(id="no_income_promise", name="保证收益承诺检测", law="ad_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_no_income_promise,
        description="检测是否含有保证投资收益的表述",
        fix_hint="移除对未来收益的保证性承诺", tags=["ad_law", "finance"]))
    registry.register(Rule(id="medical_disclaimer", name="医疗免责声明检测", law="ad_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_medical_disclaimer,
        description="检查是否含有医疗功效声称而未添加免责声明",
        fix_hint="添加医疗免责声明", tags=["ad_law", "health"]))
    registry.register(Rule(id="no_false_label", name="涉老虚假标签检测", law="ad_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_no_false_label,
        description="检查针对老年人的虚假产品标签",
        fix_hint="移除虚假标签，改为真实适用人群描述", tags=["ad_law", "elderly"]))
    registry.register(Rule(id="seo_claim_compliance", name="SEO效果声明合规", law="ad_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_seo_claim_compliance,
        description="检查SEO类广告的效果保证声明",
        fix_hint="移除排名保证声明", tags=["ad_law", "seo"]))
    registry.register(Rule(id="price_compliance", name="价格标示合规", law="ad_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_price_compliance,
        description="检查价格标示是否合规",
        fix_hint="将价格标示改为明确的实际销售价格", tags=["ad_law", "commerce"]))
    registry.register(Rule(id="income_claim_compliance", name="收入声明合规", law="ad_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_income_claim_compliance,
        description="检查收入相关的夸张宣传",
        fix_hint="移除夸张的收入承诺", tags=["ad_law", "education"]))
