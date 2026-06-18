import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_refund_policy(project) -> CheckResult:
    indicators = ["退款", "退费", "退货", "退订", "refund", "cancel"]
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
        rule_id="refund_policy",
        passed=found,
        detail="退款政策存在" if found else "未发现退款/退费政策——涉及收费服务需明确退款规则",
        severity=Severity.SOFT_BLOCK,
        fix_hint="添加退款政策页面，明确退款条件和流程" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国消费者权益保护法》", article="第25条",
            article_text="经营者采用网络、电视、电话、邮购等方式销售商品，消费者有权自收到商品之日起七日内退货，且无需说明理由",
            penalty="责令改正，可以处五万元以上五十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_consumer_rights(project) -> CheckResult:
    indicators = ["消费者权益", "用户权益", "投诉电话", "12315", "消费者保护", "客服"]
    found = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md")):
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
        rule_id="consumer_rights",
        passed=found,
        detail="消费者权益告知存在" if found else "未发现消费者权益告知——需告知用户其法定权利",
        severity=Severity.SOFT_BLOCK,
        fix_hint="添加消费者权益告知内容" if not found else "",
        provenance=Provenance(
            law="《中华人民共和国消费者权益保护法》", article="第8条",
            article_text="消费者享有知悉其购买、使用的商品或者接受的服务的真实情况的权利",
            penalty="责令改正", last_verified="2026-06-18",
        ),
    )


def _check_third_party_disclosure(project) -> CheckResult:
    indicators = ["第三方", "第三方共享", "第三方SDK", "third party", "共享", "转让", "披露"]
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
        rule_id="third_party_disclosure",
        passed=found,
        detail="第三方共享披露存在" if found else "未发现第三方SDK/数据共享披露——需告知用户数据与哪些第三方共享",
        severity=Severity.HARD_BLOCK,
        fix_hint="在隐私政策中明确列出第三方SDK及其收集的数据类型" if not found else "",
        provenance=Provenance(
            law="《个人信息保护法》", article="第23条",
            article_text="个人信息处理者向其他个人信息处理者提供其处理的个人信息的，应当向个人告知接收方的名称或者姓名、联系方式、处理目的、处理方式和个人信息的种类",
            penalty="责令改正，处一百万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_user_data_rights(project) -> CheckResult:
    indicators = ["删除数据", "注销账号", "导出数据", "数据可携带", "撤回同意", "删除账户"]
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
        rule_id="user_data_rights",
        passed=found,
        detail="用户数据权利告知存在" if found else "未发现用户数据权利告知——需告知用户有权删除/导出/撤回同意",
        severity=Severity.HARD_BLOCK,
        fix_hint="在隐私政策中添加用户数据权利的说明（删除/导出/撤回同意/注销）" if not found else "",
        provenance=Provenance(
            law="《个人信息保护法》", article="第47条",
            article_text="个人有权要求个人信息处理者删除其个人信息；个人信息处理者应当提供便捷的撤回同意的方式",
            penalty="责令改正，处一百万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="refund_policy", name="退款政策", law="consumer_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_refund_policy,
        description="检查是否提供退款/退费政策",
        fix_hint="添加退款政策页面", tags=["consumer", "commerce"]))
    registry.register(Rule(id="consumer_rights", name="消费者权益告知", law="consumer_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_consumer_rights,
        description="检查是否告知消费者法定权利",
        fix_hint="添加消费者权益告知", tags=["consumer", "rights"]))
    registry.register(Rule(id="third_party_disclosure", name="第三方共享披露", law="consumer_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_third_party_disclosure,
        description="检查是否披露第三方SDK及数据共享",
        fix_hint="在隐私政策中列出第三方SDK", tags=["consumer", "privacy"]))
    registry.register(Rule(id="user_data_rights", name="用户数据权利", law="consumer_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_user_data_rights,
        description="检查是否告知用户数据权利（删除/导出/撤回同意）",
        fix_hint="在隐私政策中添加用户数据权利说明", tags=["consumer", "privacy"]))
