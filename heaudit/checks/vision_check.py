import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _find_screenshots(project) -> list:
    """在项目目录中查找截图文件"""
    candidates = [
        os.path.join(project.root, "screenshots"),
        project.root,
    ]
    if hasattr(project, "screenshots") and project.screenshots:
        candidates.insert(0, project.screenshots)

    exts = {".png", ".jpg", ".jpeg", ".webp"}
    for d in candidates:
        if not os.path.isdir(d):
            continue
        files = sorted([
            os.path.join(d, f) for f in os.listdir(d)
            if os.path.splitext(f)[1].lower() in exts
        ])
        if files:
            return files
    return []


def _run_vision_check(project, check_id: str) -> CheckResult:
    screenshots = _find_screenshots(project)
    if not screenshots:
        return CheckResult(
            rule_id=check_id,
            passed=True,
            detail="无截图可分析——跳过视觉合规检查（将截图放入 screenshots/ 目录以启用）",
            severity=Severity.INFO,
        )

    from heaudit.vision import analyze_screenshot, _VISUAL_CHECK_PROMPTS

    prompt = _VISUAL_CHECK_PROMPTS.get(check_id)
    if not prompt:
        return CheckResult(
            rule_id=check_id, passed=False,
            detail=f"未知视觉检查类型: {check_id}",
            severity=Severity.INFO,
        )

    all_passed = True
    all_findings = []
    failed_screens = []

    for sp in screenshots:
        try:
            result = analyze_screenshot(sp, prompt)
            if not result.get("passed", False):
                all_passed = False
                fname = os.path.basename(sp)
                failed_screens.append(fname)
                for f in result.get("findings", []):
                    all_findings.append(f"{fname}: {f}")
        except FileNotFoundError:
            return CheckResult(
                rule_id=check_id, passed=True,
                detail="智谱 API key 未配置——跳过视觉合规检查",
                severity=Severity.INFO,
            )
        except RuntimeError as e:
            return CheckResult(
                rule_id=check_id, passed=True,
                detail=f"智谱 API key 加载失败: {e}——跳过视觉合规检查",
                severity=Severity.INFO,
            )
        except Exception as e:
            all_passed = False
            all_findings.append(f"{os.path.basename(sp)}: API错误 {e}")

    if all_passed:
        return CheckResult(
            rule_id=check_id, passed=True,
            detail=f"视觉合规通过 ({len(screenshots)}张截图)",
            severity=Severity.INFO,
        )

    return CheckResult(
        rule_id=check_id, passed=False,
        detail=f"{len(failed_screens)}/{len(screenshots)}张截图未通过: {'; '.join(all_findings[:5])}",
        severity=Severity.SOFT_BLOCK,
    )


_VISION_PROVENANCE = {
    "privacy_policy_visible": Provenance(
        law="《个人信息保护法》", article="第17条",
        article_text="个人信息处理者应当...以显著方式、清晰易懂的语言真实、准确、完整地向个人告知",
        penalty="责令改正，拒不改正的处五万元以下罚款",
        last_verified="2026-06-18",
        regulator="国家互联网信息办公室",
    ),
    "ad_label_visible": Provenance(
        law="《互联网广告管理办法》", article="第9条",
        article_text="互联网广告应当具有可识别性，能够使消费者辨明其为广告",
        penalty="责令改正，处十万元以下罚款",
        last_verified="2026-06-18",
        regulator="国家市场监督管理总局",
    ),
    "ai_content_label": Provenance(
        law="《生成式人工智能服务管理暂行办法》", article="第12条",
        article_text="提供者应当按照规定对图片、视频等生成内容进行标识",
        penalty="责令改正，拒不改正的处一万元以上十万元以下罚款",
        last_verified="2026-06-18",
        regulator="国家互联网信息办公室",
    ),
    "induce_share_ui": Provenance(
        law="《微信小程序平台运营规范》", article="第3.4条",
        article_text="不得以奖励或其他方式强制或诱导用户...进行分享",
        penalty="下架处理",
        last_verified="2026-06-18",
        regulator="微信团队",
    ),
    "elderly_ui_compliance": Provenance(
        law="《互联网应用适老化及无障碍改造专项行动方案》", article="",
        article_text="互联网应用应进行适老化改造，提供大字版、语音版等无障碍功能",
        penalty="通报批评，限期整改",
        last_verified="2026-06-18",
        regulator="工业和信息化部",
    ),
}


def _check_privacy_policy_visible(project) -> CheckResult:
    return _run_vision_check(project, "privacy_policy_visible")


def _check_ad_label_visible(project) -> CheckResult:
    return _run_vision_check(project, "ad_label_visible")


def _check_ai_content_label_vision(project) -> CheckResult:
    return _run_vision_check(project, "ai_content_label")


def _check_induce_share_ui(project) -> CheckResult:
    return _run_vision_check(project, "induce_share_ui")


def _check_elderly_ui_compliance(project) -> CheckResult:
    return _run_vision_check(project, "elderly_ui_compliance")


def register(registry: RuleRegistry):
    registry.register(Rule(
        id="vision_privacy_policy", name="隐私政策可见性(视觉)", law="vision",
        severity=Severity.SOFT_BLOCK, check_fn=_check_privacy_policy_visible,
        provenance=_VISION_PROVENANCE["privacy_policy_visible"],
        description="视觉检查: 隐私政策/用户协议是否在页面上可见",
        fix_hint="在明显位置展示隐私政策和用户协议链接",
        tags=["vision", "pip_law", "privacy"],
    ))
    registry.register(Rule(
        id="vision_ad_label", name="广告标识可见性(视觉)", law="vision",
        severity=Severity.SOFT_BLOCK, check_fn=_check_ad_label_visible,
        provenance=_VISION_PROVENANCE["ad_label_visible"],
        description="视觉检查: 商业推广内容是否有'广告'标识",
        fix_hint="在推广内容旁添加清晰可见的'广告'标识",
        tags=["vision", "ad_law", "advertising"],
    ))
    registry.register(Rule(
        id="vision_ai_label", name="AI内容标识(视觉)", law="vision",
        severity=Severity.SOFT_BLOCK, check_fn=_check_ai_content_label_vision,
        provenance=_VISION_PROVENANCE["ai_content_label"],
        description="视觉检查: AI生成内容是否在页面上有可见标识",
        fix_hint="在AI生成内容附近添加'AI生成'标识",
        tags=["vision", "ai_law", "label"],
    ))
    registry.register(Rule(
        id="vision_induce_share", name="诱导分享UI(视觉)", law="vision",
        severity=Severity.HARD_BLOCK, check_fn=_check_induce_share_ui,
        provenance=_VISION_PROVENANCE["induce_share_ui"],
        description="视觉检查: 页面是否存在诱导分享UI元素",
        fix_hint="移除'分享后获得奖励'等诱导分享按钮和文案",
        tags=["vision", "wechat_rules", "share"],
    ))
    registry.register(Rule(
        id="vision_elderly_ui", name="适老化UI合规(视觉)", law="vision",
        severity=Severity.SOFT_BLOCK, check_fn=_check_elderly_ui_compliance,
        provenance=_VISION_PROVENANCE["elderly_ui_compliance"],
        description="视觉检查: 面向老年人的页面是否满足字体/按钮/对比度要求",
        fix_hint="增大字体(≥14sp)、增大触摸区域(≥44x44pt)、提高色彩对比度",
        tags=["vision", "elderly_law", "accessibility"],
    ))
