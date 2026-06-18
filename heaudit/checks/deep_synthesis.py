import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from heaudit.models import Rule, Severity, Provenance, CheckResult
from heaudit.registry import RuleRegistry


def _check_deep_synthesis_watermark(project) -> CheckResult:
    indicators = ["深度合成", "AI生成标识", "水印", "合成标识", "deep synthesis", "deepfake",
                  "AI合成", "虚拟形象", "数字人", "AIGC标识", "生成标识", "合成水印"]
    ai_media_indicators = ["音频生成", "语音合成", "AI配音", "视频生成", "AI换脸", "AI生成视频",
                           "ai_audio", "ai_video", "speech synthesis", "tts", "voice clone"]
    has_synthesis_mark = False
    has_ai_media = False
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if not has_synthesis_mark and any(kw in content for kw in indicators):
                        has_synthesis_mark = True
                    if not has_ai_media and any(kw in content for kw in ai_media_indicators):
                        has_ai_media = True
                except Exception:
                    continue
    if not has_ai_media:
        passed = True
        detail = "未检测到AI生成音视频功能"
    else:
        passed = has_synthesis_mark
        detail = "已包含深度合成标识/水印机制" if has_synthesis_mark else "检测到AI生成音视频功能但缺少深度合成标识"
    return CheckResult(
        rule_id="deep_synthesis_watermark",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if (has_ai_media and not has_synthesis_mark) else Severity.INFO,
        fix_hint="对AI生成的音视频内容添加显著标识（如水印、语音提示、画面标记），确保用户可辨别为合成内容" if not passed else "",
        provenance=Provenance(
            law="《互联网信息服务深度合成管理规定》", article="第16条",
            article_text="深度合成服务提供者提供深度合成服务，应当在生成或者编辑的信息内容的合理位置、区域进行显著标识，向公众提示深度合成情况",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_deep_synthesis_filing(project) -> CheckResult:
    indicators = ["深度合成备案", "深度合成登记", "深度合成算法备案", "合成服务备案",
                  "deep_synthesis_filing"]
    has_deep_synthesis_features = False
    has_filing = False
    deep_features = ["AI生成", "深度合成", "AI合成", "智能生成", "自动生成内容",
                     "虚拟形象生成", "语音克隆", "AI换脸"]
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if not has_deep_synthesis_features and any(kw in content for kw in deep_features):
                        has_deep_synthesis_features = True
                    if not has_filing and any(kw in content for kw in indicators):
                        has_filing = True
                except Exception:
                    continue
    if not has_deep_synthesis_features:
        passed = True
        detail = "未检测到深度合成相关功能"
    else:
        passed = has_filing
        detail = "已完成深度合成服务备案声明" if has_filing else "检测到深度合成功能但缺少备案信息"
    return CheckResult(
        rule_id="deep_synthesis_filing",
        passed=passed,
        detail=detail,
        severity=Severity.HARD_BLOCK if (has_deep_synthesis_features and not has_filing) else Severity.INFO,
        fix_hint="在网信部门完成深度合成服务算法备案，并在应用中公示备案编号" if not passed else "",
        provenance=Provenance(
            law="《互联网信息服务深度合成管理规定》", article="第19条",
            article_text="具有舆论属性或者社会动员能力的深度合成服务提供者，应当按照国家有关规定开展安全评估并履行算法备案手续",
            penalty="责令改正，可以处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def _check_algorithm_transparency(project) -> CheckResult:
    indicators = ["算法推荐", "个性化推荐", "算法说明", "推荐算法", "算法透明度", "算法关闭",
                  "关闭个性化", "个性化推荐关闭", "推荐机制说明", "排序规则", "算法原理"]
    has_recommendation = False
    has_transparency = False
    recommend_indicators = ["推荐", "recommend", "猜你喜欢", "为你推荐", "热门推荐", "相关推荐",
                            "排行榜", "rank", "排序", "sort"]
    for root, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "dist")]
        for fname in files:
            if fname.endswith((".vue", ".wxml", ".html", ".md", ".json", ".py", ".js", ".ts")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    if not has_recommendation and any(kw in content for kw in recommend_indicators):
                        has_recommendation = True
                    if not has_transparency and any(kw in content for kw in indicators):
                        has_transparency = True
                except Exception:
                    continue
    if not has_recommendation:
        passed = True
        detail = "未检测到推荐/排序算法功能"
    else:
        passed = has_transparency
        detail = "已包含算法透明度说明和关闭选项" if has_transparency else "检测到推荐功能但缺少算法透明度声明和关闭选项"
    return CheckResult(
        rule_id="algorithm_transparency",
        passed=passed,
        detail=detail,
        severity=Severity.SOFT_BLOCK if (has_recommendation and not has_transparency) else Severity.INFO,
        fix_hint="提供算法推荐原理说明，并允许用户关闭个性化推荐功能" if not passed else "",
        provenance=Provenance(
            law="《关于加强互联网信息服务算法综合治理的指导意见》", article="算法透明度要求",
            article_text="算法推荐服务提供者应当以显著方式告知用户其提供算法推荐服务的情况，并以适当方式公示算法推荐服务的基本原理、目的意图和主要运行机制",
            penalty="责令改正，处一万元以上十万元以下罚款",
            last_verified="2026-06-18",
        ),
    )


def register(registry: RuleRegistry):
    registry.register(Rule(id="deep_synthesis_watermark", name="深度合成水印标识", law="deep_synthesis_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_deep_synthesis_watermark,
        description="检查AI生成的音视频内容是否添加了显著标识/水印",
        fix_hint="对AI合成音视频添加显著水印或语音提示标识", tags=["deep_synthesis", "watermark"]))
    registry.register(Rule(id="deep_synthesis_filing", name="深度合成服务备案", law="deep_synthesis_law",
        severity=Severity.HARD_BLOCK, check_fn=_check_deep_synthesis_filing,
        description="检查深度合成服务是否完成了算法备案",
        fix_hint="在网信部门完成深度合成服务算法备案并公示", tags=["deep_synthesis", "filing"]))
    registry.register(Rule(id="algorithm_transparency", name="算法透明度声明", law="deep_synthesis_law",
        severity=Severity.SOFT_BLOCK, check_fn=_check_algorithm_transparency,
        description="检查有推荐/排序功能的应用是否提供了算法原理说明和关闭选项",
        fix_hint="提供算法推荐原理说明和个性化推荐关闭选项", tags=["algorithm", "transparency"]))
