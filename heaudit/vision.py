import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import json
import base64
from typing import Optional


def _load_api_key() -> str:
    """从 DPAPI vault 加载智谱 API key，禁止明文出现在代码/日志中"""
    vault_path = os.path.expanduser("~/.secrets/secrets.json.enc")
    if not os.path.exists(vault_path):
        raise FileNotFoundError(
            "未找到密钥库。请先配置智谱 API key:\n"
            "  1. 注册 https://open.bigmodel.cn\n"
            "  2. python shared-skills-tools/store_secret.py ZHIPU_API_KEY"
        )

    tools_dir = os.environ.get(
        "SHARED_TOOLS_DIR",
        os.path.join(os.path.dirname(__file__), "..", "..", "shared-skills-tools"),
    )
    decrypt_script = os.path.join(tools_dir, "decrypt_secrets.py")
    store_script = os.path.join(tools_dir, "store_secret.py")

    if not os.path.isfile(decrypt_script):
        alt = os.path.join("D:", "shared-skills-tools", "decrypt_secrets.py")
        if os.path.isfile(alt):
            decrypt_script = alt
        else:
            raise FileNotFoundError(
                f"未找到解密脚本: {decrypt_script}\n"
                "设置环境变量 SHARED_TOOLS_DIR 指向共享工具目录"
            )

    import subprocess
    result = subprocess.run(
        ["python", decrypt_script, "ZHIPU_API_KEY"],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode != 0:
        raise RuntimeError(f"密钥解密失败: {result.stderr}")
    key = result.stdout.strip()
    if not key:
        raise RuntimeError("ZHIPU_API_KEY 为空")
    return key


def analyze_screenshot(image_path: str, check_prompt: str,
                       api_key: str = None, model: str = "glm-4v") -> dict:
    """调用 GLM-4V 分析小程序截图

    Args:
        image_path: 截图文件路径
        check_prompt: 合规检查提示词
        api_key: 智谱 API key（不传则从 vault 加载）
        model: 模型名（glm-4v / glm-4v-plus）

    Returns:
        {"passed": bool, "detail": str, "findings": [str]}
    """
    if api_key is None:
        api_key = _load_api_key()

    with open(image_path, "rb") as f:
        image_b64 = base64.b64encode(f.read()).decode("ascii")

    ext = os.path.splitext(image_path)[1].lower()
    mime_map = {".jpg": "image/jpeg", ".jpeg": "image/jpeg",
                ".png": "image/png", ".webp": "image/webp"}
    mime = mime_map.get(ext, "image/png")

    body = {
        "model": model,
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": check_prompt},
                {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{image_b64}"}},
            ],
        }],
        "temperature": 0.1,
        "max_tokens": 1024,
    }

    import urllib.request
    req = urllib.request.Request(
        "https://open.bigmodel.cn/api/paas/v4/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        error_body = e.read().decode("utf-8", errors="replace")
        return {"passed": False, "detail": f"GLM-4V API错误({e.code}): {error_body[:200]}", "findings": []}
    except Exception as e:
        return {"passed": False, "detail": f"视觉分析网络错误: {e}", "findings": []}

    content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
    if not content:
        return {"passed": False, "detail": "GLM-4V返回空结果", "findings": []}

    return _parse_glm_response(content)


_VISUAL_CHECK_PROMPTS = {
    "privacy_policy_visible": (
        "你是微信小程序合规审查员。请检查这张小程序截图：\n"
        "1. 页面上是否有「隐私政策」「用户协议」「隐私保护」等字样或链接？\n"
        "2. 如果有，是否在明显位置（非页面底部、非极小字号）？\n"
        "3. 是否有「同意」「已阅读」等交互按钮？\n\n"
        "请严格按以下JSON格式回答（不要输出其他内容）：\n"
        '{"passed": true/false, "detail": "一句话说明", '
        '"findings": ["发现1", "发现2"]}'
    ),
    "ad_label_visible": (
        "你是微信小程序合规审查员。请检查这张小程序截图：\n"
        "1. 页面内容是否包含商业推广、广告或商品销售？\n"
        "2. 如果有推广内容，页面上是否有「广告」二字标识？\n"
        "3. 广告标识是否清晰可见（非透明、非极小字号、非与背景同色）？\n\n"
        "请严格按以下JSON格式回答：\n"
        '{"passed": true/false, "detail": "一句话说明", '
        '"findings": ["发现1", "发现2"]}'
    ),
    "ai_content_label": (
        "你是微信小程序合规审查员。请检查这张小程序截图：\n"
        "1. 页面内容是否由AI生成（如AI绘制的图片、AI撰写的文字）？\n"
        "2. 如果有AI生成内容，页面上是否有「AI生成」「由AI创作」等标识？\n"
        "3. 标识是否在内容附近而非隐藏在页面底部？\n\n"
        "请严格按以下JSON格式回答：\n"
        '{"passed": true/false, "detail": "一句话说明", '
        '"findings": ["发现1", "发现2"]}'
    ),
    "induce_share_ui": (
        "你是微信小程序合规审查员。请检查这张小程序截图：\n"
        "1. 页面上有没有「分享给好友」「转发到群」「分享后获得」等诱导分享元素？\n"
        "2. 有没有按钮将「分享」与「获得奖励/解锁内容」绑定？\n"
        "3. 正常的分享按钮不算违规，但诱导分享（分享后得奖励）算违规。\n\n"
        "请严格按以下JSON格式回答：\n"
        '{"passed": true/false, "detail": "一句话说明", '
        '"findings": ["发现1", "发现2"]}'
    ),
    "elderly_ui_compliance": (
        "你是微信小程序合规审查员。请检查这张小程序截图：\n"
        "1. 页面是否面向老年人用户？\n"
        "2. 如果有面向老年人的内容，字体大小是否≥14sp？\n"
        "3. 按钮触摸区域是否≥44x44pt？\n"
        "4. 色彩对比度是否满足WCAG AA标准（至少4.5:1）？\n"
        "5. 是否有针对老年人的虚假产品标签（如'中老年专用'暗示特效）？\n\n"
        "请严格按以下JSON格式回答：\n"
        '{"passed": true/false, "detail": "一句话说明", '
        '"findings": ["发现1", "发现2"]}'
    ),
}


def _parse_glm_response(content: str) -> dict:
    """解析 GLM-4V 返回的JSON"""
    try:
        content = content.strip()
        if content.startswith("```"):
            content = content.split("\n", 1)[1]
            if content.endswith("```"):
                content = content[:-3]
        result = json.loads(content)
        return {
            "passed": result.get("passed", False),
            "detail": result.get("detail", ""),
            "findings": result.get("findings", []),
        }
    except json.JSONDecodeError:
        return {
            "passed": False,
            "detail": f"GLM-4V返回格式异常: {content[:200]}",
            "findings": [],
        }


def batch_analyze(screenshot_dir: str, api_key: str = None,
                  model: str = "glm-4v") -> list[dict]:
    """批量分析目录中所有截图"""
    results = []
    exts = {".png", ".jpg", ".jpeg", ".webp"}
    for fname in sorted(os.listdir(screenshot_dir)):
        path = os.path.join(screenshot_dir, fname)
        ext = os.path.splitext(fname)[1].lower()
        if ext not in exts or not os.path.isfile(path):
            continue
        for check_id, prompt in _VISUAL_CHECK_PROMPTS.items():
            result = analyze_screenshot(path, prompt, api_key=api_key, model=model)
            result["check_id"] = check_id
            result["screenshot"] = fname
            results.append(result)
    return results
