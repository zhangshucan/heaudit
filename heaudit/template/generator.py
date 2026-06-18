import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from datetime import date
from heaudit.project import ProjectParser


_TEMPLATE_DIR = os.path.join(os.path.dirname(__file__))


def generate_template(template_type: str, project_path: str, **overrides) -> str:
    """生成合规模板，返回写入的文件路径"""
    project_name = _detect_project_name(project_path)
    today = date.today().isoformat()
    replacements = {
        "{{GENERATED_AT}}": today,
        "{{UPDATE_DATE}}": today,
        "{{PROJECT_NAME}}": project_name,
        "{{CONTACT_EMAIL}}": overrides.get("contact_email", "privacy@example.com"),
        "{{OPERATOR_NAME}}": overrides.get("operator_name", "运营主体名称"),
    }

    templates = {
        "privacy": ("pages/privacy/privacy.vue", "privacy.vue"),
        "sitemap": ("sitemap.json", "sitemap.json"),
        "ai-label": ("AI生成标识.txt", "ai_label.txt"),
        "disclaimer": ("免责声明.txt", "disclaimer.txt"),
    }

    if template_type not in templates:
        raise ValueError(f"未知模板类型: {template_type}。可用: {list(templates.keys())}")

    output_name, template_file = templates[template_type]
    template_path = os.path.join(_TEMPLATE_DIR, template_file)

    if not os.path.isfile(template_path):
        raise FileNotFoundError(f"模板文件缺失: {template_path}")

    with open(template_path, "r", encoding="utf-8") as f:
        content = f.read()

    for placeholder, value in replacements.items():
        content = content.replace(placeholder, value)

    output_path = os.path.join(project_path, output_name)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)

    return output_path


def auto_fix(project_path: str) -> list:
    """自动修复：扫描→为可修复项生成模板→报告结果"""
    from heaudit.scanner import Scanner
    scanner = Scanner()
    results = scanner.scan(project_path)

    fix_map = {
        "privacy_policy": "privacy",
        "sitemap_exists": "sitemap",
        "ai_label": "ai-label",
        "medical_disclaimer": "disclaimer",
        "privacy_agreement": "privacy",
    }

    fixed = []
    for r in results:
        if not r.passed and r.rule_id in fix_map:
            try:
                tmpl = fix_map[r.rule_id]
                out = generate_template(tmpl, project_path)
                fixed.append({"rule_id": r.rule_id, "template": tmpl, "output": out})
            except Exception as e:
                fixed.append({"rule_id": r.rule_id, "error": str(e)})

    return {"total_results": len(results), "fixed": fixed, "auto_fixable": len(fixed)}


def list_templates() -> list:
    return [
        {"type": "privacy", "description": "隐私政策页面 (PIPL第17条)", "output": "pages/privacy/privacy.vue"},
        {"type": "sitemap", "description": "sitemap.json (微信搜索接入)", "output": "sitemap.json"},
        {"type": "ai-label", "description": "AI生成内容标识 (暂行办法第12条)", "output": "AI生成标识.txt"},
        {"type": "disclaimer", "description": "通用免责声明", "output": "免责声明.txt"},
    ]


def _detect_project_name(project_path: str) -> str:
    try:
        parser = ProjectParser(project_path)
        config = parser.parse()
        return config.name
    except Exception:
        return os.path.basename(os.path.abspath(project_path))
