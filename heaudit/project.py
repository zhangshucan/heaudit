import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os, yaml
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ProjectConfig:
    name: str
    type: str
    category: str = ""
    root: str = ""
    screenshots: str = ""
    rules: dict = field(default_factory=dict)
    enabled_rules: list = field(default_factory=list)
    enabled_laws: list = field(default_factory=list)
    trust: dict = field(default_factory=dict)


_BASE_LAWS = ["cybersecurity_law", "data_security_law", "internet_info_service_law", "content_ecology_law"]
_AI_LAWS = ["ai_law", "deep_synthesis_law"]

_CATEGORY_LAW_DEFAULTS = {
    "ai-mental-health": ["pip_law", "ad_law", "wechat_rules", "minor_protection_law"] + _AI_LAWS + _BASE_LAWS + ["vision"],
    "ai-career": ["pip_law", "ad_law", "wechat_rules", "minor_protection_law"] + _AI_LAWS + _BASE_LAWS + ["vision"],
    "finance": ["pip_law", "ad_law", "wechat_rules", "tax_law", "consumer_law"] + _BASE_LAWS + ["vision"],
    "local-life": ["pip_law", "ad_law", "wechat_rules", "consumer_law"] + _BASE_LAWS + ["vision"],
    "seo-tool": ["pip_law", "ad_law", "wechat_rules"] + _BASE_LAWS + ["vision"],
    "tool": ["pip_law", "wechat_rules"] + _BASE_LAWS + ["vision"],
    "ai-health-elderly": ["pip_law", "ad_law", "wechat_rules", "elderly_law", "minor_protection_law"] + _AI_LAWS + _BASE_LAWS + ["vision"],
}


class ProjectParser:
    def __init__(self, root_path: str):
        self.root = os.path.abspath(root_path)
        self.config_path = os.path.join(self.root, ".compliance.yml")

    def parse(self) -> ProjectConfig:
        if not os.path.isfile(self.config_path):
            raise FileNotFoundError(
                f".compliance.yml 未找到于 {self.root}\n"
                "请运行 heaudit init 初始化项目合规配置。"
            )
        with open(self.config_path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        p = raw.get("project", {})
        screenshots = p.get("screenshots", "")
        if screenshots:
            screenshots = os.path.join(self.root, screenshots.rstrip("/\\"))
        cfg = ProjectConfig(
            name=p.get("name", os.path.basename(self.root)),
            type=p.get("type", "wechat-miniapp"),
            category=p.get("category", ""),
            root=self.root,
            screenshots=screenshots,
            rules=raw.get("rules", {}),
            trust=raw.get("trust", {}),
        )
        cfg.enabled_laws = _CATEGORY_LAW_DEFAULTS.get(
            cfg.category, ["pip_law", "ad_law", "wechat_rules"]
        )
        return cfg
