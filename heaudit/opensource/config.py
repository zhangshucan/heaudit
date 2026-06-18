import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
from pathlib import Path
from dataclasses import dataclass, field


@dataclass
class AuditConfig:
    project_type: str = "public"
    exclude_paths: list = field(default_factory=list)
    private_paths: list = field(default_factory=list)
    gitignore_required: list = field(default_factory=list)
    whitelist: dict = field(default_factory=lambda: {"ips": [], "domains": [], "emails": [], "paths": []})
    personal_patterns: dict = field(default_factory=lambda: {"usernames": [], "ips": [], "domains": [], "emails": []})


def _parse_simple_yaml(text: str) -> dict:
    """Parse a minimal YAML subset: scalars, lists, one-level nested dicts.
    No anchors, tags, multi-line strings, or complex nesting.
    Fails loudly on unsupported syntax."""
    result = {}
    current_key = None
    current_list = None
    current_nested = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            if current_list is not None and current_nested is not None:
                result[current_nested] = current_list
                current_list = None
                current_nested = None
            continue
        if line[0] not in (" ", "\t", "-"):
            if current_list is not None and current_nested is not None:
                if "." in current_nested:
                    outer, inner = current_nested.split(".", 1)
                    if outer not in result:
                        result[outer] = {}
                    result[outer][inner] = current_list
                else:
                    result[current_nested] = current_list
                current_list = None
                current_nested = None
            if ":" in line:
                key, _, val = line.partition(":")
                key = key.strip()
                val = val.strip().strip("\"'")
                if val:
                    current_nested = None
                    result[key] = _coerce(val)
                else:
                    current_key = key
                    current_list = None
                    current_nested = None
        elif line.lstrip().startswith("- "):
            if current_list is None:
                current_list = []
                current_nested = current_key
            current_list.append(_coerce(line.lstrip()[2:].strip().strip("\"'")))
        elif ":" in line and current_key:
            if current_list is not None and current_nested is not None:
                if "." in current_nested:
                    outer, inner = current_nested.split(".", 1)
                    if outer not in result:
                        result[outer] = {}
                    result[outer][inner] = current_list
                else:
                    result[current_nested] = current_list
                current_list = None
                current_nested = None
            nested_key, _, nested_val = line.partition(":")
            nested_key = nested_key.strip()
            nested_val = nested_val.strip().strip("\"'")
            if nested_val:
                if current_key not in result:
                    result[current_key] = {}
                result[current_key][nested_key] = _coerce(nested_val)
            else:
                nested_list = []
                current_list = nested_list
                current_nested = f"{current_key}.{nested_key}"
    if current_list is not None and current_nested is not None:
        if "." in current_nested:
            outer, inner = current_nested.split(".", 1)
            if outer not in result:
                result[outer] = {}
            result[outer][inner] = current_list
        else:
            result[current_nested] = current_list
    return result


def _coerce(val: str):
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.isdigit():
        return int(val)
    return val


def load_project_config(project_root: Path) -> dict:
    config_path = project_root / ".opensource-audit.yml"
    if not config_path.is_file():
        return {}
    with open(config_path, "r", encoding="utf-8") as f:
        return _parse_simple_yaml(f.read())


def load_personal_patterns() -> dict:
    config_path = Path.home() / ".opensource-audit" / "patterns.yml"
    if not config_path.is_file():
        return {}
    with open(config_path, "r", encoding="utf-8") as f:
        return _parse_simple_yaml(f.read())


def merge_configs(project_config: dict, personal_patterns: dict) -> AuditConfig:
    whitelist = {
        "ips": project_config.get("whitelist", {}).get("ips", []) or [],
        "domains": project_config.get("whitelist", {}).get("domains", []) or [],
        "emails": project_config.get("whitelist", {}).get("emails", []) or [],
        "paths": project_config.get("whitelist", {}).get("paths", []) or [],
    }
    return AuditConfig(
        project_type=project_config.get("project_type", "public"),
        exclude_paths=project_config.get("exclude_paths", []) or [],
        private_paths=project_config.get("private_paths", []) or [],
        gitignore_required=project_config.get("gitignore_required", []) or [],
        whitelist=whitelist,
        personal_patterns={
            "usernames": personal_patterns.get("usernames", []) or [],
            "ips": personal_patterns.get("ips", []) or [],
            "domains": personal_patterns.get("domains", []) or [],
            "emails": personal_patterns.get("emails", []) or [],
        },
    )


def load_config(project_root: Path = None) -> AuditConfig:
    if project_root is None:
        project_root = Path.cwd()
    project_config = load_project_config(project_root)
    personal_patterns = load_personal_patterns()
    return merge_configs(project_config, personal_patterns)
