import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os, re, json, hashlib
from datetime import date, datetime
from heaudit.registry import RuleRegistry
from heaudit.models import Provenance


class RegulationWatcher:
    """法规变更监控器 — 监控法规变更并标记受影响规则"""

    def __init__(self, cache_dir: str = None):
        self.cache_dir = cache_dir or os.path.join(os.path.expanduser("~"), ".heaudit", "regulation_cache")
        os.makedirs(self.cache_dir, exist_ok=True)
        self.sources = {}
        self.changes = []

    def register_source(self, name: str, url: str, selector: str = ""):
        self.sources[name] = {"url": url, "selector": selector, "last_check": None}

    def check_updates(self) -> list:
        """检查所有已注册法规源是否有更新"""
        result = []
        for name, source in self.sources.items():
            cache_path = os.path.join(self.cache_dir, f"{name}.cache")
            current_hash = self._fetch_and_hash(source["url"])
            if current_hash is None:
                continue
            old_hash = None
            if os.path.isfile(cache_path):
                with open(cache_path, "r") as f:
                    data = json.load(f)
                    old_hash = data.get("hash")
            if old_hash and old_hash != current_hash:
                result.append({"source": name, "url": source["url"], "changed": True, "old_hash": old_hash,
                               "new_hash": current_hash})
            self._save_cache(cache_path, current_hash)
            source["last_check"] = date.today().isoformat()
        self.changes = result
        return result

    def _fetch_and_hash(self, url: str) -> str:
        try:
            from urllib.request import urlopen, Request
            req = Request(url, headers={"User-Agent": "heaudit/0.1.0"})
            with urlopen(req, timeout=10) as resp:
                content = resp.read()
            return hashlib.sha256(content).hexdigest()
        except Exception:
            return None

    def _save_cache(self, path: str, content_hash: str):
        with open(path, "w") as f:
            json.dump({"hash": content_hash, "checked_at": datetime.now().isoformat()}, f)

    def affected_rules(self, registry: RuleRegistry = None) -> list:
        """根据变更的法规源找出受影响的规则"""
        if not self.changes or registry is None:
            return []
        affected = []
        law_map = {}
        for rule in registry.list_all():
            if rule.provenance:
                law_name = rule.provenance.law
                if law_name not in law_map:
                    law_map[law_name] = []
                law_map[law_name].append(rule.id)
        for change in self.changes:
            src = change["source"]
            if src in law_map:
                affected.extend(law_map[src])
        return list(set(affected))
