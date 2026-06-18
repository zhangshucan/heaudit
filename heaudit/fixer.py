import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import re
import shutil
import time
from datetime import date, datetime, timedelta
from heaudit.project import ProjectParser


class Fixer:
    """自动修复引擎 — 扫描源文件并原地修复合规问题"""

    def __init__(self, project_path: str, registry):
        self.project = ProjectParser(project_path).parse()
        self.registry = registry
        self.fixed: list[dict] = []
        self.errors: list[dict] = []
        self._backup_dir = os.path.join(project_path, ".heaudit-backups")
        self._backup_ttl_days = 7

    def _cleanup_backups(self):
        """清理超过 TTL 的备份文件。"""
        if not os.path.isdir(self._backup_dir):
            return
        cutoff = time.time() - self._backup_ttl_days * 86400
        removed = 0
        for root, dirs, files in os.walk(self._backup_dir, topdown=False):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    if os.path.getmtime(fpath) < cutoff:
                        os.remove(fpath)
                        removed += 1
                except OSError:
                    pass
            if not os.listdir(root) and root != self._backup_dir:
                try:
                    os.rmdir(root)
                except OSError:
                    pass
        if removed > 0:
            self._record(self.project.root, "backup_cleanup", f"清理{removed}个过期备份(>{self._backup_ttl_days}天)")

    def fix_all(self) -> dict:
        self._cleanup_backups()
        rules = self.registry.filter_enabled(self.project.enabled_laws)
        fix_map = {
            "no_extreme_words": self._fix_extreme_words,
            "no_induce_share": self._fix_induce_share,
            "ai_label": self._fix_ai_label,
            "medical_disclaimer": self._fix_medical_disclaimer,
            "privacy_policy": self._fix_privacy_policy,
            "privacy_agreement": self._fix_privacy_policy,
            "sitemap_exists": self._fix_sitemap,
        }
        rule_ids = {r.id for r in rules}
        for rid, fix_fn in fix_map.items():
            if rid in rule_ids:
                try:
                    fix_fn()
                except Exception as e:
                    self.errors.append({"rule_id": rid, "error": str(e)})
        return {
            "total_rules": len(rules),
            "auto_fixable": len([r for r in rules if r.id in fix_map]),
            "fixed": self.fixed,
            "errors": self.errors,
        }

    def _scan_files(self, extensions):
        for root, dirs, files in os.walk(self.project.root):
            dirs[:] = [d for d in dirs if d not in (
                "node_modules", ".git", "__pycache__", "dist", ".heaudit-backups"
            )]
            for fname in files:
                if fname.endswith(extensions):
                    yield os.path.join(root, fname)

    def _backup(self, path):
        rel = os.path.relpath(path, self.project.root)
        dest = os.path.join(self._backup_dir, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(path, dest)

    def _read(self, path):
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()

    def _write(self, path, content):
        self._backup(path)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)

    def _record(self, filepath, rule_id, detail):
        rel = os.path.relpath(filepath, self.project.root)
        self.fixed.append({"file": rel, "rule_id": rule_id, "detail": detail})

    # ── 具体修复函数 ──

    _EXTREME_WORDS_MAP: dict = None

    @classmethod
    def _load_extreme_words(cls) -> dict:
        if cls._EXTREME_WORDS_MAP is not None:
            return cls._EXTREME_WORDS_MAP
        import json
        data_path = os.path.join(os.path.dirname(__file__), "data", "extreme_words.json")
        with open(data_path, "r", encoding="utf-8") as f:
            cls._EXTREME_WORDS_MAP = json.load(f)
        return cls._EXTREME_WORDS_MAP

    def _fix_extreme_words(self):
        word_map = self._load_extreme_words()
        count = 0
        for path in self._scan_files((".vue", ".wxml", ".html", ".md", ".js", ".ts")):
            content = self._read(path)
            modified = content
            for word, replacement in word_map.items():
                n = modified.count(word)
                if n > 0:
                    modified = modified.replace(word, replacement)
                    count += n
            if modified != content:
                self._write(path, modified)
        if count > 0:
            self._record(self.project.root, "no_extreme_words", f"替换{count}处极限词")

    _SHARE_BTN = re.compile(
        r'<button\s[^>]*open-type\s*=\s*["\']share["\'][^>]*>.*?</button>',
        re.DOTALL,
    )

    def _fix_induce_share(self):
        count = 0
        for path in self._scan_files((".vue", ".wxml", ".html")):
            content = self._read(path)
            modified, n = self._SHARE_BTN.subn("", content)
            if n > 0:
                self._write(path, modified)
                count += n
        if count > 0:
            self._record(self.project.root, "no_induce_share", f"移除{count}处诱导分享按钮")

    _AI_LABEL = "【AI生成】"

    def _fix_ai_label(self):
        count = 0
        for path in self._scan_files((".vue", ".wxml", ".html", ".md")):
            content = self._read(path)
            if self._AI_LABEL not in content:
                modified = f"<!-- {self._AI_LABEL} -->\n{content}"
                self._write(path, modified)
                count += 1
        if count > 0:
            self._record(self.project.root, "ai_label", f"为{count}个文件添加AI生成标识")

    _MEDICAL_DISCLAIMER = (
        "\n<!-- 医疗免责声明 → 本内容不构成医疗建议，如有健康问题请咨询专业医生 -->\n"
    )

    def _fix_medical_disclaimer(self):
        disclaimer_short = "本内容不构成医疗建议"
        count = 0
        for path in self._scan_files((".vue", ".wxml", ".html", ".md")):
            content = self._read(path)
            if disclaimer_short not in content:
                modified = content + self._MEDICAL_DISCLAIMER
                self._write(path, modified)
                count += 1
        if count > 0:
            self._record(self.project.root, "medical_disclaimer", f"为{count}个文件添加医疗免责声明")

    def _fix_privacy_policy(self):
        from heaudit.template.generator import generate_template
        privacy_path = os.path.join(self.project.root, "pages", "privacy", "privacy.vue")
        if os.path.isfile(privacy_path):
            return
        try:
            out = generate_template("privacy", self.project.root)
            self._record(out, "privacy_policy", f"生成隐私政策: {out}")
        except Exception as e:
            self.errors.append({"rule_id": "privacy_policy", "error": str(e)})

    def _fix_sitemap(self):
        sitemap_path = os.path.join(self.project.root, "sitemap.json")
        if os.path.isfile(sitemap_path):
            return
        from heaudit.template.generator import generate_template
        try:
            out = generate_template("sitemap", self.project.root)
            self._record(out, "sitemap_exists", f"生成sitemap: {out}")
        except Exception as e:
            self.errors.append({"rule_id": "sitemap_exists", "error": str(e)})


def auto_fix(project_path: str) -> dict:
    """入口：自动修复 — 扫描+修复+报告"""
    from heaudit.registry import RuleRegistry
    from heaudit import checks as builtin_checks
    registry = RuleRegistry()
    builtin_checks.register_builtin_rules(registry)
    fixer = Fixer(project_path, registry)
    return fixer.fix_all()
