import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import tempfile
import pytest
from heaudit.fixer import Fixer
from heaudit.registry import RuleRegistry
from heaudit.project import ProjectParser


@pytest.fixture
def registry():
    from heaudit import checks as builtin_checks
    r = RuleRegistry()
    builtin_checks.register_builtin_rules(r)
    return r


@pytest.fixture
def project_dir():
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "pages"), exist_ok=True)
    # Write .compliance.yml
    with open(os.path.join(d, ".compliance.yml"), "w", encoding="utf-8") as f:
        f.write("project:\n  name: test-fix\n  category: local-life\n")
    yield d
    import shutil
    shutil.rmtree(d, ignore_errors=True)


class TestFixer:
    def test_fix_extreme_words(self, project_dir, registry):
        page = os.path.join(project_dir, "pages", "index.vue")
        with open(page, "w", encoding="utf-8") as f:
            f.write("<template>最好的产品，绝对第一选择</template>")
        fixer = Fixer(project_dir, registry)
        fixer._fix_extreme_words()
        with open(page, "r", encoding="utf-8") as f:
            content = f.read()
        assert "最好" not in content
        assert "绝对" not in content
        assert "第一" not in content
        assert len(fixer.fixed) >= 1

    def test_fix_induce_share(self, project_dir, registry):
        page = os.path.join(project_dir, "pages", "index.vue")
        with open(page, "w", encoding="utf-8") as f:
            f.write('<template><button open-type="share">分享给好友</button></template>')
        fixer = Fixer(project_dir, registry)
        fixer._fix_induce_share()
        with open(page, "r", encoding="utf-8") as f:
            content = f.read()
        assert 'open-type="share"' not in content

    def test_fix_ai_label(self, project_dir, registry):
        page = os.path.join(project_dir, "pages", "index.vue")
        with open(page, "w", encoding="utf-8") as f:
            f.write("<template>AI生成的内容</template>")
        fixer = Fixer(project_dir, registry)
        fixer._fix_ai_label()
        with open(page, "r", encoding="utf-8") as f:
            content = f.read()
        assert "AI生成" in content
        assert len(fixer.fixed) >= 1

    def test_fix_medical_disclaimer(self, project_dir, registry):
        page = os.path.join(project_dir, "pages", "health.vue")
        with open(page, "w", encoding="utf-8") as f:
            f.write("<template>治疗失眠的小妙招</template>")
        fixer = Fixer(project_dir, registry)
        fixer._fix_medical_disclaimer()
        with open(page, "r", encoding="utf-8") as f:
            content = f.read()
        assert "本内容不构成医疗建议" in content

    def test_fix_all(self, project_dir, registry):
        page = os.path.join(project_dir, "pages", "index.vue")
        with open(page, "w", encoding="utf-8") as f:
            f.write("<template>最好的唯一选择，保证有效！</template>")
        fixer = Fixer(project_dir, registry)
        result = fixer.fix_all()
        assert len(result["fixed"]) >= 1
        assert len(result["errors"]) == 0
        # verify file content was actually modified
        with open(page, "r", encoding="utf-8") as f:
            content = f.read()
        assert "最好" not in content

    def test_auto_fix_entry(self, project_dir):
        from heaudit.fixer import auto_fix
        result = auto_fix(project_dir)
        assert "total_rules" in result
        assert "fixed" in result
        assert "errors" in result
