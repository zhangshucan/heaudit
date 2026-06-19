import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import click
from heaudit.scanner import Scanner
from heaudit.registry import RuleRegistry
from heaudit.template.generator import generate_template, auto_fix, list_templates
from heaudit.trust.resolver import trust_rank
from heaudit.trust.lifecycle import LifecycleManager
from heaudit.diff_bridge import ComplianceDiffBridge
from heaudit.subscription import TIER_PRICES, TIER_NAMES


CATEGORY_DESCRIPTIONS = {
    "ai-mental-health": "AI心理健康（需遵守PIPL+AI法规+未成年人保护）",
    "ai-career": "AI职业服务（需遵守PIPL+AI法规+未成年人保护）",
    "ai-health-elderly": "AI银发健康（需遵守PIPL+AI法规+老年人保护+未成年人保护）",
    "finance": "金融服务（需遵守PIPL+广告法+消费者权益+税法）",
    "local-life": "本地生活（需遵守PIPL+广告法+消费者权益）",
    "seo-tool": "SEO工具（需遵守PIPL+广告法）",
    "tool": "通用工具（需遵守PIPL+微信规则）",
}

VALID_CATEGORIES = list(CATEGORY_DESCRIPTIONS.keys())


@click.group()
@click.version_option(version="0.1.0", prog_name="heaudit")
def main():
    """河审·全域合规审计引擎 — 微信小程序合规检查工具"""
    pass


@main.command()
@click.option("--name", "-n", prompt=True, help="项目名称")
@click.option("--category", "-c", default=None,
              help=f"项目类别 ({'/'.join(VALID_CATEGORIES)})")
@click.option("--type", "-t", "project_type", default="wechat-miniapp",
              help="项目类型（默认: wechat-miniapp）")
@click.option("--screenshots", "-s", default="", help="截图目录（可选）")
def init(name, category, project_type, screenshots):
    """初始化项目合规配置 — 生成 .compliance.yml"""
    import yaml

    if category is None:
        choices = [(cat, desc) for cat, desc in CATEGORY_DESCRIPTIONS.items()]
        max_width = max(len(c) for c in CATEGORY_DESCRIPTIONS)
        click.echo("\n可用类别:")
        for cat, desc in choices:
            click.echo(f"  {cat:{max_width+2}} {desc}")
        category = click.prompt(
            "\n请选择项目类别",
            type=click.Choice(VALID_CATEGORIES),
            default="tool",
            show_choices=True,
        )

    if category not in CATEGORY_DESCRIPTIONS:
        click.echo(f"❌ 无效类别: {category}", err=True)
        click.echo(f"可用类别: {', '.join(VALID_CATEGORIES)}", err=True)
        sys.exit(1)

    target_dir = os.path.abspath(".")
    config_path = os.path.join(target_dir, ".compliance.yml")

    if os.path.exists(config_path):
        click.echo(f"⚠️ .compliance.yml 已存在: {config_path}")
        if not click.confirm("是否覆盖？"):
            click.echo("已取消。")
            return

    config = {
        "project": {
            "name": name,
            "type": project_type,
            "category": category,
        },
        "rules": {},
        "trust": {"min_trust_level": "L1"},
    }
    if screenshots:
        config["project"]["screenshots"] = screenshots

    with open(config_path, "w", encoding="utf-8") as f:
        yaml.dump(config, f, allow_unicode=True, default_flow_style=False, sort_keys=False)

    click.echo(f"\n✅ 已生成合规配置: {config_path}")
    click.echo(f"   项目: {name}")
    click.echo(f"   类别: {category} — {CATEGORY_DESCRIPTIONS[category]}")
    click.echo(f"\n下一步: heaudit check    # 执行合规扫描")
    click.echo(f"        heaudit fix --auto  # 自动修复合规问题")


@main.command()
@click.option("--project", "-p", default=".", help="项目路径")
@click.option("--screenshots", "-s", default=None, help="截图目录（用于GLM-5V-Turbo视觉合规检查）")
@click.option("--verbose", "-v", is_flag=True, help="显示法条原文+罚款金额")
@click.option("--json", "output_json", is_flag=True, help="JSON格式输出")
@click.option("--sarif", "output_sarif", is_flag=True, help="SARIF格式输出")
def check(project, screenshots, verbose, output_json, output_sarif):
    """执行合规扫描"""
    scanner = Scanner()
    if screenshots:
        import os as _os
        scanner._screenshots_override = _os.path.abspath(screenshots)
    results = scanner.scan(project)
    passed = [r for r in results if r.passed]
    failed = [r for r in results if not r.passed]
    hard_blocks = [r for r in failed if r.severity.value == "hard_block"]
    soft_blocks = [r for r in failed if r.severity.value == "soft_block"]

    if output_json:
        import json
        print(json.dumps({"results": [r.to_dict() for r in results]}, ensure_ascii=False, indent=2))
        return

    if output_sarif:
        _emit_sarif(results)
        return

    click.echo(f"  通过 {len(passed)} | 硬阻断 {len(hard_blocks)} | 软阻断 {len(soft_blocks)} | 评分 {len(passed)*100//max(len(results),1)}/100")
    click.echo(f"  ⚠ 免责声明：扫描结果仅供参考，不构成法律意见。河审是辅助自查工具。")
    if verbose:
        sb = scanner.sandbox_status
        click.echo(f"  🛡️ L0: {sb['l0_capability_gate']} | L1: {sb['l1_process_isolation']} | L2: {sb['l2_syscall_filter']} | L3: {sb['l3_audit_trail']}")
        if sb.get("l0_skipped"):
            click.echo(f"  ⚠️ L0跳过: {', '.join(sb['l0_skipped'])}")
    for r in hard_blocks:
        click.echo(f"  ❌ {r.rule_id} — {r.detail}")
        if verbose and r.provenance:
            click.echo(f"     法规: {r.provenance.law} {r.provenance.article}")
            click.echo(f"     原文: {r.provenance.article_text[:80]}...")
            click.echo(f"     罚款: {r.provenance.penalty}")
        if r.fix_hint:
            click.echo(f"     修复: {r.fix_hint}")
    for r in soft_blocks:
        click.echo(f"  ⚠️ {r.rule_id} — {r.detail}")
    if hard_blocks:
        sys.exit(1)


@main.command()
@click.option("--project", "-p", default=".", help="项目路径")
@click.option("--auto", "auto_mode", is_flag=True, help="自动修复可修复项")
def fix(project, auto_mode):
    """自动修复合规问题"""
    if not auto_mode:
        click.echo("请使用 --auto 执行自动修复，或使用 generate 命令手动生成模板")
        click.echo("\n可自动修复的项:")
        for t in list_templates():
            click.echo(f"  • {t['type']}: {t['description']}")
        return

    result = auto_fix(project)
    click.echo(f"可自动修复 {result['auto_fixable']} 类问题 | 修复 {len(result['fixed'])} 项 | 错误 {len(result['errors'])} 项")
    for item in result["fixed"]:
        click.echo(f"  ✅ [{item['rule_id']}] {item['file']} — {item['detail']}")
    for item in result["errors"]:
        click.echo(f"  ❌ [{item['rule_id']}] {item['error']}")
    if result["fixed"]:
        click.echo(f"\n📁 原文件备份至 .heaudit-backups/")


@main.group()
def generate():
    """生成合规模板"""
    pass


@generate.command("template")
@click.argument("template_type")
@click.option("--project", "-p", default=".", help="项目路径")
@click.option("--contact-email", default="privacy@example.com", help="联系方式邮箱")
@click.option("--operator-name", default="运营主体名称", help="运营主体名称")
def generate_template_cmd(template_type, project, contact_email, operator_name):
    """生成指定类型的合规模板"""
    try:
        output_path = generate_template(template_type, project,
                                        contact_email=contact_email,
                                        operator_name=operator_name)
        click.echo(f"✅ 模板已生成: {output_path}")
    except ValueError as e:
        click.echo(f"❌ {e}", err=True)
        sys.exit(1)
    except FileNotFoundError as e:
        click.echo(f"❌ {e}", err=True)
        sys.exit(1)


@generate.command("list")
def generate_list():
    """列出所有可用模板"""
    click.echo("可用模板:")
    for t in list_templates():
        click.echo(f"  {t['type']:12s} → {t['output']:30s} {t['description']}")


@main.command()
@click.option("--status", "show_status", is_flag=True, help="显示信任治理仪表盘")
def trust(show_status):
    """信任治理面板"""
    if not show_status:
        click.echo("用法: heaudit trust --status")
        return

    registry = RuleRegistry()
    from heaudit.checks import register_builtin_rules
    register_builtin_rules(registry)

    lm = LifecycleManager()
    bridge = ComplianceDiffBridge(registry)
    panel = bridge.panel()

    click.echo("🛡️ 信任治理仪表盘")
    click.echo(f"  日期: {panel['date']}")
    click.echo(f"  规则总数: {panel['total_rules']}")
    click.echo(f"  新鲜规则: {panel['fresh_rules']}")
    click.echo(f"  过期规则: {panel['stale_rules']}")

    click.echo("\n  信任层级分布:")
    for level in range(3, -1, -1):
        rules_at_level = [r for r in registry.list_all() if trust_rank(r.trust_level) == level]
        if rules_at_level:
            click.echo(f"    L{level}: {len(rules_at_level)} 条规则")

    click.echo("\n  生命周期状态:")
    from collections import Counter
    states = Counter()
    for rule in registry.list_all():
        state = lm.check_state(rule)
        states[state] += 1
    for state, count in states.most_common():
        icon = {"active": "✅", "expiring_soon": "⚠️", "expired": "❌", "unregistered": "❓", "fingerprint_changed": "🔴"}
        click.echo(f"    {icon.get(state, '•')} {state}: {count}")


@main.command()
@click.option("--list", "list_rules", is_flag=True, help="列出所有规则")
@click.option("--info", "rule_info", default=None, help="查看规则详情")
@click.option("--law", default=None, help="按法规过滤")
def rules(list_rules, rule_info, law):
    """查看和管理合规规则"""
    registry = RuleRegistry()
    from heaudit.checks import register_builtin_rules
    register_builtin_rules(registry)

    if rule_info:
        rule = registry.get(rule_info)
        if rule is None:
            click.echo(f"❌ 未找到规则: {rule_info}", err=True)
            sys.exit(1)
        click.echo(f"  ID: {rule.id}")
        click.echo(f"  名称: {rule.name}")
        click.echo(f"  严重度: {rule.severity.value}")
        click.echo(f"  描述: {rule.description}")
        click.echo(f"  标签: {', '.join(rule.tags)}")
        if rule.provenance:
            click.echo(f"  法规: {rule.provenance.law} {rule.provenance.article}")
            click.echo(f"  法条: {rule.provenance.article_text}")
            click.echo(f"  罚则: {rule.provenance.penalty}")
            click.echo(f"  最后验证: {rule.provenance.last_verified}")
        if rule.fix_hint:
            click.echo(f"  修复提示: {rule.fix_hint}")
        return

    rules_list = registry.list_by_law(law) if law else registry.list_all()
    click.echo(f"{'ID':30s} {'名称':16s} {'严重度':8s} {'法规'}")
    click.echo("-" * 80)
    for r in rules_list:
        sev = r.severity.value
        sev_icon = {"hard_block": "🔴", "soft_block": "🟡", "info": "🔵"}.get(sev, "•")
        law_name = r.provenance.law if r.provenance else "-"
        click.echo(f"{r.id:30s} {sev_icon} {r.name:14s} {sev:10s} {law_name}")
    click.echo(f"\n共 {len(rules_list)} 条规则")


def _emit_sarif(results):
    import json
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "heaudit"}}, "results": []}],
    }
    for r in results:
        if not r.passed:
            sarif["runs"][0]["results"].append({
                "ruleId": r.rule_id,
                "level": "error" if r.severity.value == "hard_block" else "warning",
                "message": {"text": r.detail},
            })
    print(json.dumps(sarif, ensure_ascii=False, indent=2))


@main.command("create-admin")
@click.option("--email", prompt=True, help="管理员邮箱")
@click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True, help="管理员密码")
def create_admin(email, password):
    """创建首个管理员账户"""
    from heaudit.db import ComplianceDB
    from heaudit.auth import hash_password
    db = ComplianceDB()
    existing = db.get_user_by_email(email)
    if existing:
        click.echo(f"❌ 该邮箱已注册: {email}", err=True)
        sys.exit(1)
    user_id = db.create_user(email, hash_password(password), "管理员", role="admin")
    click.echo(f"✅ 管理员已创建: {email}")


@main.command("login")
@click.option("--email", prompt=True, help="注册邮箱")
@click.option("--password", prompt=True, hide_input=True, help="登录密码")
@click.option("--server", default="http://localhost:8123", help="服务器地址")
def login_cmd(email, password, server):
    """登录河审 SaaS 并保存 API Key"""
    import json as _json
    try:
        import requests as _requests
    except ImportError:
        click.echo("❌ 请安装 requests: pip install requests", err=True)
        sys.exit(1)

    try:
        resp = _requests.post(f"{server}/api/auth/login",
                              json={"email": email, "password": password}, timeout=10)
        if not resp.ok:
            click.echo(f"❌ 登录失败: {resp.json().get('detail', resp.text)}", err=True)
            sys.exit(1)
        data = resp.json()
        token = data["token"]
        user = data["user"]
        click.echo(f"✅ 登录成功: {user['email']}")

        # Get or create API key
        resp2 = _requests.get(f"{server}/api/auth/api-keys",
                              headers={"Authorization": f"Bearer {token}"}, timeout=10)
        keys = resp2.json().get("api_keys", []) if resp2.ok else []
        if not keys:
            resp3 = _requests.post(f"{server}/api/auth/api-keys",
                                   json={"name": "CLI"},
                                   headers={"Authorization": f"Bearer {token}"}, timeout=10)
            if resp3.ok:
                key_data = resp3.json()
                api_key = key_data["key"]
                click.echo(f"🔑 新 API Key: {api_key}")
                click.echo("⚠️ 此密钥仅显示一次，请妥善保存。")
            else:
                click.echo("❌ 创建 API Key 失败", err=True)
                sys.exit(1)
        else:
            click.echo("已有 API Key，使用现有密钥。")
            api_key = None

        config_dir = os.path.join(os.path.expanduser("~"), ".heaudit")
        os.makedirs(config_dir, exist_ok=True)
        config_path = os.path.join(config_dir, "config.json")
        config = {}
        if os.path.exists(config_path):
            with open(config_path, "r", encoding="utf-8") as f:
                config = _json.load(f)
        config["server"] = server
        config["email"] = email
        if api_key:
            config["api_key"] = api_key
        with open(config_path, "w", encoding="utf-8") as f:
            _json.dump(config, f, ensure_ascii=False, indent=2)
        click.echo(f"💾 配置已保存: {config_path}")
    except _requests.exceptions.ConnectionError:
        click.echo(f"❌ 无法连接到服务器 {server}，请确保服务已启动。", err=True)
        sys.exit(1)


@main.command("whoami")
@click.option("--server", default=None, help="服务器地址（默认从配置文件读取）")
def whoami_cmd(server):
    """查看当前登录身份和订阅状态"""
    import json as _json
    try:
        import requests as _requests
    except ImportError:
        click.echo("❌ 请安装 requests: pip install requests", err=True)
        sys.exit(1)

    config_path = os.path.join(os.path.expanduser("~"), ".heaudit", "config.json")
    config = {}
    if os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as f:
            config = _json.load(f)

    srv = server or config.get("server", "http://localhost:8123")
    api_key = config.get("api_key", "")

    if not api_key:
        click.echo("❌ 尚未登录。请运行: heaudit login")
        sys.exit(1)

    try:
        resp = _requests.get(f"{srv}/api/auth/me",
                             headers={"Authorization": f"Bearer {api_key}"}, timeout=10)
        if resp.status_code == 401:
            click.echo("❌ API Key 已失效，请重新登录: heaudit login")
            sys.exit(1)
        if not resp.ok:
            click.echo(f"❌ 请求失败: {resp.text}", err=True)
            sys.exit(1)
        data = resp.json()
        user = data.get("user", {})
        sub = data.get("subscription", {})
        click.echo(f"📧 邮箱: {user.get('email', 'N/A')}")
        click.echo(f"🏷️  角色: {user.get('role', 'N/A')}")
        tier = sub.get("tier", "")
        tier_name = TIER_NAMES.get(tier, tier)
        if tier in TIER_PRICES:
            tier_name += f"(¥{TIER_PRICES[tier]//100}/月)"
        elif tier == "sentinel":
            tier_name += "(免费)"
        click.echo(f"📦 订阅: {tier_name}")
        click.echo(f"📅 状态: {sub.get('status', 'N/A')}")
        if sub.get("expires_at"):
            click.echo(f"⏰ 有效期至: {sub['expires_at'][:10]}")
    except _requests.exceptions.ConnectionError:
        click.echo(f"❌ 无法连接到服务器 {srv}", err=True)
        sys.exit(1)


# ── opensource_audit 命令组 ──

@main.group()
def audit():
    """开源发布安全审计 — 扫描密钥/PII/商业边界，防止敏感信息泄漏"""
    pass


@audit.command("check")
@click.option("--path", "-p", default=".", help="项目路径")
@click.option("--deep", "-d", is_flag=True, help="深度扫描（含Git历史残留检测）")
@click.option("--staged", "-s", is_flag=True, help="仅扫描暂存区文件（pre-commit快路径）")
@click.option("--format", "-f", "fmt", type=click.Choice(["human", "json", "markdown", "sarif"]), default="human", help="输出格式")
@click.option("--upload", is_flag=True, help="上传扫描结果到SaaS仪表盘")
def audit_check(path, deep, staged, fmt, upload):
    """执行开源发布安全审计扫描"""
    import json as _json
    try:
        import requests as _requests
    except ImportError:
        _requests = None

    from heaudit.opensource.scanner import scan_project, scan_staged_only
    from heaudit.opensource.reporter import format_report

    project_root = os.path.abspath(path)
    if staged:
        result = scan_staged_only(project_root, deep=deep)
    else:
        result = scan_project(project_root, deep=deep)

    output = format_report(result, fmt=fmt)
    click.echo(output)

    if upload:
        if _requests is None:
            click.echo("⚠️ 上传需安装 requests: pip install requests", err=True)
        else:
            _try_upload_audit(result, path)

    sys.exit(result.exit_code)


def _try_upload_audit(result, path):
    """Upload scan results to SaaS dashboard (findings are sanitized)."""
    import json as _json
    import requests as _requests
    config_dir = os.path.join(os.path.expanduser("~"), ".heaudit")
    config_path = os.path.join(config_dir, "config.json")
    config = {}
    if os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as f:
            config = _json.load(f)
    server = config.get("server", "")
    api_key = config.get("api_key", "")
    if not server or not api_key:
        click.echo("⚠️ 未登录，跳过上传。请先运行: heaudit login")
        return

    try:
        payload = {
            "project_name": os.path.basename(os.path.abspath(path)),
            "repo_path": os.path.abspath(path),
            "files_scanned": result.files_scanned,
            "exit_code": result.exit_code,
            "critical_count": len(result.criticals),
            "warning_count": len(result.warnings),
            "info_count": len(result.infos),
            "findings": [
                {
                    "detector": f.detector,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "description": f.description,
                    "evidence": f.evidence,
                    "recommendation": f.recommendation,
                }
                for f in result.findings
            ],
        }
        resp = _requests.post(
            f"{server}/api/audit/scan",
            json=payload,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=30,
        )
        if resp.status_code == 429:
            data = resp.json()
            click.echo(f"⚠️ 扫描配额用尽: {data.get('detail', '本月扫描次数已用完')}")
            click.echo(f"   升级解锁: {data.get('upgrade_hint', 'heaudit pricing')}")
        elif resp.status_code == 201:
            data = resp.json()
            click.echo(f"📊 结果已上传: {data.get('scan_id', 'N/A')}")
        elif resp.status_code == 401:
            click.echo("⚠️ 登录已过期，请重新运行: heaudit login")
        else:
            click.echo(f"⚠️ 上传失败 ({resp.status_code})")
    except Exception:
        click.echo("⚠️ 上传失败（网络不可达），本地扫描结果不受影响")


@audit.command("init")
@click.option("--path", "-p", default=".", help="项目路径")
def audit_init(path):
    """生成 .opensource-audit.yml 开源审计配置"""
    import yaml
    project_root = os.path.abspath(path)
    config_path = os.path.join(project_root, ".opensource-audit.yml")
    if os.path.exists(config_path):
        if not click.confirm("⚠️ .opensource-audit.yml 已存在，是否覆盖？"):
            click.echo("已取消。")
            return

    config = {
        "project_type": "public",
        "private_paths": [],
        "gitignore_required": ["__pycache__/", ".env", "logs/"],
        "whitelist": {"ips": ["127.0.0.1"], "domains": ["example.com"], "emails": ["privacy@example.com"], "paths": []},
    }
    with open(config_path, "w", encoding="utf-8") as f:
        yaml.dump(config, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
    click.echo(f"✅ 已生成开源审计配置: {config_path}")
    click.echo(f"\n下一步: heaudit audit check   # 执行审计扫描")
    click.echo(f"        heaudit audit install # 安装 pre-commit 钩子")


@audit.command("install")
@click.option("--path", "-p", default=".", help="项目路径")
def audit_install(path):
    """安装 pre-commit 钩子 — 每次 git commit 前自动审计暂存文件"""
    from heaudit.opensource.pre_commit import install_pre_commit_hook
    project_root = os.path.abspath(path)
    success, message = install_pre_commit_hook(project_root)
    if success:
        click.echo(f"✅ {message}")
        click.echo("   每次 git commit 前将自动扫描暂存文件")
    else:
        click.echo(f"❌ {message}", err=True)
        sys.exit(1)


@audit.command("report")
@click.option("--path", "-p", default=".", help="项目路径")
def audit_report(path):
    """查看项目历史审计报告"""
    from heaudit.opensource.audit_logger import get_audit_stats
    stats = get_audit_stats()
    if stats["total_scans"] == 0:
        click.echo("暂无审计记录。运行 heaudit audit check 开始首次扫描。")
        return

    click.echo(f"📊 审计日志概览")
    click.echo(f"   总扫描次数: {stats['total_scans']}")
    click.echo(f"   近7日问题: {stats['recent_issues']}")
    click.echo(f"   已审计项目: {len(stats['projects'])}")
    click.echo("")
    for proj, proj_stats in sorted(stats["projects"].items()):
        last = proj_stats.get("last_clean", proj_stats.get("last_critical", "N/A"))
        last_str = last[:19] if isinstance(last, str) and len(last) >= 19 else str(last)
        status = "✅" if proj_stats.get("last_clean") else "🔴" if proj_stats.get("last_critical", 0) > 0 else "⚪"
        click.echo(f"   {status} {proj} — {proj_stats['scans']}次扫描, 最近: {last_str}")


@audit.command("rules")
def audit_rules():
    """列出所有密钥检测规则"""
    from heaudit.opensource.detectors import _KEY_PATTERNS
    click.echo(f"🔑 内置密钥检测规则 ({len(_KEY_PATTERNS)} 条)")
    click.echo("")
    for pattern, label in _KEY_PATTERNS:
        pstr = pattern.pattern[:70] + "…" if len(pattern.pattern) > 70 else pattern.pattern
        click.echo(f"   • {label}")
        click.echo(f"     {pstr}")
        click.echo("")


if __name__ == "__main__":
    main()
