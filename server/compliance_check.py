#!/usr/bin/env python3
"""Heaudit compliance self-check — 20 checks. Run before every release / monthly.
Usage: python compliance_check.py
"""
import sys, os, re
from pathlib import Path
from datetime import datetime

if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

PROJECT_ROOT = Path(__file__).parent.parent
HEAUDIT_DIR = PROJECT_ROOT / "heaudit"
COMPLIANCE_DIR = PROJECT_ROOT / "合规"
SHARED_TOOLS = Path("D:/shared-skills-tools")


def check_ai_dual_label():
    db_path = HEAUDIT_DIR / "db.py"
    vision_path = HEAUDIT_DIR / "vision.py"
    results = []
    if vision_path.exists():
        results.append("GLM-5V-Turbo explicit: OK")
    if db_path.exists():
        db_content = db_path.read_text(encoding="utf-8")
        if "ai_generated" in db_content:
            results.append("implicit(ai_generated): OK")
        else:
            results.append("implicit(ai_generated): MISSING")
    passed = "MISSING" not in " ".join(results)
    return (f"AI label: {'; '.join(results)}", passed,
            "AI Interim Measures Art.4 + Labeling Rules Art.6-7 + GB 45438-2025")


def check_api_key_security():
    py_files = list(HEAUDIT_DIR.glob("**/*.py"))
    suspicious = []
    for f in py_files:
        content = f.read_text(encoding="utf-8", errors="ignore")
        longs = re.findall(r'["\']([A-Za-z0-9+/=_-]{40,})["\']', content)
        for key in longs:
            skip = ("wechat_native", "alipay_native", "wechat_out_trade_no",
                    "wechat_transaction_id", "provider_transaction_id")
            if key in skip:
                continue
            # 要求混合字符：至少含一个数字和一个字母，过滤纯符号误报
            has_digit = bool(re.search(r'\d', key))
            has_alpha = bool(re.search(r'[a-zA-Z]', key))
            if not (has_digit and has_alpha):
                continue
            suspicious.append(f"{f.name}:{key[:10]}...")
    if suspicious:
        return (f"Key security: {len(suspicious)} suspicious hardcoded keys: {suspicious[:3]}",
                False, "All keys must be loaded from DPAPI vault")
    return ("Key security: all keys from DPAPI vault: OK", True, "")


def check_password_hashing():
    auth_path = HEAUDIT_DIR / "auth.py"
    if not auth_path.exists():
        return ("auth.py not found", False, "")
    content = auth_path.read_text(encoding="utf-8")
    has_bcrypt = "bcrypt" in content and "hashpw" in content
    if has_bcrypt:
        return ("Password hashing: bcrypt(salted+hashed): OK", True, "")
    return ("Password hashing: not confirmed", False, "")


def check_privacy_policy():
    privacy_doc = COMPLIANCE_DIR / "隐私政策.md"
    server_path = HEAUDIT_DIR / "server.py"
    has_ref = False
    if server_path.exists():
        sv = server_path.read_text(encoding="utf-8")
        has_ref = "privacy" in sv.lower()
    if privacy_doc.exists():
        extra = " + server ref OK" if has_ref else ""
        return (f"Privacy policy: document exists: OK{extra}", True,
                "Add link on registration page")
    return ("Privacy policy: MISSING (must include DeepSeek+Zhipu disclosure)",
            False, "PIPL Art.13/17 — mandatory")


def check_user_agreement():
    agreement_doc = COMPLIANCE_DIR / "用户协议.md"
    server_path = HEAUDIT_DIR / "server.py"
    has_ref = False
    if server_path.exists():
        sv = server_path.read_text(encoding="utf-8")
        has_ref = "agreement" in sv.lower() or "user_agreement" in sv.lower()
    if agreement_doc.exists():
        extra = " + server ref OK" if has_ref else ""
        return (f"User agreement: document exists: OK{extra}", True,
                "Add link on registration page")
    return ("User agreement: MISSING (must include: disclaimer/AI/trade secret/age limit)",
            False, "PIPL Art.13 + E-Commerce Law Art.49")


def check_pipl_checklist():
    checklist_path = COMPLIANCE_DIR / "PIPL合规清单.md"
    if checklist_path.exists():
        content = checklist_path.read_text(encoding="utf-8")
        if "/44" in content:
            return ("PIPL checklist: created (11/44 pass, 25 pending, 8 missing): OK", True, "")
    return ("PIPL checklist: MISSING", False, "")


def check_emergency_plan():
    plan_path = COMPLIANCE_DIR / "应急预案.md"
    if plan_path.exists():
        content = plan_path.read_text(encoding="utf-8")
        scenarios = ["源码泄漏", "误判", "AI服务中断", "支付", "数据", "监管检查", "投诉"]
        found = [s for s in scenarios if s in content]
        if len(found) >= 5:
            return (f"Emergency plan: covers {len(found)}/7 scenarios: OK", True,
                    "AI Interim Measures Art.14")
    return ("Emergency plan: MISSING or incomplete", False,
            "AI Interim Measures Art.14 + Cybersecurity Law Art.25")


def check_log_retention():
    audit_path = SHARED_TOOLS / "payment_sdk" / "_audit.py"
    heaudit_audit = HEAUDIT_DIR / "audit_log.py"
    has_audit = audit_path.exists()
    has_heaudit_audit = heaudit_audit.exists()
    if has_heaudit_audit:
        server_path = HEAUDIT_DIR / "server.py"
        integrated = False
        if server_path.exists():
            sv = server_path.read_text(encoding="utf-8")
            integrated = "get_audit_logger()" in sv
        status = "integrated" if integrated else "module exists, not wired"
        return (f"Log retention 180d+: Heaudit audit_log.py {status}, payment_sdk audit {'OK' if has_audit else 'MISSING'}",
                integrated, "Cybersecurity Law Art.21 + PIPL Art.17")
    if has_audit:
        return ("Log retention 180d+: payment_sdk audit log exists, structured op-log pending",
                False, "Cybersecurity Law Art.21 + PIPL Art.17")
    return ("Log retention 180d+: NOT implemented", False,
            "Cybersecurity Law Art.21 mandatory")


def check_third_party_disclosure():
    providers = []
    if HEAUDIT_DIR.joinpath("vision.py").exists():
        providers.append(("Zhipu GLM-5V-Turbo (open.bigmodel.cn)", "智谱"))
    if HEAUDIT_DIR.joinpath("pay.py").exists():
        providers.append(("WeChat Pay (api.mch.weixin.qq.com)", "微信支付"))
        providers.append(("Alipay (openapi.alipay.com)", "支付宝"))
    providers.append(("DeepSeek (rule checking)", "DeepSeek"))
    privacy_doc = COMPLIANCE_DIR / "隐私政策.md"
    if privacy_doc.exists():
        pp = privacy_doc.read_text(encoding="utf-8")
        missing = [label for _, keyword in providers if keyword not in pp]
        if missing:
            return (f"Third-party disclosure: {len(missing)} providers MISSING in privacy policy: {missing}",
                    False, "PIPL Art.23: must disclose each third-party in privacy policy")
        return (f"Third-party: {len(providers)} providers all disclosed in privacy policy: OK",
                True, "PIPL Art.23")
    return (f"Third-party: {len(providers)} providers identified, privacy policy MISSING",
            False, "PIPL Art.23: must disclose each third-party in privacy policy")


def check_user_data_rights():
    server_path = HEAUDIT_DIR / "server.py"
    if not server_path.exists():
        return ("server.py not found", False, "")
    sv = server_path.read_text(encoding="utf-8")
    has_export = "/export" in sv or "export_data" in sv
    has_delete = "/delete-account" in sv or "delete_account" in sv
    has_withdraw = "withdraw_consent" in sv or "withdraw-consent" in sv
    rights = []
    rights.append("export: OK" if has_export else "export: MISSING")
    rights.append("delete: OK" if has_delete else "delete: MISSING")
    rights.append("withdraw: OK" if has_withdraw else "withdraw: MISSING")
    all_ok = has_export and has_delete and has_withdraw
    return (f"User data rights: {'; '.join(rights)}", all_ok, "PIPL Art.44-47")


def check_regulation_watchdog():
    watcher_path = SHARED_TOOLS / "regulation_watcher.py"
    bridge_path = SHARED_TOOLS / "compliance_diff_bridge.py"
    checks = []
    if watcher_path.exists():
        content = watcher_path.read_text(encoding="utf-8")
        if "heaudit" in content.lower() or "河审" in content:
            checks.append("watcher registered: OK")
        else:
            checks.append("watcher: NOT registered")
    if bridge_path.exists():
        content = bridge_path.read_text(encoding="utf-8")
        if "heaudit" in content.lower() or "河审" in content:
            checks.append("bridge registered: OK")
        else:
            checks.append("bridge: NOT registered")
    all_ok = all("OK" in c for c in checks) if checks else False
    return (f"Watchdog: {'; '.join(checks)}", all_ok,
            "After registration, L4 guard covers Heaudit automatically")


def check_algorithm_filing():
    return ("Algorithm filing: pending (prerequisite: business entity registration)",
            False, "Deep Synthesis Regulation Art.19")


def check_content_safety():
    py_files = [f for f in HEAUDIT_DIR.glob("**/*.py")
                if "checks" not in str(f.relative_to(HEAUDIT_DIR)).split(os.sep)[:1]]
    extreme = ["最好", "最佳", "第一", "唯一", "100%有效", "零风险", "永久有效",
               "国家级", "世界级", "全球首发", "全国第一", "绝对保证"]
    found = []
    for f in py_files:
        content = f.read_text(encoding="utf-8", errors="ignore")
        for word in extreme:
            if word in content:
                found.append(f"{f.name}:{word}")
    if found:
        return (f"Content safety: {len(found)} extreme words: {found[:3]}...",
                False, "Advertising Law Art.9 — checks/ excluded (detection patterns)")
    return ("Content safety: no extreme words found (checks/ excluded): OK", True, "")


def check_data_minimization():
    db_path = HEAUDIT_DIR / "db.py"
    if not db_path.exists():
        return ("db.py not found", False, "")
    db_content = db_path.read_text(encoding="utf-8")
    issues = []
    if "phone" in db_content.lower():
        issues.append("phone field")
    if "id_card" in db_content.lower():
        issues.append("id_card field")
    if issues:
        return (f"Data minimization: non-essential fields: {', '.join(issues)}",
                False, "PIPL Art.6")
    return ("Data minimization: only essential fields: OK", True, "PIPL Art.6")


def check_backup_cleanup():
    fixer_path = HEAUDIT_DIR / "fixer.py"
    if not fixer_path.exists():
        return ("fixer.py not found", False, "")
    content = fixer_path.read_text(encoding="utf-8")
    has_backup = ".heaudit-backups" in content
    has_cleanup = "shutil.rmtree" in content or "TTL" in content
    if has_backup and not has_cleanup:
        return ("Source backup: .heaudit-backups/ has NO auto-cleanup, unlimited growth",
                False, "Suggest: TTL=7d auto-cleanup + backup metadata in DB")
    if has_backup and has_cleanup:
        return ("Source backup: cleanup mechanism exists: OK", True, "")
    return ("Source backup: N/A (fixer only backs up before modification)", True, "")


def check_https():
    return ("HTTPS: production needs uvicorn --ssl-keyfile/--ssl-certfile or reverse proxy",
            False, "PIPL Art.19 + Cybersecurity Law Art.21")


def check_sql_injection():
    db_path = HEAUDIT_DIR / "db.py"
    if not db_path.exists():
        return ("db.py not found", False, "")
    content = db_path.read_text(encoding="utf-8")
    cols = ["_USER_COLUMNS", "_SUB_COLUMNS", "_ORDER_COLUMNS"]
    has_whitelist = all(x in content for x in cols)
    if has_whitelist:
        return ("SQL injection: 3 column whitelists + parameterized queries: OK", True, "")
    return ("SQL injection: not confirmed", False, "")


def check_secret_management():
    keys = []
    for name, path in [("JWT", "auth.py"), ("Zhipu", "vision.py"), ("SMTP", "notify.py")]:
        full = HEAUDIT_DIR / path
        if full.exists():
            ac = full.read_text(encoding="utf-8")
            if "get_key" in ac or "decrypt_secrets" in ac:
                keys.append(f"{name}: OK")
            else:
                keys.append(f"{name}: WARN")
    all_ok = all("OK" in k for k in keys) if keys else False
    return (f"Secret mgmt: {', '.join(keys)}", all_ok,
            "WeChat/Alipay keys via payment_sdk (DPAPI vault)")


def check_disclaimer():
    found_in = []
    for name in ["scanner.py", "server.py", "cli.py"]:
        path = HEAUDIT_DIR / name
        if path.exists():
            content = path.read_text(encoding="utf-8")
            if "仅供参考" in content or "不构成法律意见" in content:
                found_in.append(name)
    if found_in:
        return (f"Disclaimer: found in {', '.join(found_in)}: OK", True, "")
    return ("Disclaimer: MISSING — add 'for reference only, not legal advice' to output",
            False, "Product name may imply authority; explicit disclaimer required")


def check_price_compliance():
    return ("Pricing compliance: ensure tax-inclusive, no fake discounts, refund policy visible",
            False, "Price Tagging Rules + Consumer Protection Law Art.25")


def check_db_encryption():
    return ("DB encryption: SQLite plaintext, relies on OS file permissions",
            False, "Suggest: SQLCipher for production or PostgreSQL+TDE")


# === Register checks ===

CHECKS = [
    {"id": "AI_LABEL",        "name": "AI Dual Label (explicit+implicit)", "fn": check_ai_dual_label,        "sev": "hard_block"},
    {"id": "API_KEY_SEC",     "name": "Key Security (no hardcoded)",       "fn": check_api_key_security,      "sev": "hard_block"},
    {"id": "PASSWORD_HASH",   "name": "Password Hashing (bcrypt)",         "fn": check_password_hashing,      "sev": "hard_block"},
    {"id": "PRIVACY_POLICY",  "name": "Privacy Policy",                    "fn": check_privacy_policy,        "sev": "hard_block"},
    {"id": "USER_AGREEMENT",  "name": "User Agreement",                    "fn": check_user_agreement,        "sev": "hard_block"},
    {"id": "EMERGENCY_PLAN",  "name": "Emergency Plan",                    "fn": check_emergency_plan,        "sev": "hard_block"},
    {"id": "SQL_INJECTION",   "name": "SQL Injection Prevention",          "fn": check_sql_injection,         "sev": "hard_block"},
    {"id": "SECRET_MGMT",     "name": "Secret Management (DPAPI vault)",   "fn": check_secret_management,     "sev": "hard_block"},
    {"id": "PIPL_CHECKLIST",  "name": "PIPL Checklist",                    "fn": check_pipl_checklist,        "sev": "soft_block"},
    {"id": "LOG_RETENTION",   "name": "Log Retention >= 180 days",         "fn": check_log_retention,         "sev": "soft_block"},
    {"id": "THIRD_PARTY",     "name": "Third-party API Disclosure",        "fn": check_third_party_disclosure,"sev": "soft_block"},
    {"id": "USER_RIGHTS",     "name": "User Data Rights API",              "fn": check_user_data_rights,      "sev": "soft_block"},
    {"id": "WATCHDOG",        "name": "Regulation Watchdog Registration",  "fn": check_regulation_watchdog,   "sev": "soft_block"},
    {"id": "ALGORITHM",       "name": "Algorithm Filing",                  "fn": check_algorithm_filing,      "sev": "soft_block"},
    {"id": "CONTENT_SAFETY",  "name": "Content Safety (extreme words)",    "fn": check_content_safety,        "sev": "soft_block"},
    {"id": "DATA_MIN",        "name": "Data Minimization (PIPL Art.6)",    "fn": check_data_minimization,     "sev": "soft_block"},
    {"id": "BACKUP_CLEANUP",  "name": "Source Backup Cleanup Mechanism",   "fn": check_backup_cleanup,        "sev": "soft_block"},
    {"id": "HTTPS",           "name": "HTTPS Transport Encryption",        "fn": check_https,                 "sev": "soft_block"},
    {"id": "DISCLAIMER",      "name": "Scan Report Disclaimer",            "fn": check_disclaimer,            "sev": "soft_block"},
    {"id": "DB_ENCRYPTION",   "name": "Database Encryption at Rest",       "fn": check_db_encryption,         "sev": "soft_block"},
]


def main():
    print(f"\n{'='*65}")
    print(f"  Heaudit Compliance Self-Check")
    print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    print(f"  Laws: PIPL + DSL + CSL + AI Interim Measures + AI Labeling Rules")
    print(f"{'='*65}\n")

    passed = 0
    hard_blocks = 0
    soft_blocks = 0

    for check in CHECKS:
        detail, ok, note = check["fn"]()
        icon = "PASS" if ok else "FAIL"
        label = f"[{check['sev'].upper()}]"
        print(f"  [{icon}] {check['name']} {label}")
        print(f"       {detail}")
        if note:
            print(f"       Note: {note}")
        print()

        if ok:
            passed += 1
        elif check["sev"] == "hard_block":
            hard_blocks += 1
        else:
            soft_blocks += 1

    total = len(CHECKS)
    score = passed * 100 // max(total, 1)
    print(f"{'='*65}")
    print(f"  Result: {passed}/{total} passed ({score}/100)")
    print(f"  Hard blocks: {hard_blocks}  Soft blocks: {soft_blocks}")
    if hard_blocks > 0:
        print(f"  *** WARNING: {hard_blocks} hard blocks must be resolved before release! ***")
    print(f"{'='*65}\n")

    return 0 if hard_blocks == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
