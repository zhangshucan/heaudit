import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import sqlite3
import json
import time
import uuid
import hashlib
from datetime import datetime, timedelta
from pathlib import Path

_DEFAULT_DB = os.path.join(os.path.expanduser("~"), ".heaudit", "heaudit.db")


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


class ComplianceDB:
    """合规扫描持久化 — SQLite 单文件，零依赖外部服务"""

    def __init__(self, db_path: str = None):
        self.db_path = db_path or _DEFAULT_DB
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._migrate()

    def _migrate(self):
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                category TEXT DEFAULT '',
                config_json TEXT DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                total_rules INTEGER DEFAULT 0,
                passed INTEGER DEFAULT 0,
                failed INTEGER DEFAULT 0,
                hard_blocks INTEGER DEFAULT 0,
                soft_blocks INTEGER DEFAULT 0,
                duration_ms INTEGER DEFAULT 0,
                FOREIGN KEY (project_id) REFERENCES projects(id)
            );
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                passed INTEGER NOT NULL,
                detail TEXT DEFAULT '',
                severity TEXT DEFAULT 'info',
                law TEXT DEFAULT '',
                article TEXT DEFAULT '',
                fix_hint TEXT DEFAULT '',
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            );
            CREATE TABLE IF NOT EXISTS regulation_sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                url TEXT NOT NULL,
                last_hash TEXT,
                last_checked TEXT,
                status TEXT DEFAULT 'active'
            );
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                sent_at TEXT,
                read INTEGER DEFAULT 0,
                FOREIGN KEY (project_id) REFERENCES projects(id)
            );
            CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id);
            CREATE INDEX IF NOT EXISTS idx_results_scan ON scan_results(scan_id);
            CREATE INDEX IF NOT EXISTS idx_notifications_project ON notifications(project_id);

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

            CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                tier TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'trial',
                started_at TEXT NOT NULL,
                expires_at TEXT,
                auto_renew INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'admin_manual',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_subscriptions_user ON subscriptions(user_id);
            CREATE INDEX IF NOT EXISTS idx_subscriptions_status ON subscriptions(status);

            CREATE TABLE IF NOT EXISTS orders (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                tier TEXT NOT NULL,
                amount INTEGER NOT NULL,
                payment_method TEXT NOT NULL DEFAULT 'wechat_native',
                payment_status TEXT NOT NULL DEFAULT 'pending',
                wechat_out_trade_no TEXT,
                wechat_code_url TEXT,
                created_at TEXT NOT NULL,
                paid_at TEXT,
                expired_at TEXT,
                subscription_id TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);
            CREATE INDEX IF NOT EXISTS idx_orders_wechat ON orders(wechat_out_trade_no);

            CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                key_hash TEXT UNIQUE NOT NULL,
                key_prefix TEXT NOT NULL,
                name TEXT NOT NULL DEFAULT '',
                last_used_at TEXT,
                created_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_apikeys_user ON api_keys(user_id);
            CREATE INDEX IF NOT EXISTS idx_apikeys_hash ON api_keys(key_hash);
        """)
        self._conn.commit()

    # ── Project CRUD ──

    def upsert_project(self, project_id: str, name: str, path: str, category: str = "", config: dict = None) -> str:
        now = _now_iso()
        existing = self._conn.execute("SELECT id FROM projects WHERE id = ?", (project_id,)).fetchone()
        if existing:
            self._conn.execute(
                "UPDATE projects SET name=?, path=?, category=?, config_json=?, updated_at=? WHERE id=?",
                (name, path, category, json.dumps(config or {}, ensure_ascii=False), now, project_id))
        else:
            self._conn.execute(
                "INSERT INTO projects (id, name, path, category, config_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                (project_id, name, path, category, json.dumps(config or {}, ensure_ascii=False), now, now))
        self._conn.commit()
        return project_id

    def get_project(self, project_id: str) -> dict:
        row = self._conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return dict(row) if row else None

    def list_projects(self) -> list:
        return [dict(r) for r in self._conn.execute("SELECT * FROM projects ORDER BY updated_at DESC").fetchall()]

    def delete_project(self, project_id: str):
        self._conn.execute("DELETE FROM scan_results WHERE scan_id IN (SELECT id FROM scans WHERE project_id=?)", (project_id,))
        self._conn.execute("DELETE FROM scans WHERE project_id = ?", (project_id,))
        self._conn.execute("DELETE FROM notifications WHERE project_id = ?", (project_id,))
        self._conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        self._conn.commit()

    # ── Scan CRUD ──

    def create_scan(self, project_id: str) -> int:
        cur = self._conn.execute(
            "INSERT INTO scans (project_id, started_at) VALUES (?, ?)", (project_id, _now_iso()))
        self._conn.commit()
        return cur.lastrowid

    def finish_scan(self, scan_id: int, total: int, passed: int, failed: int, hard: int, soft: int, duration_ms: int):
        self._conn.execute(
            "UPDATE scans SET finished_at=?, total_rules=?, passed=?, failed=?, hard_blocks=?, soft_blocks=?, duration_ms=? WHERE id=?",
            (_now_iso(), total, passed, failed, hard, soft, duration_ms, scan_id))
        self._conn.commit()

    def add_scan_result(self, scan_id: int, rule_id: str, passed: bool, detail: str = "", severity: str = "info", law: str = "", article: str = "", fix_hint: str = ""):
        self._conn.execute(
            "INSERT INTO scan_results (scan_id, rule_id, passed, detail, severity, law, article, fix_hint) VALUES (?,?,?,?,?,?,?,?)",
            (scan_id, rule_id, 1 if passed else 0, detail, severity, law, article, fix_hint))
        self._conn.commit()

    def get_latest_scan(self, project_id: str) -> dict:
        row = self._conn.execute(
            "SELECT * FROM scans WHERE project_id = ? ORDER BY id DESC LIMIT 1", (project_id,)).fetchone()
        return dict(row) if row else None

    def get_scan_results(self, scan_id: int) -> list:
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM scan_results WHERE scan_id = ?", (scan_id,)).fetchall()]

    def get_scan_history(self, project_id: str, limit: int = 30) -> list:
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM scans WHERE project_id = ? ORDER BY id DESC LIMIT ?", (project_id, limit)).fetchall()]

    # ── Trend (for dashboard) ──

    def get_compliance_trend(self, project_id: str, days: int = 90) -> list:
        cutoff = f"{(datetime.now().timestamp() - days * 86400):.0f}"
        rows = self._conn.execute("""
            SELECT started_at, total_rules, passed, failed, hard_blocks
            FROM scans WHERE project_id = ? AND started_at >= datetime(?, 'unixepoch')
            ORDER BY started_at ASC
        """, (project_id, cutoff)).fetchall()
        return [dict(r) for r in rows]

    # ── Regulation sources ──

    def upsert_regulation_source(self, name: str, url: str, last_hash: str = None):
        self._conn.execute(
            "INSERT OR REPLACE INTO regulation_sources (name, url, last_hash, last_checked, status) VALUES (?,?,?,?,?)",
            (name, url, last_hash, _now_iso(), "active"))
        self._conn.commit()

    def list_regulation_sources(self) -> list:
        return [dict(r) for r in self._conn.execute("SELECT * FROM regulation_sources WHERE status='active'").fetchall()]

    def update_regulation_hash(self, name: str, new_hash: str):
        self._conn.execute(
            "UPDATE regulation_sources SET last_hash=?, last_checked=? WHERE name=?",
            (new_hash, _now_iso(), name))
        self._conn.commit()

    # ── Notifications ──

    def add_notification(self, project_id: str, event_type: str, title: str, body: str) -> int:
        cur = self._conn.execute(
            "INSERT INTO notifications (project_id, event_type, title, body, sent_at) VALUES (?,?,?,?,?)",
            (project_id, event_type, title, body, _now_iso()))
        self._conn.commit()
        return cur.lastrowid

    def get_pending_notifications(self, project_id: str = None) -> list:
        if project_id:
            rows = self._conn.execute(
                "SELECT * FROM notifications WHERE project_id=? AND read=0 ORDER BY id DESC", (project_id,)).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM notifications WHERE read=0 ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def mark_notification_read(self, notif_id: int):
        self._conn.execute("UPDATE notifications SET read=1 WHERE id=?", (notif_id,))
        self._conn.commit()

    # ── Users ──

    def create_user(self, email: str, password_hash: str, display_name: str = "", role: str = "user") -> str:
        user_id = uuid.uuid4().hex[:16]
        now = _now_iso()
        self._conn.execute(
            "INSERT INTO users (id, email, password_hash, display_name, role, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
            (user_id, email.lower().strip(), password_hash, display_name, role, now, now))
        self._conn.commit()
        return user_id

    def get_user_by_email(self, email: str) -> dict:
        row = self._conn.execute("SELECT * FROM users WHERE email = ?", (email.lower().strip(),)).fetchone()
        return dict(row) if row else None

    def get_user(self, user_id: str) -> dict:
        row = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None

    def update_user(self, user_id: str, **kwargs):
        if not kwargs:
            return
        kwargs["updated_at"] = _now_iso()
        sets = ", ".join(f"{k}=?" for k in kwargs)
        self._conn.execute(f"UPDATE users SET {sets} WHERE id=?", (*kwargs.values(), user_id))
        self._conn.commit()

    def list_users(self) -> list:
        return [dict(r) for r in self._conn.execute("SELECT id, email, display_name, role, created_at FROM users ORDER BY created_at ASC").fetchall()]

    # ── Subscriptions ──

    def create_subscription(self, user_id: str, tier: str, status: str, expires_at: str, source: str = "admin_manual") -> str:
        sub_id = uuid.uuid4().hex[:8]
        now = _now_iso()
        self._conn.execute(
            "INSERT INTO subscriptions (id, user_id, tier, status, started_at, expires_at, source, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (sub_id, user_id, tier, status, now, expires_at, source, now, now))
        self._conn.commit()
        return sub_id

    def get_active_subscription(self, user_id: str) -> dict:
        row = self._conn.execute(
            "SELECT * FROM subscriptions WHERE user_id = ? AND status IN ('trial','active') ORDER BY created_at DESC LIMIT 1",
            (user_id,)).fetchone()
        return dict(row) if row else None

    def get_subscription(self, sub_id: str) -> dict:
        row = self._conn.execute("SELECT * FROM subscriptions WHERE id = ?", (sub_id,)).fetchone()
        return dict(row) if row else None

    def list_subscriptions(self, user_id: str) -> list:
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM subscriptions WHERE user_id = ? ORDER BY created_at DESC", (user_id,)).fetchall()]

    def update_subscription(self, sub_id: str, **kwargs):
        if not kwargs:
            return
        kwargs["updated_at"] = _now_iso()
        sets = ", ".join(f"{k}=?" for k in kwargs)
        self._conn.execute(f"UPDATE subscriptions SET {sets} WHERE id=?", (*kwargs.values(), sub_id))
        self._conn.commit()

    def get_expiring_subscriptions(self, days: int = 5) -> list:
        cutoff = (datetime.now() + timedelta(days=days)).isoformat(timespec="seconds")
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM subscriptions WHERE status IN ('trial','active') AND expires_at <= ? ORDER BY expires_at ASC",
            (cutoff,)).fetchall()]

    def user_has_trialed(self, user_id: str, tier: str = "watcher") -> bool:
        row = self._conn.execute(
            "SELECT id FROM subscriptions WHERE user_id = ? AND status = 'trial' AND tier = ?",
            (user_id, tier)).fetchone()
        return row is not None

    # ── Orders ──

    def create_order(self, user_id: str, tier: str, amount: int, payment_method: str = "wechat_native",
                     wechat_out_trade_no: str = None, wechat_code_url: str = None) -> str:
        order_id = uuid.uuid4().hex[:12]
        now = _now_iso()
        expired_at = (datetime.now() + timedelta(hours=2)).isoformat(timespec="seconds")
        self._conn.execute(
            "INSERT INTO orders (id, user_id, tier, amount, payment_method, payment_status, wechat_out_trade_no, wechat_code_url, created_at, expired_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (order_id, user_id, tier, amount, payment_method, "pending", wechat_out_trade_no, wechat_code_url, now, expired_at))
        self._conn.commit()
        return order_id

    def get_order(self, order_id: str) -> dict:
        row = self._conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
        return dict(row) if row else None

    def get_order_by_wechat(self, out_trade_no: str) -> dict:
        row = self._conn.execute("SELECT * FROM orders WHERE wechat_out_trade_no = ?", (out_trade_no,)).fetchone()
        return dict(row) if row else None

    def update_order(self, order_id: str, **kwargs):
        if not kwargs:
            return
        self._conn.execute(
            f"UPDATE orders SET {', '.join(f'{k}=?' for k in kwargs)} WHERE id=?",
            (*kwargs.values(), order_id))
        self._conn.commit()

    def list_orders(self, user_id: str) -> list:
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC", (user_id,)).fetchall()]

    # ── API Keys ──

    def create_api_key(self, user_id: str, key_hash: str, key_prefix: str, name: str = "") -> str:
        key_id = uuid.uuid4().hex[:12]
        now = _now_iso()
        self._conn.execute(
            "INSERT INTO api_keys (id, user_id, key_hash, key_prefix, name, created_at) VALUES (?,?,?,?,?,?)",
            (key_id, user_id, key_hash, key_prefix, name, now))
        self._conn.commit()
        return key_id

    def list_api_keys(self, user_id: str) -> list:
        return [dict(r) for r in self._conn.execute(
            "SELECT id, key_prefix, name, last_used_at, created_at, is_active FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,)).fetchall()]

    def revoke_api_key(self, key_id: str):
        self._conn.execute("UPDATE api_keys SET is_active=0 WHERE id=?", (key_id,))
        self._conn.commit()

    def get_api_key_by_hash(self, key_hash: str) -> dict:
        row = self._conn.execute(
            "SELECT * FROM api_keys WHERE key_hash = ? AND is_active = 1", (key_hash,)).fetchone()
        return dict(row) if row else None

    def touch_api_key(self, key_id: str):
        self._conn.execute("UPDATE api_keys SET last_used_at=? WHERE id=?", (_now_iso(), key_id))
        self._conn.commit()

    # ── Stats (admin) ──

    def admin_stats(self) -> dict:
        total_users = self._conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
        active_subs = self._conn.execute("SELECT COUNT(*) as c FROM subscriptions WHERE status IN ('trial','active')").fetchone()["c"]
        by_tier = {}
        for row in self._conn.execute("SELECT tier, COUNT(*) as c FROM subscriptions WHERE status IN ('trial','active') GROUP BY tier").fetchall():
            by_tier[row["tier"]] = row["c"]
        monthly_revenue = 0
        for row in self._conn.execute("SELECT amount FROM orders WHERE payment_status='paid'").fetchall():
            monthly_revenue += row["amount"]
        return {
            "total_users": total_users,
            "active_subscriptions": active_subs,
            "by_tier": by_tier,
            "total_revenue_fen": monthly_revenue,
            "total_revenue_yuan": monthly_revenue / 100,
        }

    def close(self):
        self._conn.close()
