import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

"""Heaudit 订阅层 — 委托 payment_sdk。保持向后兼容的函数签名。"""
import sys as _sys
import os as _os

_sys.path.insert(0, _os.path.join(_os.path.dirname(__file__), "..", "..", "shared-skills-tools"))
from payment_sdk._subscription import (
    start_trial as _sdk_start_trial,
    activate_from_order as _sdk_activate_from_order,
    check_access as _sdk_check_access,
    cancel_auto_renew as _sdk_cancel_auto_renew,
    get_renewal_reminder as _sdk_get_renewal_reminder,
    get_expiring_soon as _sdk_get_expiring_soon,
    admin_activate as _sdk_admin_activate,
)
from payment_sdk._config import get_project_config
from payment_sdk._models import Identity, Order, SubscriptionAccess

from heaudit.store_adapter import HeauditStoreAdapter

_config = get_project_config("heaudit")
_store = HeauditStoreAdapter()


def _identity_from_user_id(user_id: str) -> Identity:
    return Identity(id=user_id, type="user")


TIER_PRICES = {"watcher": 9900, "actuary": 29900}
TIER_PRICES_YEARLY = {"watcher": 95040, "actuary": 287040}
TIER_NAMES = {"sentinel": "哨兵", "watcher": "守望者", "actuary": "精算师"}
TIER_DURATION_DAYS = {"watcher": 30, "actuary": 30}
TIER_YEARLY_DURATION_DAYS = {"watcher": 365, "actuary": 365}
TIER_FEATURES = {
    "sentinel": {"max_projects": 1, "scan_frequency": "manual", "trend_days": 7,
                 "api_access": False, "email_reports": False, "auto_scan": False,
                 "ci_cd": False, "custom_rules": False, "team_seats": 1},
    "watcher": {"max_projects": 3, "scan_frequency": "daily", "trend_days": 30,
                "api_access": False, "email_reports": True, "auto_scan": True,
                "ci_cd": False, "custom_rules": False, "team_seats": 1},
    "actuary": {"max_projects": 20, "scan_frequency": "hourly", "trend_days": 365,
                "api_access": True, "email_reports": True, "auto_scan": True,
                "ci_cd": True, "custom_rules": True, "team_seats": 5},
}
TRIAL_DURATION_DAYS = 14


def start_trial(db, user_id: str, tier: str = "watcher") -> dict:
    """向后兼容：开始试用。"""
    identity = _identity_from_user_id(user_id)
    return _sdk_start_trial(_store, _store, _config, identity)


def activate_subscription(db, user_id: str, order_id: str) -> dict:
    """向后兼容：激活订阅。"""
    order_dict = db.get_order(order_id)
    if not order_dict:
        return {"ok": False, "error": "订单不存在"}
    order = Order(
        id=order_dict.get("id", ""),
        project_id="heaudit",
        identity_id=order_dict.get("user_id", user_id),
        identity_type="user",
        tier=order_dict.get("tier", ""),
        amount=order_dict.get("amount", 0),
        status="paid",
        provider_order_id=order_dict.get("wechat_out_trade_no", ""),
        paid_at=order_dict.get("paid_at", ""),
        subscription_id=order_dict.get("subscription_id", ""),
    )
    return _sdk_activate_from_order(_store, _store, _config, order)


def check_subscription_access(db, user_id: str, required_tier: str = None) -> dict:
    """向后兼容：检查订阅访问权限。返回 dict（兼容旧接口）。"""
    access = _sdk_check_access(_store, _config, user_id)
    result = {
        "has_access": access.has_access,
        "tier": access.tier,
        "status": access.status,
        "expires_at": access.expires_at,
        "features": access.features,
    }
    if required_tier and access.tier == "sentinel" and required_tier != "sentinel":
        result["has_access"] = False
    return result


def cancel_subscription(db, user_id: str) -> dict:
    """向后兼容：取消自动续费。"""
    return _sdk_cancel_auto_renew(_store, user_id)


def get_renewal_reminder(db, user_id: str) -> dict:
    """向后兼容：获取续费提醒。"""
    return _sdk_get_renewal_reminder(_store, _config, user_id)


def get_expiring_soon(db, days: int = 5) -> list:
    """向后兼容：获取即将到期的订阅。返回 list[dict]。"""
    subs = _sdk_get_expiring_soon(_store, days)
    return [{"user_id": s.identity_id, "tier": s.tier, "expires_at": s.expires_at,
             "status": s.status, "id": s.id} for s in subs]


def admin_activate(db, user_id: str, tier: str, duration_days: int = 30) -> dict:
    """向后兼容：管理员手动激活。"""
    return _sdk_admin_activate(_store, _store, _config, user_id, "user", tier, duration_days)
