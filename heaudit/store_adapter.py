import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

"""Heaudit ComplianceDB → SDK OrderStore + SubscriptionStore 适配器。

ComplianceDB 内部使用 dict，SDK 使用 dataclass (Order, Subscription)。
此适配器做 dict ↔ dataclass 转换，不改动 ComplianceDB 任何代码。
"""
import uuid
from datetime import datetime, timedelta

from heaudit.db import ComplianceDB
from payment_sdk._models import Order, Subscription


class HeauditStoreAdapter:
    """实现 OrderStore + SubscriptionStore Protocol，委托给 ComplianceDB。"""

    def __init__(self, db: ComplianceDB = None):
        self.db = db or ComplianceDB()

    # ═══ OrderStore (5 methods) ═══

    def create_order(self, order: Order) -> str:
        order_id = order.id or uuid.uuid4().hex[:12]
        self.db.create_order(
            user_id=order.identity_id,
            tier=order.tier,
            amount=order.amount,
            payment_method=order.provider or "wechat_native",
            wechat_out_trade_no=order.provider_order_id,
            wechat_code_url=order.provider_code_url,
        )
        if order.id and order.id != order_id:
            self.db._conn.execute("UPDATE orders SET id=? WHERE wechat_out_trade_no=?",
                                  (order.id, order.provider_order_id))
            self.db._conn.commit()
        return order.id or order_id

    def get_order(self, order_id: str) -> Order | None:
        d = self.db.get_order(order_id)
        return self._dict_to_order(d) if d else None

    def get_order_by_provider_id(self, provider_order_id: str) -> Order | None:
        d = self.db.get_order_by_wechat(provider_order_id)
        return self._dict_to_order(d) if d else None

    def update_order_status(self, order_id: str, status: str, **kwargs) -> None:
        update_kwargs = {"payment_status": status}
        if "paid_at" in kwargs:
            update_kwargs["paid_at"] = kwargs["paid_at"]
        if "provider_transaction_id" in kwargs:
            update_kwargs["wechat_out_trade_no"] = kwargs["provider_transaction_id"]
        if "subscription_id" in kwargs:
            update_kwargs["subscription_id"] = kwargs["subscription_id"]
        self.db.update_order(order_id, **update_kwargs)

    def list_orders(self, identity_id: str, limit: int = 50) -> list[Order]:
        orders = self.db.list_orders(identity_id)
        return [self._dict_to_order(d) for d in orders[:limit] if d]

    # ═══ SubscriptionStore (7 methods) ═══

    def create_subscription(self, sub: Subscription) -> str:
        sub_id = sub.id or uuid.uuid4().hex[:8]
        self.db.create_subscription(
            user_id=sub.identity_id,
            tier=sub.tier,
            status=sub.status,
            expires_at=sub.expires_at,
            source=sub.source or "admin_manual",
        )
        if sub.id and sub.id != sub_id:
            self.db._conn.execute("UPDATE subscriptions SET id=? WHERE user_id=? AND status=? ORDER BY created_at DESC LIMIT 1",
                                  (sub.id, sub.identity_id, sub.status))
            self.db._conn.commit()
        return sub.id or sub_id

    def get_active_subscription(self, identity_id: str) -> Subscription | None:
        d = self.db.get_active_subscription(identity_id)
        return self._dict_to_sub(d) if d else None

    def get_subscription(self, sub_id: str) -> Subscription | None:
        d = self.db.get_subscription(sub_id)
        return self._dict_to_sub(d) if d else None

    def update_subscription(self, sub_id: str, **kwargs) -> None:
        self.db.update_subscription(sub_id, **kwargs)

    def list_subscriptions(self, identity_id: str) -> list[Subscription]:
        subs = self.db.list_subscriptions(identity_id)
        return [self._dict_to_sub(d) for d in subs if d]

    def user_has_trialed(self, identity_id: str, tier: str) -> bool:
        return self.db.user_has_trialed(identity_id, tier)

    def get_expiring_subscriptions(self, days: int = 5) -> list[Subscription]:
        subs = self.db.get_expiring_subscriptions(days)
        return [self._dict_to_sub(d) for d in subs if d]

    # ═══ Dict → Dataclass ═══

    @staticmethod
    def _dict_to_order(d: dict) -> Order:
        return Order(
            id=d.get("id", ""),
            project_id="heaudit",
            identity_id=d.get("user_id", ""),
            identity_type="user",
            tier=d.get("tier", ""),
            amount=d.get("amount", 0),
            status=d.get("payment_status", "pending"),
            provider=d.get("payment_method", ""),
            provider_order_id=d.get("wechat_out_trade_no", ""),
            provider_code_url=d.get("wechat_code_url", ""),
            paid_at=d.get("paid_at", ""),
            expired_at=d.get("expired_at", ""),
            subscription_id=d.get("subscription_id", ""),
            created_at=d.get("created_at", ""),
        )

    @staticmethod
    def _dict_to_sub(d: dict) -> Subscription:
        return Subscription(
            id=d.get("id", ""),
            identity_id=d.get("user_id", ""),
            identity_type="user",
            project_id="heaudit",
            tier=d.get("tier", ""),
            status=d.get("status", "active"),
            started_at=d.get("started_at", ""),
            expires_at=d.get("expires_at", ""),
            auto_renew=bool(d.get("auto_renew", False)),
            source=d.get("source", ""),
            created_at=d.get("created_at", ""),
            updated_at=d.get("updated_at", ""),
        )
