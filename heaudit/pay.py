import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

"""Heaudit 支付层 — 委托 payment_sdk。保持向后兼容的函数签名。"""
import sys as _sys
import os as _os

_sys.path.insert(0, _os.path.join(_os.path.dirname(__file__), "..", "..", "shared-skills-tools"))
from payment_sdk._providers._wechat_native import WeChatNativeProvider
from payment_sdk._providers._wechat_base import wechat_configured, _load_wechat_config
from payment_sdk._config import get_project_config
from payment_sdk._models import Identity

_provider = WeChatNativeProvider()
_config = get_project_config("heaudit")


def create_wechat_order(user_id: str, tier: str, yearly: bool = False) -> dict:
    """向后兼容：创建微信支付订单。返回 dict 含 available/code_url/out_trade_no。"""
    result = _provider.create_order(
        _config, Identity(id=user_id, type="user"), tier, yearly)
    return {
        "available": result.success or result.payment_method == "wechat_native",
        "code_url": result.code_url,
        "out_trade_no": result.provider_order_id,
        "error": result.message if not result.success else None,
    }


def verify_wechat_signature(headers: dict, body: str) -> bool:
    """向后兼容：验证微信支付回调签名。"""
    return _provider.verify_callback(_config, headers, body).verified


def query_wechat_order(out_trade_no: str) -> dict:
    """向后兼容：查询微信支付订单状态。"""
    result = _provider.query_order(_config, out_trade_no)
    if result.success:
        return {"trade_state": result.status, "transaction_id": result.provider_transaction_id}
    return {"error": result.message}
