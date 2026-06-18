import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import time
import hashlib
import json
import threading
from datetime import datetime
from pathlib import Path

try:
    from fastapi import FastAPI, HTTPException, Query, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel
except ImportError:
    FastAPI = None
    HTTPException = Exception
    BaseModel = object
    Request = None

from heaudit.db import ComplianceDB
from heaudit.scanner import Scanner
from heaudit.template.generator import generate_template, list_templates
from heaudit.scheduler import ComplianceScheduler
from heaudit.notify import Notifier
from heaudit.auth import (hash_password, verify_password, create_token,
                           decode_token, generate_api_key, hash_api_key)
from heaudit.pay import create_wechat_order, verify_wechat_signature, query_wechat_order
from heaudit.subscription import (start_trial, activate_subscription,
                                   check_subscription_access, cancel_subscription,
                                   get_renewal_reminder, get_expiring_soon,
                                   admin_activate, TIER_NAMES, TIER_FEATURES,
                                   TIER_PRICES, TIER_PRICES_YEARLY)

app = None
if FastAPI:
    app = FastAPI(title="河审 Heaudit API", version="0.2.0",
                  description="中国微信小程序合规检查云平台 API")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

dashboard_dir = (Path(__file__).parent / "dashboard").resolve()
if app and dashboard_dir.is_dir():
    app.mount("/dashboard", StaticFiles(directory=str(dashboard_dir), html=True), name="dashboard")

db = ComplianceDB()
scanner = Scanner()
scheduler = ComplianceScheduler(db)
notifier = None  # 延迟初始化（需 SMTP 配置）


def _project_id(name: str, path: str) -> str:
    return hashlib.sha256(f"{name}:{os.path.abspath(path)}".encode()).hexdigest()[:16]


# ── Models ──

class ProjectCreate(BaseModel):
    name: str
    path: str
    category: str = ""
    email: str = ""


class NotifyConfig(BaseModel):
    smtp_host: str = "smtp.qq.com"
    smtp_port: int = 465
    sender_email: str = ""
    sender_password: str = ""


class TemplateRequest(BaseModel):
    project_path: str
    contact_email: str = "privacy@example.com"
    operator_name: str = "运营主体名称"


class UserRegister(BaseModel):
    email: str
    password: str
    display_name: str = ""


class UserLogin(BaseModel):
    email: str
    password: str


class CreateOrderRequest(BaseModel):
    tier: str
    yearly: bool = False


class CreateApiKeyRequest(BaseModel):
    name: str = ""


class AdminActivateRequest(BaseModel):
    user_id: str
    tier: str
    duration_days: int = 30


def _require_auth(request: Request) -> dict:
    if not FastAPI:
        return {}
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(401, "未登录。请先在仪表盘中登录。")
    token = auth_header[7:]
    try:
        return decode_token(token)
    except Exception:
        raise HTTPException(401, "登录已过期，请重新登录。")


def _require_admin(request: Request) -> dict:
    user = _require_auth(request)
    if user.get("role") != "admin":
        raise HTTPException(403, "需要管理员权限")
    return user


# ── Health ──

@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "version": "0.2.0",
        "projects": len(db.list_projects()),
        "timestamp": datetime.now().isoformat(),
    }


# ── Dashboard ──

@app.get("/api/dashboard")
def dashboard():
    projects = db.list_projects()
    items = []
    total_passed = 0
    total_failed = 0
    total_hard = 0
    for p in projects:
        latest = db.get_latest_scan(p["id"])
        if latest:
            items.append({
                "project_id": p["id"],
                "name": p["name"],
                "category": p["category"],
                "last_scan": latest["started_at"],
                "passed": latest["passed"],
                "failed": latest["failed"],
                "hard_blocks": latest["hard_blocks"],
                "score": latest["passed"] * 100 // max(latest["total_rules"], 1),
            })
            total_passed += latest["passed"]
            total_failed += latest["failed"]
            total_hard += latest["hard_blocks"]
        else:
            items.append({
                "project_id": p["id"],
                "name": p["name"],
                "category": p["category"],
                "last_scan": None,
                "passed": 0, "failed": 0, "hard_blocks": 0, "score": 0,
            })
    return {
        "projects": items,
        "summary": {
            "total_projects": len(projects),
            "total_passed": total_passed,
            "total_failed": total_failed,
            "total_hard_blocks": total_hard,
        },
        "timestamp": datetime.now().isoformat(),
    }


# ── Projects ──

@app.get("/api/projects")
def list_projects():
    return {"projects": db.list_projects()}


@app.post("/api/projects")
def create_project(req: ProjectCreate):
    pid = _project_id(req.name, req.path)
    if not os.path.isdir(req.path):
        raise HTTPException(400, f"项目路径不存在: {req.path}")
    db.upsert_project(pid, req.name, req.path, req.category)
    if req.email:
        db.upsert_project(pid, req.name, req.path, req.category, {"email": req.email})
    return {"project_id": pid, "name": req.name}


@app.get("/api/projects/{project_id}")
def get_project(project_id: str):
    p = db.get_project(project_id)
    if not p:
        raise HTTPException(404, "项目不存在")
    latest = db.get_latest_scan(project_id)
    p["latest_scan"] = latest
    return p


@app.delete("/api/projects/{project_id}")
def delete_project(project_id: str):
    db.delete_project(project_id)
    return {"deleted": project_id}


# ── Scanning ──

@app.post("/api/projects/{project_id}/scan")
def trigger_scan(project_id: str):
    p = db.get_project(project_id)
    if not p:
        raise HTTPException(404, "项目不存在")
    t0 = time.time()
    scan_id = db.create_scan(project_id)
    try:
        results = scanner.scan(p["path"])
        passed = [r for r in results if r.passed]
        failed = [r for r in results if not r.passed]
        hard = [r for r in failed if r.severity.value == "hard_block"]
        soft = [r for r in failed if r.severity.value == "soft_block"]
        duration_ms = int((time.time() - t0) * 1000)
        db.finish_scan(scan_id, len(results), len(passed), len(failed), len(hard), len(soft), duration_ms)
        for r in results:
            law = r.provenance.law if r.provenance else ""
            article = r.provenance.article if r.provenance else ""
            db.add_scan_result(scan_id, r.rule_id, r.passed, r.detail, r.severity.value, law, article, r.fix_hint)
        return {
            "scan_id": scan_id,
            "total": len(results),
            "passed": len(passed),
            "failed": len(failed),
            "hard_blocks": len(hard),
            "soft_blocks": len(soft),
            "score": len(passed) * 100 // max(len(results), 1),
            "duration_ms": duration_ms,
            "results": [r.to_dict() for r in results],
        }
    except Exception as e:
        duration_ms = int((time.time() - t0) * 1000)
        db.finish_scan(scan_id, 0, 0, 1, 1, 0, duration_ms)
        raise HTTPException(500, str(e))


@app.get("/api/projects/{project_id}/scans")
def scan_history(project_id: str, limit: int = Query(30, le=100)):
    return {"scans": db.get_scan_history(project_id, limit)}


@app.get("/api/projects/{project_id}/scans/{scan_id}")
def scan_detail(project_id: str, scan_id: int):
    results = db.get_scan_results(scan_id)
    return {"scan_id": scan_id, "results": results}


@app.get("/api/projects/{project_id}/trend")
def compliance_trend(project_id: str, days: int = Query(90, le=365)):
    return {"trend": db.get_compliance_trend(project_id, days)}


# ── Scheduler ──

_scheduler_started = False


@app.post("/api/scheduler/start")
def start_scheduler():
    global _scheduler_started
    projects = db.list_projects()
    for p in projects:
        scheduler.schedule_project_scan(p["id"])
    scheduler.schedule_regulation_check()
    scheduler.start()
    _scheduler_started = True
    return {"scheduler": "started", "projects_monitored": len(projects)}


@app.post("/api/scheduler/stop")
def stop_scheduler():
    global _scheduler_started
    scheduler.stop()
    _scheduler_started = False
    return {"scheduler": "stopped"}


@app.get("/api/scheduler/status")
def scheduler_status():
    return {"running": _scheduler_started, "jobs": len(scheduler._jobs)}


# ── Notifications ──

@app.post("/api/notify/configure")
def configure_notify(cfg: NotifyConfig):
    global notifier
    notifier = Notifier(cfg.smtp_host, cfg.smtp_port, cfg.sender_email, cfg.sender_password, db)
    return {"notifier": "configured"}


@app.post("/api/notify/summary/{project_id}")
def send_summary(project_id: str):
    if not notifier:
        raise HTTPException(400, "通知未配置。请先 POST /api/notify/configure")
    p = db.get_project(project_id)
    if not p:
        raise HTTPException(404, "项目不存在")
    config = __import__("json").loads(p.get("config_json", "{}"))
    email = config.get("email", "")
    if not email:
        raise HTTPException(400, "项目未设置通知邮箱")
    success = notifier.send_compliance_summary(email, project_id, p["name"])
    return {"sent": success, "to": email}


# ── Auth ──

@app.post("/api/auth/register")
def auth_register(req: UserRegister):
    existing = db.get_user_by_email(req.email)
    if existing:
        raise HTTPException(409, "该邮箱已注册")
    if len(req.password) < 6:
        raise HTTPException(400, "密码至少6位")
    user_id = db.create_user(req.email, hash_password(req.password), req.display_name or req.email.split("@")[0])
    token = create_token(user_id, req.email, "user")
    return {"token": token, "user": {"id": user_id, "email": req.email, "role": "user"}}


@app.post("/api/auth/login")
def auth_login(req: UserLogin):
    user = db.get_user_by_email(req.email)
    if not user or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(401, "邮箱或密码错误")
    token = create_token(user["id"], user["email"], user["role"])
    return {"token": token, "user": {"id": user["id"], "email": user["email"], "role": user["role"],
                                       "display_name": user["display_name"]}}


@app.get("/api/auth/me")
def auth_me(request: Request):
    user = _require_auth(request)
    access = check_subscription_access(db, user["sub"])
    return {"user": user, "subscription": access}


@app.post("/api/auth/api-keys")
def create_api_key(request: Request, req: CreateApiKeyRequest):
    user = _require_auth(request)
    full_key, key_hash, key_prefix = generate_api_key()
    key_id = db.create_api_key(user["sub"], key_hash, key_prefix, req.name)
    return {"id": key_id, "key": full_key, "prefix": key_prefix, "name": req.name,
            "warning": "API Key 仅显示一次，请立即复制保存。"}


@app.get("/api/auth/api-keys")
def list_api_keys(request: Request):
    user = _require_auth(request)
    return {"api_keys": db.list_api_keys(user["sub"])}


@app.delete("/api/auth/api-keys/{key_id}")
def revoke_api_key(request: Request, key_id: str):
    user = _require_auth(request)
    keys = db.list_api_keys(user["sub"])
    if not any(k["id"] == key_id for k in keys):
        raise HTTPException(404, "API Key 不存在")
    db.revoke_api_key(key_id)
    return {"revoked": key_id}


# ── Payment ──

@app.post("/api/pay/create-order")
def create_order(request: Request, req: CreateOrderRequest):
    user = _require_auth(request)
    if req.tier not in TIER_NAMES or req.tier == "sentinel":
        raise HTTPException(400, f"无效的档位: {req.tier}")

    result = create_wechat_order(user["sub"], req.tier, req.yearly)
    if not result.get("available"):
        order_id = db.create_order(user["sub"], req.tier, 0, "admin_manual")
        return {"order_id": order_id, "payment_method": "unavailable",
                "message": "订阅功能即将开放，请先联系管理员手动激活（微信商户配置中）。"}

    if "error" in result:
        order_id = db.create_order(user["sub"], req.tier, 0, "wechat_native",
                                   wechat_out_trade_no=result.get("out_trade_no"))
        raise HTTPException(500, f"微信支付下单失败: {result['error']}")

    amount = TIER_PRICES_YEARLY.get(req.tier) if req.yearly else TIER_PRICES.get(req.tier, 0)
    order_id = db.create_order(user["sub"], req.tier, amount, "wechat_native",
                               wechat_out_trade_no=result["out_trade_no"],
                               wechat_code_url=result.get("code_url"))
    return {"order_id": order_id, "code_url": result.get("code_url"),
            "out_trade_no": result["out_trade_no"], "payment_method": "wechat_native"}


@app.get("/api/pay/order/{order_id}")
def get_order(request: Request, order_id: str):
    user = _require_auth(request)
    order = db.get_order(order_id)
    if not order or order["user_id"] != user["sub"]:
        raise HTTPException(404, "订单不存在")
    return {"order": order}


@app.post("/api/pay/wechat-callback")
async def wechat_callback(request: Request):
    body = (await request.body()).decode("utf-8")
    headers = dict(request.headers)
    if not verify_wechat_signature(headers, body):
        raise HTTPException(400, "签名验证失败")

    try:
        data = json.loads(body)
        out_trade_no = data.get("out_trade_no")
        trade_state = data.get("trade_state")

        order = db.get_order_by_wechat(out_trade_no)
        if not order:
            return {"code": "SUCCESS", "message": "OK"}

        if trade_state == "SUCCESS":
            db.update_order(order["id"], payment_status="paid",
                            paid_at=datetime.now().isoformat(timespec="seconds"))
            activate_subscription(db, order["user_id"], order["id"])
        elif trade_state in ("CLOSED", "REVOKED", "PAYERROR"):
            db.update_order(order["id"], payment_status="expired")
    except Exception as e:
        print(f"[WARN] 微信回调处理异常: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc(file=sys.stderr)
    return {"code": "SUCCESS", "message": "OK"}


@app.get("/api/pay/orders")
def list_orders(request: Request):
    user = _require_auth(request)
    return {"orders": db.list_orders(user["sub"])}


# ── Subscription ──

@app.get("/api/subscription/me")
def subscription_me(request: Request):
    user = _require_auth(request)
    access = check_subscription_access(db, user["sub"])
    reminder = get_renewal_reminder(db, user["sub"])
    return {"subscription": access, "renewal_reminder": reminder,
            "tier_names": TIER_NAMES, "tier_features": TIER_FEATURES}


@app.post("/api/subscription/start-trial")
def subscription_start_trial(request: Request):
    user = _require_auth(request)
    result = start_trial(db, user["sub"])
    if result["ok"]:
        return result
    raise HTTPException(400, result.get("error", "试用激活失败"))


@app.post("/api/subscription/cancel")
def subscription_cancel(request: Request):
    user = _require_auth(request)
    result = cancel_subscription(db, user["sub"])
    if result["ok"]:
        return result
    raise HTTPException(400, result.get("error", "取消失败"))


@app.get("/api/subscription/renewal-reminder")
def subscription_reminder(request: Request):
    user = _require_auth(request)
    return get_renewal_reminder(db, user["sub"])


# ── Admin ──

@app.post("/api/admin/activate-subscription")
def admin_activate_subscription(request: Request, req: AdminActivateRequest):
    _require_admin(request)
    result = admin_activate(db, req.user_id, req.tier, req.duration_days)
    if result["ok"]:
        return result
    raise HTTPException(400, result.get("error", "激活失败"))


@app.get("/api/admin/users")
def admin_list_users(request: Request):
    _require_admin(request)
    users = db.list_users()
    return {"users": users}


@app.get("/api/admin/stats")
def admin_stats(request: Request):
    _require_admin(request)
    return db.admin_stats()


@app.get("/api/admin/expiring-subscriptions")
def admin_expiring(request: Request, days: int = 5):
    _require_admin(request)
    return {"expiring": get_expiring_soon(db, days)}


# ── Templates ──

@app.get("/api/templates")
def list_available_templates():
    return {"templates": list_templates()}


@app.post("/api/generate/{template_type}")
def generate(template_type: str, req: TemplateRequest):
    try:
        output = generate_template(template_type, req.project_path,
                                   contact_email=req.contact_email,
                                   operator_name=req.operator_name)
        return {"generated": template_type, "output": output}
    except ValueError as e:
        raise HTTPException(400, str(e))


# ── Startup ──

def _renewal_reminder_loop():
    while True:
        time.sleep(86400)
        try:
            expiring = get_expiring_soon(db, days=5)
            for sub in expiring:
                user = db.get_user(sub["user_id"])
                if user:
                    db.add_notification(
                        "__system__", "renewal_reminder",
                        "订阅即将到期",
                        f"{user['email']} 的 {TIER_NAMES.get(sub['tier'], sub['tier'])} 订阅将在 {sub['expires_at'][:10]} 到期。"
                    )
        except Exception as e:
            print(f"[WARN] 续费提醒检查异常: {e}", file=sys.stderr)


def start_server(host: str = "0.0.0.0", port: int = 8123):
    if not FastAPI:
        raise ImportError("请安装 FastAPI: pip install fastapi uvicorn")
    t = threading.Thread(target=_renewal_reminder_loop, daemon=True)
    t.start()
    import uvicorn
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    print("启动 河审 Heaudit API 服务...")
    print("API 文档: http://localhost:8123/docs")
    start_server()
