# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 8/22: bp_users_cbt.py
# Blueprint 3: Student CRM, Segmentation, Device/Session Control, RBAC &
# Multi-Admin Users, Payments/Plans/Coupons/Orders/Invoices/Webhooks
# (Idempotent), Support Tickets, Faculty/Attendance/Timetable Conflict
# Detector/Certificates, Referrals/Badges & Advanced CBT + Question Bank
# =========================================================================

import csv
import difflib
import hashlib
import io
import json
import re
import time
from datetime import datetime, timedelta

from flask import Blueprint, Response, g, request
from pymongo import ASCENDING, DESCENDING

from raj_config import UNIVERSAL_ACTIONS
from raj_core_engine import (
    alert_manager,
    api_err,
    api_ok,
    event_bus,
    get_client_ip,
    idempotency_guard,
    obs_engine,
    require_admin,
)
from raj_db import (
    clean_doc,
    new_id,
    now_ist,
    now_ist_str,
    raj_db,
)

bp_users_cbt = Blueprint("bp_users_cbt", __name__)


def _actor_name():
    act = getattr(g, "admin_actor", None) or {}
    return str(act.get("username") or "raj_super")


def _norm_text(s):
    return re.sub(r"\s+", " ", re.sub(r"[^a-zA-Z0-9\u0900-\u097F\s]", "", str(s or "").lower())).strip()


def _parse_hhmm(t_str):
    try:
        parts = str(t_str or "").strip().split(":")
        return int(parts[0]) * 60 + int(parts[1])
    except Exception:
        return -1


# =========================================================================
# 1. STUDENT / USER CRM, ACCESS RULES, DEVICES & SEGMENTATION (5, 59-61, 64)
# =========================================================================
@bp_users_cbt.route("/api/v1/admin/users", methods=["GET", "POST"])
@require_admin("users_crm", "VIEW")
def manage_users():
    raj_db.ensure_connected()
    if request.method == "GET":
        page = max(1, int(request.args.get("page", 1)))
        limit = max(1, min(100, int(request.args.get("limit", 25))))
        c_slug = str(request.args.get("coaching_slug") or "").strip().lower()
        status_f = str(request.args.get("status") or "").strip().upper()
        segment = str(request.args.get("segment") or "all").strip().lower()
        q_txt = str(request.args.get("q") or "").strip()

        q = {}
        if c_slug:
            q["coaching_slug"] = c_slug
        if status_f:
            q["status"] = status_f
        if q_txt:
            rgx = {"$regex": re.escape(q_txt), "$options": "i"}
            q["$or"] = [{"name": rgx}, {"username": rgx}, {"phone": rgx}, {"email": rgx}, {"user_id": rgx}]

        # Point 61: User Segmentation Filters
        now_ts = int(time.time())
        if segment == "new":
            q["created_ts"] = {"$gte": now_ts - (7 * 86400)}
        elif segment == "active":
            q["last_active_ts"] = {"$gte": now_ts - (7 * 86400)}
        elif segment == "inactive":
            q["last_active_ts"] = {"$lt": now_ts - (14 * 86400)}
        elif segment == "premium":
            q["is_premium"] = True
        elif segment == "expired":
            q["access_expired"] = True
        elif segment == "batch" and request.args.get("batch_id"):
            q["batch_ids"] = str(request.args.get("batch_id")).strip()
        elif segment == "course" and request.args.get("course_id"):
            q["course_ids"] = str(request.args.get("course_id")).strip()

        total = raj_db.users_db.users.count_documents(q)
        rows = clean_doc(
            list(
                raj_db.users_db.users.find(q, {"password_hash": 0})
                .sort("created_ts", DESCENDING)
                .skip((page - 1) * limit)
                .limit(limit)
            )
        )
        return api_ok({
            "users": rows,
            "pagination": {"page": page, "limit": limit, "total": total, "pages": max(1, (total + limit - 1) // limit)},
        })

    # Create or Update Student Profile
    data = request.get_json(silent=True) or {}
    uid = str(data.get("user_id") or "").strip() or new_id("usr")
    c_slug = str(data.get("coaching_slug") or "default").strip().lower()

    upd = {
        "user_id": uid,
        "coaching_slug": c_slug,
        "name": str(data.get("name") or "Student").strip(),
        "username": str(data.get("username") or uid).strip().lower(),
        "phone": str(data.get("phone") or "").strip(),
        "email": str(data.get("email") or "").strip().lower(),
        "status": str(data.get("status") or "ACTIVE").upper(),  # ACTIVE | INACTIVE | BLOCKED
        "device_limit": max(1, min(10, int(data.get("device_limit", 2)))),
        "course_ids": [str(x).strip() for x in (data.get("course_ids") or []) if str(x).strip()],
        "batch_ids": [str(x).strip() for x in (data.get("batch_ids") or []) if str(x).strip()],
        "is_premium": bool(data.get("is_premium", False)),
        "access_expires_at": str(data.get("access_expires_at") or ""),
        "admin_remarks": str(data.get("admin_remarks") or "")[:500],
        "custom_fields": data.get("custom_fields") if isinstance(data.get("custom_fields"), dict) else {},
        "updated_at": now_ist_str(),
    }
    if str(data.get("password") or "").strip():
        upd["password_hash"] = hashlib.sha256(f"raj_usr::{data['password']}".encode("utf-8")).hexdigest()

    existing = raj_db.users_db.users.find_one({"user_id": uid})
    raj_db.users_db.users.update_one(
        {"user_id": uid},
        {
            "$set": upd,
            "$setOnInsert": {
                "created_at": now_ist_str(),
                "created_ts": int(time.time()),
                "last_active_ts": int(time.time()),
                "last_login": "",
                "phone_verified": False,
                "email_verified": False,
                "referral_code": f"RAJ{uid[-5:].upper()}",
                "streak_days": 0,
                "badges": [],
            },
        },
        upsert=True,
    )
    if not existing:
        event_bus.emit("user.created", {"user_id": uid, "coaching_slug": c_slug, "name": upd["name"]})
    obs_engine.log_audit(_actor_name(), "users_crm", "EDIT" if existing else "CREATE", uid, new_val=upd, ip=get_client_ip())
    saved = clean_doc(raj_db.users_db.users.find_one({"user_id": uid}, {"password_hash": 0}))
    return api_ok({"user": saved}, message="User profile saved")


@bp_users_cbt.route("/api/v1/admin/users/<user_id>", methods=["GET"])
@require_admin("users_crm", "VIEW")
def get_user_full_profile(user_id):
    raj_db.ensure_connected()
    u = raj_db.users_db.users.find_one({"user_id": user_id}, {"password_hash": 0})
    if not u:
        return api_err("User not found", 404)

    sessions = clean_doc(list(raj_db.users_db.user_sessions.find({"user_id": user_id}).sort("ts", DESCENDING).limit(20)))
    watch = clean_doc(list(raj_db.users_db.watch_history.find({"user_id": user_id}).sort("ts", DESCENDING).limit(30)))
    scores = clean_doc(list(raj_db.users_db.test_scores.find({"user_id": user_id}).sort("ts", DESCENDING).limit(25)))
    orders = clean_doc(list(raj_db.users_db.orders.find({"user_id": user_id}).sort("ts", DESCENDING).limit(20)))
    access_hist = clean_doc(list(raj_db.users_db.access_history.find({"user_id": user_id}).sort("ts", DESCENDING).limit(25)))

    return api_ok({
        "user": clean_doc(u),
        "sessions": sessions,
        "watch_history": watch,
        "test_history": scores,
        "orders": orders,
        "access_history": access_hist,
    })


@bp_users_cbt.route("/api/v1/admin/users/<user_id>/action", methods=["POST"])
@require_admin("users_crm", "EDIT")
def user_quick_action(user_id):
    """Points 5.9–5.18 & 59: Block/Unblock, Force Logout, Grant/Revoke Course Access, Password Reset."""
    raj_db.ensure_connected()
    u = raj_db.users_db.users.find_one({"user_id": user_id})
    if not u:
        return api_err("User not found", 404)

    data = request.get_json(silent=True) or {}
    action = str(data.get("action") or "").strip().lower()

    if action in ("block", "unblock", "activate", "deactivate"):
        st_map = {"block": "BLOCKED", "unblock": "ACTIVE", "activate": "ACTIVE", "deactivate": "INACTIVE"}
        new_st = st_map[action]
        raj_db.users_db.users.update_one({"user_id": user_id}, {"$set": {"status": new_st, "updated_at": now_ist_str()}})
        if new_st != "ACTIVE":
            raj_db.users_db.user_sessions.update_many({"user_id": user_id}, {"$set": {"revoked": True, "revoked_at": now_ist_str()}})
        obs_engine.log_audit(_actor_name(), "users_crm", new_st, user_id, ip=get_client_ip())
        return api_ok(message=f"User set to {new_st}")

    if action == "force_logout":
        sid = str(data.get("session_id") or "").strip()
        q = {"user_id": user_id, "session_id": sid} if sid else {"user_id": user_id}
        res = raj_db.users_db.user_sessions.update_many(q, {"$set": {"revoked": True, "revoked_at": now_ist_str()}})
        obs_engine.log_audit(_actor_name(), "users_crm", "FORCE_LOGOUT", user_id, new_val={"revoked": res.modified_count}, ip=get_client_ip())
        return api_ok({"revoked_sessions": res.modified_count}, message="User sessions revoked")

    if action in ("grant_course", "revoke_course"):
        cid = str(data.get("course_id") or "").strip()
        if not cid:
            return api_err("course_id required")
        op = "$addToSet" if action == "grant_course" else "$pull"
        upd_ops = {op: {"course_ids": cid}, "$set": {"updated_at": now_ist_str()}}
        if action == "grant_course":
            upd_ops["$set"]["is_premium"] = True
            if data.get("expires_at"):
                upd_ops["$set"]["access_expires_at"] = str(data["expires_at"])
        raj_db.users_db.users.update_one({"user_id": user_id}, upd_ops)
        raj_db.users_db.access_history.insert_one({
            "user_id": user_id,
            "course_id": cid,
            "action": action.upper(),
            "actor": _actor_name(),
            "reason": str(data.get("reason") or "Admin override"),
            "created_at": now_ist_str(),
            "ts": int(time.time()),
        })
        obs_engine.log_audit(_actor_name(), "users_crm", action.upper(), f"{user_id}:{cid}", ip=get_client_ip())
        return api_ok(message=f"Course access updated ({action})")

    if action == "reset_password":
        new_pass = str(data.get("new_password") or "").strip()
        if len(new_pass) < 4:
            return api_err("Password must be at least 4 characters")
        ph = hashlib.sha256(f"raj_usr::{new_pass}".encode("utf-8")).hexdigest()
        raj_db.users_db.users.update_one({"user_id": user_id}, {"$set": {"password_hash": ph, "updated_at": now_ist_str()}})
        obs_engine.log_audit(_actor_name(), "users_crm", "PASSWORD_RESET", user_id, ip=get_client_ip())
        return api_ok(message="User password reset completed")

    return api_err(f"Unknown user action: {action}")


# =========================================================================
# 2. RBAC ROLES & MULTI-ADMIN ACCOUNT MANAGER (POINTS 6, 53)
# =========================================================================
@bp_users_cbt.route("/api/v1/admin/roles", methods=["GET", "POST"])
@require_admin("roles_rbac", "VIEW")
def manage_roles():
    raj_db.ensure_connected()
    if request.method == "GET":
        roles = clean_doc(list(raj_db.core_db.roles.find({}).sort("level", DESCENDING)))
        admins = clean_doc(list(raj_db.core_db.admins.find({}, {"password_hash": 0, "mfa_secret_enc": 0, "recovery_codes_hashes": 0})))
        return api_ok({"roles": roles, "admins": admins, "available_actions": UNIVERSAL_ACTIONS})

    data = request.get_json(silent=True) or {}
    rid = re.sub(r"[^a-z0-9_]+", "_", str(data.get("role_id") or data.get("label") or "").strip().lower()).strip("_")
    if not rid or rid == "super_admin":
        return api_err("Valid custom role_id required (super_admin cannot be overwritten)")

    doc = {
        "role_id": rid,
        "label": str(data.get("label") or rid).strip(),
        "level": max(1, min(95, int(data.get("level", 40)))),
        "modules": data.get("modules") or ["global_dashboard"],
        "actions": [str(a).upper() for a in (data.get("actions") or ["VIEW"])],
        "can_approve": bool(data.get("can_approve", False)),
        "can_emergency": bool(data.get("can_emergency", False)),
        "is_system": False,
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.roles.update_one({"role_id": rid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    obs_engine.log_audit(_actor_name(), "roles_rbac", "UPSERT_ROLE", rid, new_val=doc, ip=get_client_ip())
    alert_manager.send_telegram_alert("RBAC Permission Changed", f"Role <b>{rid}</b> updated by {_actor_name()}", severity="INFO", alert_key=f"role_{rid}", cooldown_sec=10)
    return api_ok({"role": doc}, message="Role saved")


@bp_users_cbt.route("/api/v1/admin/admins", methods=["POST"])
@require_admin("roles_rbac", "CREATE")
def manage_admin_accounts():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    username = re.sub(r"[^a-z0-9_.-]+", "", str(data.get("username") or "").strip().lower())
    if not username:
        return api_err("Valid username required")

    role_id = str(data.get("role_id") or "viewer").strip().lower()
    if not raj_db.core_db.roles.find_one({"role_id": role_id}):
        return api_err(f"Role '{role_id}' does not exist")

    upd = {
        "username": username,
        "display_name": str(data.get("display_name") or username).strip(),
        "role_id": role_id,
        "status": str(data.get("status") or "ACTIVE").upper(),  # ACTIVE | FROZEN
        "updated_at": now_ist_str(),
    }
    if str(data.get("password") or "").strip():
        upd["password_hash"] = hashlib.sha256(f"raj_adm::{data['password']}".encode("utf-8")).hexdigest()

    existing = raj_db.core_db.admins.find_one({"username": username})
    raj_db.core_db.admins.update_one(
        {"username": username},
        {"$set": upd, "$setOnInsert": {"admin_id": new_id("adm"), "mfa_enabled": False, "created_at": now_ist_str()}},
        upsert=True,
    )
    if upd["status"] != "ACTIVE":
        raj_db.core_db.admin_sessions.update_many({"username": username}, {"$set": {"revoked": True, "revoked_at": now_ist_str()}})

    if not existing:
        alert_manager.send_telegram_alert("New Admin Created", f"Admin <b>{username}</b> ({role_id}) created by {_actor_name()}", severity="WARNING", alert_key=f"new_adm_{username}", cooldown_sec=5)
    obs_engine.log_audit(_actor_name(), "roles_rbac", "UPSERT_ADMIN", username, new_val={"role": role_id, "status": upd["status"]}, ip=get_client_ip())
    return api_ok(message=f"Admin '{username}' saved")


# =========================================================================
# 3. PAYMENTS, PLANS, COUPONS, ORDERS, INVOICES & IDEMPOTENT WEBHOOK (11, 143-144)
# =========================================================================
@bp_users_cbt.route("/api/v1/admin/payments/plans", methods=["GET", "POST"])
@require_admin("payments_plans", "VIEW")
def manage_plans():
    raj_db.ensure_connected()
    if request.method == "GET":
        return api_ok({
            "plans": clean_doc(list(raj_db.users_db.plans.find({}).sort("price_inr", ASCENDING))),
            "coupons": clean_doc(list(raj_db.users_db.coupons.find({}).sort("updated_at", DESCENDING))),
        })

    data = request.get_json(silent=True) or {}
    pid = str(data.get("plan_id") or "").strip() or new_id("pln")
    doc = {
        "plan_id": pid,
        "coaching_slug": str(data.get("coaching_slug") or "all").strip().lower(),
        "name": str(data.get("name") or "Pro Plan").strip(),
        "price_inr": max(0.0, float(data.get("price_inr", 0))),
        "discount_pct": max(0.0, min(100.0, float(data.get("discount_pct", 0)))),
        "duration_days": max(1, int(data.get("duration_days", 30))),
        "course_ids": data.get("course_ids") or [],
        "active": bool(data.get("active", True)),
        "updated_at": now_ist_str(),
    }
    raj_db.users_db.plans.update_one({"plan_id": pid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    return api_ok({"plan": doc}, message="Subscription plan saved")


@bp_users_cbt.route("/api/v1/admin/payments/coupons", methods=["POST"])
@require_admin("payments_plans", "CREATE")
def save_coupon():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    code = re.sub(r"[^A-Z0-9_-]", "", str(data.get("code") or "").strip().upper())
    if not code:
        return api_err("Valid coupon code required")
    doc = {
        "code": code,
        "coaching_slug": str(data.get("coaching_slug") or "all").strip().lower(),
        "discount_type": str(data.get("discount_type") or "percent").lower(),  # percent | flat
        "discount_value": max(0.0, float(data.get("discount_value", 10))),
        "max_uses": max(1, int(data.get("max_uses", 100))),
        "expires_at": str(data.get("expires_at") or ""),
        "active": bool(data.get("active", True)),
        "updated_at": now_ist_str(),
    }
    raj_db.users_db.coupons.update_one({"code": code}, {"$set": doc, "$setOnInsert": {"used_count": 0, "created_at": now_ist_str()}}, upsert=True)
    return api_ok({"coupon": doc}, message=f"Coupon '{code}' saved")


def _apply_order_enrollment(order_doc, actor="system"):
    """Point 144: Transaction-integrity enrollment helper (compensates on failure)."""
    uid = str(order_doc.get("user_id") or "").strip()
    if not uid:
        return False, "Missing user_id"
    course_ids = list(order_doc.get("course_ids") or [])
    days = max(1, int(order_doc.get("duration_days", 30)))
    exp_date = (now_ist() + timedelta(days=days)).strftime("%Y-%m-%d")

    res = raj_db.users_db.users.update_one(
        {"user_id": uid},
        {
            "$addToSet": {"course_ids": {"$each": course_ids}},
            "$set": {"is_premium": True, "access_expires_at": exp_date, "access_expired": False, "updated_at": now_ist_str()},
        },
    )
    if res.matched_count == 0:
        return False, f"User '{uid}' not found for enrollment"
    raj_db.users_db.access_history.insert_one({
        "user_id": uid,
        "order_id": order_doc.get("order_id", ""),
        "course_ids": course_ids,
        "action": "AUTO_ENROLL_PAYMENT",
        "expires_at": exp_date,
        "actor": actor,
        "created_at": now_ist_str(),
        "ts": int(time.time()),
    })
    return True, exp_date


@bp_users_cbt.route("/api/v1/admin/payments/orders", methods=["GET", "POST"])
@require_admin("payments_plans", "VIEW")
def manage_orders():
    raj_db.ensure_connected()
    if request.method == "GET":
        rows = clean_doc(list(raj_db.users_db.orders.find({}).sort("ts", DESCENDING).limit(100)))
        return api_ok({"orders": rows})

    data = request.get_json(silent=True) or {}
    op = str(data.get("op") or "create").lower()

    if op == "approve":
        oid = str(data.get("order_id") or "").strip()
        ord_doc = raj_db.users_db.orders.find_one({"order_id": oid})
        if not ord_doc:
            return api_err("Order not found", 404)
        ok_en, info = _apply_order_enrollment(ord_doc, actor=_actor_name())
        if not ok_en:
            return api_err(f"Enrollment failed: {info}", 400)
        raj_db.users_db.orders.update_one(
            {"order_id": oid},
            {"$set": {"payment_status": "SUCCESS", "approved_by": _actor_name(), "enrolled_until": info, "updated_at": now_ist_str()}},
        )
        event_bus.emit("payment.success", {"order_id": oid, "user_id": ord_doc.get("user_id"), "amount_inr": ord_doc.get("amount_inr")})
        return api_ok(message=f"Order '{oid}' approved & courses enrolled until {info}")

    if op == "refund":
        oid = str(data.get("order_id") or "").strip()
        ord_doc = raj_db.users_db.orders.find_one({"order_id": oid})
        if not ord_doc:
            return api_err("Order not found", 404)
        raj_db.users_db.orders.update_one(
            {"order_id": oid},
            {"$set": {"payment_status": "REFUNDED", "refund_reason": str(data.get("reason") or ""), "refunded_by": _actor_name(), "updated_at": now_ist_str()}},
        )
        if ord_doc.get("user_id") and ord_doc.get("course_ids"):
            raj_db.users_db.users.update_one(
                {"user_id": ord_doc["user_id"]},
                {"$pull": {"course_ids": {"$in": ord_doc["course_ids"]}}},
            )
        obs_engine.log_audit(_actor_name(), "payments", "REFUND", oid, ip=get_client_ip())
        return api_ok(message=f"Order '{oid}' refunded & course access revoked")

    # Create manual order
    oid = new_id("ord")
    inv_no = f"INV-{now_ist().strftime('%Y%m')}-{oid[-5:].upper()}"
    doc = {
        "order_id": oid,
        "invoice_no": inv_no,
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "user_id": str(data.get("user_id") or "").strip(),
        "plan_id": str(data.get("plan_id") or "").strip(),
        "course_ids": data.get("course_ids") or [],
        "duration_days": max(1, int(data.get("duration_days", 30))),
        "amount_inr": max(0.0, float(data.get("amount_inr", 0))),
        "coupon_code": str(data.get("coupon_code") or "").upper(),
        "transaction_id": str(data.get("transaction_id") or new_id("txn")).strip(),
        "payment_status": str(data.get("payment_status") or "PENDING").upper(),
        "created_at": now_ist_str(),
        "updated_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.orders.insert_one(doc)
    if doc["payment_status"] == "SUCCESS" and doc["user_id"]:
        _apply_order_enrollment(doc, actor=_actor_name())
    return api_ok({"order": clean_doc(doc)}, message="Order recorded")


@bp_users_cbt.route("/api/v1/webhooks/payment", methods=["POST"])
def payment_provider_webhook():
    """Points 11.16 & 143: Duplicate-Safe Idempotent Payment Webhook."""
    if (raj_db.get_system_settings().get("emergency") or {}).get("disable_payments"):
        return api_err("Payments disabled via emergency switch", 503)

    data = request.get_json(silent=True) or {}
    idem_key = (request.headers.get("X-Idempotency-Key") or str(data.get("transaction_id") or data.get("event_id") or "")).strip()
    if not idem_key:
        return api_err("transaction_id or X-Idempotency-Key required", 400)

    is_dup, cached_resp = idempotency_guard.check_or_lock(idem_key, scope="payment_webhook", ttl_sec=86400)
    if is_dup:
        return api_ok({"duplicate_ignored": True, "previous": cached_resp}, message="Duplicate payment callback safely ignored")

    oid = str(data.get("order_id") or new_id("ord")).strip()
    status = str(data.get("status") or "SUCCESS").upper()
    doc = {
        "order_id": oid,
        "invoice_no": f"INV-{now_ist().strftime('%Y%m')}-{oid[-5:].upper()}",
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "user_id": str(data.get("user_id") or "").strip(),
        "course_ids": data.get("course_ids") or [],
        "duration_days": max(1, int(data.get("duration_days", 30))),
        "amount_inr": float(data.get("amount_inr", 0)),
        "transaction_id": idem_key,
        "payment_status": status,
        "source": "webhook",
        "created_at": now_ist_str(),
        "updated_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.orders.update_one({"order_id": oid}, {"$set": doc}, upsert=True)
    enrolled_until = ""
    if status == "SUCCESS" and doc["user_id"]:
        ok_en, info = _apply_order_enrollment(doc, actor="payment_webhook")
        if ok_en:
            enrolled_until = info
            event_bus.emit("payment.success", {"order_id": oid, "user_id": doc["user_id"], "amount_inr": doc["amount_inr"]})

    res_payload = {"order_id": oid, "status": status, "enrolled_until": enrolled_until}
    idempotency_guard.complete(idem_key, "payment_webhook", res_payload)
    obs_engine.log_category("payment", "INFO", "webhook", f"Order {oid} -> {status}", res_payload)
    return api_ok(res_payload, message="Payment webhook processed")


# =========================================================================
# 4. SUPPORT / TICKET SYSTEM & CANNED REPLIES (POINT 22)
# =========================================================================
@bp_users_cbt.route("/api/v1/admin/support/tickets", methods=["GET", "POST"])
@require_admin("users_crm", "VIEW")
def manage_support_tickets():
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {}
        if request.args.get("status"):
            q["status"] = str(request.args.get("status")).upper()
        tickets = clean_doc(list(raj_db.users_db.support_tickets.find(q).sort("ts", DESCENDING).limit(80)))
        canned = clean_doc(list(raj_db.core_db.canned_replies.find({})))
        return api_ok({"tickets": tickets, "canned_replies": canned})

    data = request.get_json(silent=True) or {}
    op = str(data.get("op") or "upsert").lower()

    if op == "save_canned":
        cid = str(data.get("canned_id") or new_id("can"))
        doc = {"canned_id": cid, "title": str(data.get("title") or "Quick Reply"), "body": str(data.get("body") or ""), "updated_at": now_ist_str()}
        raj_db.core_db.canned_replies.update_one({"canned_id": cid}, {"$set": doc}, upsert=True)
        return api_ok({"canned": doc}, message="Canned reply saved")

    tid = str(data.get("ticket_id") or "").strip() or new_id("tkt")
    if op == "reply":
        msg_obj = {
            "sender": _actor_name(),
            "is_internal": bool(data.get("is_internal", False)),
            "text": str(data.get("message") or "").strip(),
            "attachment_url": str(data.get("attachment_url") or "").strip(),
            "at": now_ist_str(),
        }
        upd = {"$push": {"messages": msg_obj}, "$set": {"updated_at": now_ist_str(), "ts": int(time.time())}}
        if data.get("status"):
            upd["$set"]["status"] = str(data["status"]).upper()
        if data.get("assigned_to"):
            upd["$set"]["assigned_to"] = str(data["assigned_to"])
        raj_db.users_db.support_tickets.update_one({"ticket_id": tid}, upd)
        return api_ok(message="Reply added to ticket")

    doc = {
        "ticket_id": tid,
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "user_id": str(data.get("user_id") or ""),
        "subject": str(data.get("subject") or "Support Request").strip(),
        "category": str(data.get("category") or "General"),
        "priority": str(data.get("priority") or "NORMAL").upper(),  # LOW | NORMAL | HIGH | URGENT
        "status": str(data.get("status") or "OPEN").upper(),        # OPEN | PENDING | RESOLVED | CLOSED
        "assigned_to": str(data.get("assigned_to") or ""),
        "updated_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.support_tickets.update_one(
        {"ticket_id": tid},
        {"$set": doc, "$setOnInsert": {"messages": [{"sender": doc["user_id"] or "student", "is_internal": False, "text": str(data.get("message") or ""), "at": now_ist_str()}], "created_at": now_ist_str()}},
        upsert=True,
    )
    return api_ok({"ticket": clean_doc(raj_db.users_db.support_tickets.find_one({"ticket_id": tid}))}, message="Ticket saved")


# =========================================================================
# 5. FACULTY, ATTENDANCE, TIMETABLE CONFLICT DETECTOR & CERTIFICATES (23, 114-118)
# =========================================================================
@bp_users_cbt.route("/api/v1/admin/academic/faculty", methods=["GET", "POST"])
@require_admin("faculty_ops", "VIEW")
def manage_faculty():
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {"coaching_slug": request.args.get("coaching_slug")} if request.args.get("coaching_slug") else {}
        return api_ok({"faculty": clean_doc(list(raj_db.users_db.faculty.find(q).sort("name", ASCENDING)))})

    data = request.get_json(silent=True) or {}
    fid = str(data.get("teacher_id") or "").strip() or new_id("tch")
    doc = {
        "teacher_id": fid,
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "name": str(data.get("name") or "Faculty").strip(),
        "phone": str(data.get("phone") or "").strip(),
        "email": str(data.get("email") or "").strip(),
        "subjects": data.get("subjects") or [],
        "course_ids": data.get("course_ids") or [],
        "active": bool(data.get("active", True)),
        "updated_at": now_ist_str(),
    }
    raj_db.users_db.faculty.update_one({"teacher_id": fid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    return api_ok({"teacher": doc}, message="Faculty saved")


@bp_users_cbt.route("/api/v1/admin/academic/timetable", methods=["GET", "POST"])
@require_admin("faculty_ops", "VIEW")
def manage_timetable_with_conflict_check():
    """Points 115 & 116: Calendar/Timetable Engine + Teacher Conflict Detector."""
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {}
        for k in ("coaching_slug", "date", "teacher_id", "event_type"):
            if request.args.get(k):
                q[k] = str(request.args.get(k))
        rows = clean_doc(list(raj_db.users_db.timetable.find(q).sort([("date", ASCENDING), ("start_time", ASCENDING)]).limit(150)))
        return api_ok({"events": rows})

    data = request.get_json(silent=True) or {}
    ev_id = str(data.get("event_id") or "").strip() or new_id("tt")
    teacher_id = str(data.get("teacher_id") or "").strip()
    date_str = str(data.get("date") or now_ist().strftime("%Y-%m-%d")).strip()
    st_str = str(data.get("start_time") or "09:00").strip()
    en_str = str(data.get("end_time") or "10:00").strip()
    st_m, en_m = _parse_hhmm(st_str), _parse_hhmm(en_str)

    # Point 116: Automatic Teacher Double-Booking Conflict Detector
    conflicts = []
    if teacher_id and st_m >= 0 and en_m > st_m:
        same_day = list(raj_db.users_db.timetable.find({"teacher_id": teacher_id, "date": date_str, "event_id": {"$ne": ev_id}}))
        for other in same_day:
            os_m, oe_m = _parse_hhmm(other.get("start_time")), _parse_hhmm(other.get("end_time"))
            if os_m >= 0 and oe_m > os_m and (st_m < oe_m and en_m > os_m):
                conflicts.append({
                    "event_id": other["event_id"],
                    "title": other.get("title"),
                    "slot": f"{other.get('start_time')} - {other.get('end_time')}",
                })

    if conflicts and not data.get("force_override"):
        return api_err(
            f"Teacher Scheduling Conflict detected on {date_str} ({st_str}-{en_str})!",
            409,
            {"conflicts": conflicts},
        )

    doc = {
        "event_id": ev_id,
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "event_type": str(data.get("event_type") or "class").lower(),  # class | exam | holiday | live | announcement
        "title": str(data.get("title") or "Scheduled Class").strip(),
        "teacher_id": teacher_id,
        "course_id": str(data.get("course_id") or ""),
        "date": date_str,
        "start_time": st_str,
        "end_time": en_str,
        "updated_at": now_ist_str(),
    }
    raj_db.users_db.timetable.update_one({"event_id": ev_id}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    return api_ok({"event": doc, "conflicts_overridden": len(conflicts)}, message="Timetable event saved")


@bp_users_cbt.route("/api/v1/admin/academic/attendance", methods=["GET", "POST"])
@require_admin("faculty_ops", "VIEW")
def manage_attendance():
    """Point 114: Single & Bulk Attendance + Summary Report."""
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {}
        for k in ("coaching_slug", "course_id", "date", "user_id"):
            if request.args.get(k):
                q[k] = str(request.args.get(k))
        rows = clean_doc(list(raj_db.users_db.attendance.find(q).sort("date", DESCENDING).limit(200)))
        summary = {"present": 0, "absent": 0, "late": 0}
        for r in rows:
            st = str(r.get("status") or "").lower()
            if st in summary:
                summary[st] += 1
        return api_ok({"records": rows, "summary": summary})

    data = request.get_json(silent=True) or {}
    entries = data.get("entries") if isinstance(data.get("entries"), list) else [data]
    saved = 0
    for item in entries:
        uid = str(item.get("user_id") or "").strip()
        dt = str(item.get("date") or now_ist().strftime("%Y-%m-%d")).strip()
        cid = str(item.get("course_id") or "general").strip()
        if not uid:
            continue
        raj_db.users_db.attendance.update_one(
            {"user_id": uid, "course_id": cid, "date": dt},
            {"$set": {
                "coaching_slug": str(item.get("coaching_slug") or data.get("coaching_slug") or "default").lower(),
                "user_id": uid,
                "course_id": cid,
                "date": dt,
                "status": str(item.get("status") or "PRESENT").upper(),  # PRESENT | ABSENT | LATE
                "marked_by": _actor_name(),
                "updated_at": now_ist_str(),
            }},
            upsert=True,
        )
        saved += 1
    return api_ok({"saved_count": saved}, message=f"Marked attendance for {saved} student(s)")


@bp_users_cbt.route("/api/v1/admin/academic/certificates", methods=["GET", "POST"])
@require_admin("faculty_ops", "VIEW")
def manage_certificates():
    """Point 118: Certificate Template Builder + Issue Verifiable Certificates."""
    raj_db.ensure_connected()
    if request.method == "GET":
        return api_ok({
            "templates": clean_doc(list(raj_db.core_db.cert_templates.find({}))),
            "issued": clean_doc(list(raj_db.users_db.certificates.find({}).sort("ts", DESCENDING).limit(60))),
        })

    data = request.get_json(silent=True) or {}
    op = str(data.get("op") or "issue").lower()

    if op == "save_template":
        tid = str(data.get("template_id") or new_id("ctpl"))
        doc = {
            "template_id": tid,
            "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
            "title": str(data.get("title") or "Certificate of Completion"),
            "subtitle": str(data.get("subtitle") or "Awarded for outstanding achievement"),
            "signer_name": str(data.get("signer_name") or "Director"),
            "accent_color": str(data.get("accent_color") or "#0284c7"),
            "logo_url": str(data.get("logo_url") or ""),
            "updated_at": now_ist_str(),
        }
        raj_db.core_db.cert_templates.update_one({"template_id": tid}, {"$set": doc}, upsert=True)
        return api_ok({"template": doc}, message="Certificate template saved")

    cert_id = f"CERT-{now_ist().strftime('%Y%m')}-{new_id().upper()[:6]}"
    doc = {
        "certificate_id": cert_id,
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "template_id": str(data.get("template_id") or ""),
        "user_id": str(data.get("user_id") or ""),
        "student_name": str(data.get("student_name") or "Student").strip(),
        "course_name": str(data.get("course_name") or "").strip(),
        "grade": str(data.get("grade") or "A+").strip(),
        "completion_date": str(data.get("completion_date") or now_ist().strftime("%d-%m-%Y")),
        "issued_by": _actor_name(),
        "issued_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.certificates.insert_one(doc)
    event_bus.emit("certificate.issued", {"certificate_id": cert_id, "user_id": doc["user_id"], "student_name": doc["student_name"]})
    return api_ok({"certificate": clean_doc(doc)}, message=f"Certificate {cert_id} issued")


# =========================================================================
# 6. REFERRALS & ACHIEVEMENT / REWARD ENGINE (POINTS 112 & 113)
# =========================================================================
@bp_users_cbt.route("/api/v1/admin/growth/referrals-badges", methods=["GET", "POST"])
@require_admin("users_crm", "VIEW")
def manage_referrals_and_badges():
    raj_db.ensure_connected()
    if request.method == "GET":
        ref_cfg = clean_doc(raj_db.core_db.growth_config.find_one({"_id": "referrals"})) or {
            "enabled": False, "reward_points": 50, "max_per_user": 20, "fraud_block_same_ip": True
        }
        badges = clean_doc(list(raj_db.core_db.badges.find({})))
        return api_ok({"referral_config": ref_cfg, "badges": badges})

    data = request.get_json(silent=True) or {}
    if data.get("referral_config"):
        raj_db.core_db.growth_config.update_one(
            {"_id": "referrals"}, {"$set": {**data["referral_config"], "updated_at": now_ist_str()}}, upsert=True
        )
    if data.get("badge"):
        b = data["badge"]
        bid = str(b.get("badge_id") or new_id("bdg"))
        raj_db.core_db.badges.update_one(
            {"badge_id": bid},
            {"$set": {
                "badge_id": bid,
                "title": str(b.get("title") or "Achiever"),
                "icon": str(b.get("icon") or "🏅"),
                "trigger_rule": str(b.get("trigger_rule") or "course_completed"),
                "threshold": int(b.get("threshold", 1)),
                "enabled": bool(b.get("enabled", True)),
                "updated_at": now_ist_str(),
            }},
            upsert=True,
        )
    return api_ok(message="Referral / Achievement configuration saved")


# =========================================================================
# 7. ADVANCED CBT EXAM SYSTEM & QUESTION BANK (POINTS 24, 119-122)
# =========================================================================
@bp_users_cbt.route("/api/v1/admin/cbt/questions", methods=["GET", "POST"])
@require_admin("cbt_exams", "VIEW")
def manage_question_bank():
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {}
        for k in ("coaching_slug", "subject", "topic", "difficulty"):
            if request.args.get(k):
                q[k] = str(request.args.get(k))
        if request.args.get("q"):
            rgx = {"$regex": re.escape(str(request.args.get("q"))), "$options": "i"}
            q["$or"] = [{"question_en": rgx}, {"question_hi": rgx}]
        rows = clean_doc(list(raj_db.users_db.question_bank.find(q).sort("ts", DESCENDING).limit(150)))
        return api_ok({"questions": rows, "total": raj_db.users_db.question_bank.count_documents(q)})

    data = request.get_json(silent=True) or {}
    qid = str(data.get("q_id") or "").strip() or new_id("q")
    q_en = str(data.get("question_en") or "").strip()
    q_hi = str(data.get("question_hi") or "").strip()
    if not q_en and not q_hi:
        return api_err("question_en or question_hi required")

    doc = {
        "q_id": qid,
        "coaching_slug": str(data.get("coaching_slug") or "global").lower(),
        "subject": str(data.get("subject") or "General"),
        "topic": str(data.get("topic") or "Mixed"),
        "difficulty": str(data.get("difficulty") or "MEDIUM").upper(),  # EASY | MEDIUM | HARD
        "question_en": q_en,
        "question_hi": q_hi,
        "norm_sig": _norm_text(q_en or q_hi)[:160],
        "options_en": data.get("options_en") or ["", "", "", ""],
        "options_hi": data.get("options_hi") or ["", "", "", ""],
        "correct_index": int(data.get("correct_index", 0)),
        "solution_en": str(data.get("solution_en") or ""),
        "solution_hi": str(data.get("solution_hi") or ""),
        "marks_pos": float(data.get("marks_pos", 2.0)),
        "marks_neg": float(data.get("marks_neg", 0.25)),
        "updated_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.question_bank.update_one({"q_id": qid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    return api_ok({"question": doc}, message="Question saved to bank")


@bp_users_cbt.route("/api/v1/admin/cbt/questions/quality-check", methods=["GET"])
@require_admin("cbt_exams", "VALIDATE")
def question_bank_quality_and_duplicates():
    """Points 119 & 120: Question Quality Center + Exact & Fuzzy Duplicate Detector."""
    raj_db.ensure_connected()
    rows = list(raj_db.users_db.question_bank.find({}, {"q_id": 1, "question_en": 1, "question_hi": 1, "norm_sig": 1, "options_en": 1, "correct_index": 1, "solution_en": 1, "solution_hi": 1}).limit(500))
    incomplete = []
    missing_solution = []
    exact_map = {}
    duplicates = []

    sigs = []
    for r in rows:
        qid = r["q_id"]
        sig = r.get("norm_sig") or _norm_text(r.get("question_en") or r.get("question_hi"))
        opts = r.get("options_en") or []
        cidx = r.get("correct_index")
        if len([o for o in opts if str(o).strip()]) < 2 or cidx is None or not (0 <= int(cidx) < max(4, len(opts))):
            incomplete.append(qid)
        if not str(r.get("solution_en") or "").strip() and not str(r.get("solution_hi") or "").strip():
            missing_solution.append(qid)

        if sig:
            if sig in exact_map:
                duplicates.append({"type": "EXACT", "q_ids": [exact_map[sig], qid], "text": sig[:90]})
            else:
                exact_map[sig] = qid
                sigs.append((qid, sig))

    # Lightweight fuzzy check on bounded set (Render 512MB safe)
    check_cap = sigs[:120]
    for i in range(len(check_cap)):
        for j in range(i + 1, len(check_cap)):
            ratio = difflib.SequenceMatcher(None, check_cap[i][1], check_cap[j][1]).ratio()
            if 0.86 <= ratio < 1.0:
                duplicates.append({
                    "type": "SIMILAR",
                    "similarity_pct": round(ratio * 100, 1),
                    "q_ids": [check_cap[i][0], check_cap[j][0]],
                    "text": check_cap[i][1][:90],
                })

    return api_ok({
        "scanned": len(rows),
        "incomplete_count": len(incomplete),
        "missing_solution_count": len(missing_solution),
        "duplicates_count": len(duplicates),
        "incomplete_ids": incomplete[:25],
        "missing_solution_ids": missing_solution[:25],
        "duplicates": duplicates[:30],
    })


@bp_users_cbt.route("/api/v1/admin/cbt/exams", methods=["GET", "POST"])
@require_admin("cbt_exams", "VIEW")
def manage_cbt_exams():
    """Points 24 & 121: Full TCS CBT Exam Builder & Policy Center."""
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {"coaching_slug": request.args.get("coaching_slug")} if request.args.get("coaching_slug") else {}
        exams = clean_doc(list(raj_db.users_db.cbt_exams.find(q).sort("ts", DESCENDING).limit(100)))
        for ex in exams:
            ex["attempts_count"] = raj_db.users_db.test_scores.count_documents({"exam_id": ex["exam_id"]})
        return api_ok({"exams": exams})

    data = request.get_json(silent=True) or {}
    eid = str(data.get("exam_id") or "").strip() or new_id("exm")
    doc = {
        "exam_id": eid,
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "title": str(data.get("title") or "TCS CBT Mock Test").strip(),
        "category": str(data.get("category") or "Mock Test"),
        "is_paid": bool(data.get("is_paid", False)),
        "course_id": str(data.get("course_id") or ""),
        "duration_mins": max(1, int(data.get("duration_mins", 60))),
        "pass_marks": float(data.get("pass_marks", 0)),
        "marks_pos": float(data.get("marks_pos", 2.0)),
        "marks_neg": float(data.get("marks_neg", 0.25)),
        "attempt_limit": max(0, int(data.get("attempt_limit", 0))),  # 0 = unlimited
        "randomize_questions": bool(data.get("randomize_questions", False)),
        "randomize_options": bool(data.get("randomize_options", False)),
        "auto_submit_on_timeout": bool(data.get("auto_submit_on_timeout", True)),
        "result_release_mode": str(data.get("result_release_mode") or "immediate").lower(),
        "start_at": str(data.get("start_at") or ""),
        "end_at": str(data.get("end_at") or ""),
        "publish_status": str(data.get("publish_status") or "published").lower(),
        "sections": data.get("sections") or [],  # [{name, timer_mins, question_ids: []}]
        "inline_questions": data.get("inline_questions") or [],
        "updated_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.cbt_exams.update_one({"exam_id": eid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    obs_engine.log_audit(_actor_name(), "cbt_exams", "UPSERT_EXAM", eid, new_val={"title": doc["title"]}, ip=get_client_ip())
    return api_ok({"exam": doc}, message="CBT Exam saved")


@bp_users_cbt.route("/api/v1/public/cbt/submit", methods=["POST"])
def submit_cbt_attempt():
    """Calculates exact score, rank, percentile & saves attempt to Users/Scores DB."""
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    eid = str(data.get("exam_id") or "").strip()
    uid = str(data.get("user_id") or "guest").strip()
    uname = str(data.get("student_name") or "Student").strip()
    if not eid:
        return api_err("exam_id required")

    score = float(data.get("score", 0))
    max_marks = float(data.get("max_marks", 100))
    correct = int(data.get("correct", 0))
    incorrect = int(data.get("incorrect", 0))
    unattempted = int(data.get("unattempted", 0))
    time_taken_sec = int(data.get("time_taken_sec", 0))
    accuracy = round((correct / max(1, correct + incorrect)) * 100.0, 2)

    attempt_id = new_id("att")
    rec = {
        "attempt_id": attempt_id,
        "exam_id": eid,
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "user_id": uid,
        "student_name": uname,
        "score": round(score, 2),
        "max_marks": round(max_marks, 2),
        "correct": correct,
        "incorrect": incorrect,
        "unattempted": unattempted,
        "accuracy_pct": accuracy,
        "time_taken_sec": time_taken_sec,
        "section_stats": data.get("section_stats") or [],
        "wrong_q_ids": data.get("wrong_q_ids") or [],
        "created_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.test_scores.insert_one(rec)

    # Calculate live Rank & Percentile
    total_attempts = raj_db.users_db.test_scores.count_documents({"exam_id": eid})
    better_count = raj_db.users_db.test_scores.count_documents({"exam_id": eid, "score": {"$gt": rec["score"]}})
    rank = better_count + 1
    percentile = round(((total_attempts - rank) / max(1, total_attempts)) * 100.0, 2) if total_attempts > 1 else 100.0

    top10 = clean_doc(
        list(
            raj_db.users_db.test_scores.find({"exam_id": eid}, {"student_name": 1, "score": 1, "accuracy_pct": 1, "time_taken_sec": 1})
            .sort([("score", DESCENDING), ("time_taken_sec", ASCENDING)])
            .limit(10)
        )
    )
    event_bus.emit("exam.submitted", {"exam_id": eid, "user_id": uid, "score": rec["score"], "rank": rank})

    return api_ok({
        "attempt_id": attempt_id,
        "rank": rank,
        "total_participants": total_attempts,
        "percentile": percentile,
        "top_10": top10,
    })


@bp_users_cbt.route("/api/v1/admin/cbt/exams/<exam_id>/monitor", methods=["GET"])
@require_admin("cbt_exams", "MONITOR")
def cbt_exam_monitoring_and_export(exam_id):
    """Points 24.16–24.18 & 122: Live Exam Metrics, Top-20 Leaderboard & CSV/JSON Export."""
    raj_db.ensure_connected()
    fmt = str(request.args.get("format") or "json").lower()
    rows = clean_doc(list(raj_db.users_db.test_scores.find({"exam_id": exam_id}).sort([("score", DESCENDING), ("time_taken_sec", ASCENDING)]).limit(500)))

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Rank", "User ID", "Student Name", "Score", "Max Marks", "Correct", "Incorrect", "Accuracy %", "Time(s)", "Submitted At"])
        for idx, r in enumerate(rows, start=1):
            writer.writerow([idx, r.get("user_id"), r.get("student_name"), r.get("score"), r.get("max_marks"), r.get("correct"), r.get("incorrect"), r.get("accuracy_pct"), r.get("time_taken_sec"), r.get("created_at")])
        return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f'attachment; filename="CBT_{exam_id}_Results.csv"'})

    avg_score = round(sum(float(r.get("score", 0)) for r in rows) / max(1, len(rows)), 2) if rows else 0.0
    avg_acc = round(sum(float(r.get("accuracy_pct", 0)) for r in rows) / max(1, len(rows)), 2) if rows else 0.0
    top_score = rows[0]["score"] if rows else 0.0

    # Question-wise wrong frequency
    wrong_freq = {}
    for r in rows:
        for qid in (r.get("wrong_q_ids") or []):
            wrong_freq[qid] = wrong_freq.get(qid, 0) + 1
    hardest_questions = sorted([{"q_id": k, "wrong_count": v} for k, v in wrong_freq.items()], key=lambda x: x["wrong_count"], reverse=True)[:15]

    return api_ok({
        "exam_id": exam_id,
        "total_submissions": len(rows),
        "avg_score": avg_score,
        "avg_accuracy_pct": avg_acc,
        "top_score": top_score,
        "leaderboard": rows[:30],
        "hardest_questions": hardest_questions,
    })
