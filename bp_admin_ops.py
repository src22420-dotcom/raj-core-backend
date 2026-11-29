# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 6/22: bp_admin_ops.py
# Blueprint 1: Admin Auth/MFA/Sessions, Top Global Live Health Dashboard,
# Cloudflare Proxy Registry, System Settings + Safe Config + Versioning/Undo,
# Observability/Traces/Logs/Errors/Incidents/Status/SLA/Cost, DB Control,
# Secret Vault, IF-THEN Automation/Webhooks/Cron, Staging/Diff/Drift/Approvals,
# Backup/Restore/DR Drill, Dynamic Custom Module Builder, Master Search &
# RED EMERGENCY CONTROL CENTER
# =========================================================================

import copy
import hashlib
import hmac
import io
import json
import re
import time
from datetime import datetime

import pyotp
import requests
from flask import Blueprint, Response, g, request
from pymongo import ASCENDING, DESCENDING

from raj_config import (
    ADMIN_MASTER_KEY,
    APP_VERSION,
    DEFAULT_SYSTEM_SETTINGS,
    ENVIRONMENT,
    FREE_INSTANCE_HOURS_CAP,
    UNIVERSAL_ACTIONS,
)
from raj_core_engine import (
    alert_manager,
    api_err,
    api_ok,
    bandwidth_guard,
    circuit_breaker,
    config_guard,
    event_bus,
    get_client_ip,
    obs_engine,
    ram_cache,
    require_admin,
    security_engine,
    traffic_guard,
)
from raj_db import (
    clean_doc,
    compute_dict_diff,
    deep_merge,
    new_id,
    now_ist_str,
    raj_db,
    redact_sensitive,
)
from raj_proxy_engine import raj_proxy_engine

bp_admin_ops = Blueprint("bp_admin_ops", __name__)


def _actor_name():
    act = getattr(g, "admin_actor", None) or {}
    return str(act.get("username") or "raj_super")


def _flatten_dict(d, prefix=""):
    rows = []
    if not isinstance(d, dict):
        return rows
    for k, v in d.items():
        if k.startswith("_"):
            continue
        path = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            rows.extend(_flatten_dict(v, path))
        else:
            rows.append({"path": path, "value": v, "type": type(v).__name__})
    return rows


# =========================================================================
# 1. ADMIN AUTHENTICATION, JWT, 2FA/MFA & SESSION MANAGER (POINTS 7, 53)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/auth/login", methods=["POST"])
def admin_login():
    data = request.get_json(silent=True) or {}
    ip = get_client_ip()

    locked, rem_sec = traffic_guard.is_login_locked(f"adm_ip::{ip}")
    if locked:
        return api_err(f"Too many failed attempts. Try again in {rem_sec}s.", 429)

    master_key = str(data.get("master_key") or data.get("key") or "").strip()
    username = str(data.get("username") or "raj_super").strip().lower()
    password = str(data.get("password") or "").strip()
    mfa_code = str(data.get("mfa_code") or "").strip()

    # Path A: Master Key Super-Admin Login
    if master_key:
        if not hmac.compare_digest(master_key, ADMIN_MASTER_KEY):
            traffic_guard.record_login_failure(f"adm_ip::{ip}")
            obs_engine.log_category("security", "WARN", "admin_login", f"Invalid Master Key from {ip}")
            return api_err("Invalid Master Admin Key", 401)

        traffic_guard.clear_login_failures(f"adm_ip::{ip}")
        adm_doc = {"admin_id": "adm_super_01", "username": "raj_super", "role_id": "super_admin", "display_name": "Raj (Super Admin)"}
        if raj_db.connected:
            db_adm = raj_db.core_db.admins.find_one({"username": "raj_super"})
            if db_adm:
                if db_adm.get("mfa_enabled") and not security_engine.verify_mfa_totp(db_adm.get("mfa_secret_enc"), mfa_code):
                    return api_err("Valid 6-digit MFA code required", 401, {"mfa_required": True})
                raj_db.core_db.admins.update_one({"username": "raj_super"}, {"$set": {"last_login": now_ist_str(), "last_ip": ip}})
                adm_doc = clean_doc(db_adm)

        token = security_engine.create_admin_jwt(adm_doc)
        obs_engine.log_audit("raj_super", "auth", "ADMIN_LOGIN", "raj_super", new_val={"via": "master_key"}, ip=ip)
        return api_ok({
            "token": token,
            "admin": {"username": adm_doc.get("username"), "display_name": adm_doc.get("display_name"), "role": adm_doc.get("role_id", "super_admin")},
            "modules": raj_db.list_all_modules() if raj_db.connected else [],
        }, message="Raj Master OS Unlocked")

    # Path B: Multi-Admin Username + Password Login
    if not username or not password:
        return api_err("Provide master_key OR username + password", 400)

    raj_db.ensure_connected()
    adm = raj_db.core_db.admins.find_one({"username": username})
    pass_hash = hashlib.sha256(f"raj_adm::{password}".encode("utf-8")).hexdigest()
    if not adm or adm.get("status") != "ACTIVE" or not hmac.compare_digest(str(adm.get("password_hash") or ""), pass_hash):
        traffic_guard.record_login_failure(f"adm_ip::{ip}")
        obs_engine.log_category("security", "WARN", "admin_login", f"Failed password login for {username} from {ip}")
        return api_err("Invalid credentials or frozen account", 401)

    if adm.get("mfa_enabled") and not security_engine.verify_mfa_totp(adm.get("mfa_secret_enc"), mfa_code):
        return api_err("Valid 6-digit MFA code required", 401, {"mfa_required": True})

    traffic_guard.clear_login_failures(f"adm_ip::{ip}")
    raj_db.core_db.admins.update_one({"username": username}, {"$set": {"last_login": now_ist_str(), "last_ip": ip}})
    token = security_engine.create_admin_jwt(adm)
    obs_engine.log_audit(username, "auth", "ADMIN_LOGIN", username, new_val={"via": "password"}, ip=ip)
    return api_ok({
        "token": token,
        "admin": {"username": adm["username"], "display_name": adm.get("display_name", username), "role": adm.get("role_id", "viewer")},
        "modules": raj_db.list_all_modules(),
    }, message="Admin Authenticated")


@bp_admin_ops.route("/api/v1/admin/auth/sessions", methods=["GET"])
@require_admin("roles_rbac", "VIEW")
def list_admin_sessions():
    raj_db.ensure_connected()
    rows = clean_doc(list(raj_db.core_db.admin_sessions.find({}).sort("ts", DESCENDING).limit(60)))
    return api_ok({"sessions": rows})


@bp_admin_ops.route("/api/v1/admin/auth/sessions/revoke", methods=["POST"])
@require_admin("roles_rbac", "EDIT")
def revoke_admin_session():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    jti = str(data.get("jti") or "").strip()
    if data.get("revoke_all"):
        res = raj_db.core_db.admin_sessions.update_many({}, {"$set": {"revoked": True, "revoked_at": now_ist_str()}})
        obs_engine.log_audit(_actor_name(), "security", "GLOBAL_ADMIN_LOGOUT", "all", new_val={"count": res.modified_count}, ip=get_client_ip())
        return api_ok({"revoked_count": res.modified_count}, message="All admin sessions revoked")
    if not jti:
        return api_err("jti or revoke_all required")
    raj_db.core_db.admin_sessions.update_one({"jti": jti}, {"$set": {"revoked": True, "revoked_at": now_ist_str()}})
    obs_engine.log_audit(_actor_name(), "security", "REVOKE_ADMIN_SESSION", jti, ip=get_client_ip())
    return api_ok(message="Session revoked")


@bp_admin_ops.route("/api/v1/admin/auth/mfa/setup", methods=["POST"])
@require_admin("roles_rbac", "EDIT")
def setup_admin_mfa():
    raj_db.ensure_connected()
    username = _actor_name()
    secret = pyotp.random_base32()
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="Raj Master OS")
    recovery_codes = [new_id("RC").upper() for _ in range(6)]
    rec_hashes = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in recovery_codes]
    raj_db.core_db.admins.update_one(
        {"username": username},
        {"$set": {
            "mfa_secret_enc": raj_db.vault_crypto.encrypt(secret),
            "mfa_enabled": False,
            "recovery_codes_hashes": rec_hashes,
            "updated_at": now_ist_str(),
        }},
    )
    return api_ok({
        "secret": secret,
        "otpauth_uri": uri,
        "recovery_codes": recovery_codes,
    }, message="Scan QR/Secret in Authenticator App and verify to enable MFA")


@bp_admin_ops.route("/api/v1/admin/auth/mfa/enable", methods=["POST"])
@require_admin("roles_rbac", "EDIT")
def enable_admin_mfa():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    username = _actor_name()
    adm = raj_db.core_db.admins.find_one({"username": username})
    if not adm or not adm.get("mfa_secret_enc"):
        return api_err("Run MFA setup first")
    if not security_engine.verify_mfa_totp(adm["mfa_secret_enc"], data.get("code", "")):
        return api_err("Invalid 6-digit MFA code")
    raj_db.core_db.admins.update_one({"username": username}, {"$set": {"mfa_enabled": True, "updated_at": now_ist_str()}})
    obs_engine.log_audit(username, "security", "MFA_ENABLED", username, ip=get_client_ip())
    return api_ok(message="Admin 2FA/MFA Enabled")


# =========================================================================
# 2. TOP GLOBAL LIVE HEALTH DASHBOARD & AUTO-DISCOVERY REGISTRY (PART A)
# =========================================================================
@bp_admin_ops.route("/api/v1/system/registry", methods=["GET"])
@require_admin(None, "VIEW")
def get_module_registry():
    """Admin Panel reads this to dynamically auto-render ALL core + newly created custom modules."""
    raj_db.ensure_connected()
    return api_ok({
        "modules": raj_db.list_all_modules(),
        "universal_actions": UNIVERSAL_ACTIONS,
        "app_version": APP_VERSION,
        "environment": ENVIRONMENT,
    })


@bp_admin_ops.route("/api/v1/admin/overview", methods=["GET"])
@require_admin("global_dashboard", "VIEW")
def get_global_overview():
    """Top Global Dashboard: Live Coachings, Apps, Proxies, Termux Fleet, DBs, 4.5GB Cap & Metrics."""
    raj_db.ensure_connected()
    sys_cfg = raj_db.get_system_settings()
    bw = bandwidth_guard.get_summary()
    db_ov = raj_db.get_database_overview()
    metrics = obs_engine.get_metrics_summary()
    now_ts = int(time.time())

    # 1. Live Coachings Matrix
    coachings = []
    for c in raj_db.core_db.coachings.find({}).sort("name", ASCENDING):
        slug = c["slug"]
        routes_cnt = raj_db.core_db.custom_routes.count_documents({"coaching_slug": slug, "status": "ACTIVE"})
        users_cnt = raj_db.users_db.users.count_documents({"coaching_slug": slug})
        coachings.append({
            "slug": slug,
            "name": c.get("name", slug),
            "logo_url": c.get("logo_url", ""),
            "accent_color": c.get("accent_color", "#0284c7"),
            "status": c.get("status", "LIVE"),
            "adapter_type": (c.get("api_config") or {}).get("adapter_type", "custom_rest"),
            "active_urls": routes_cnt,
            "students_count": users_cnt,
            "playback_mode": (c.get("archiver_config") or {}).get("playback_mode", "vault_first"),
            "yt_enabled": (c.get("archiver_config") or {}).get("yt_enabled", True),
            "tg_enabled": (c.get("archiver_config") or {}).get("tg_enabled", True),
            "updated_at": c.get("updated_at", ""),
        })

    # 2. Cloudflare Proxy Fleet
    proxies = clean_doc(list(raj_db.core_db.proxies.find({}).sort("priority", ASCENDING)))

    # 3. Termux Workers Fleet
    workers = []
    for w in raj_db.core_db.worker_devices.find({"revoked": {"$ne": True}}).sort("last_ping_ts", DESCENDING):
        d = clean_doc(w)
        d.pop("pair_token_hash", None)
        sec_ago = now_ts - int(d.get("last_ping_ts") or 0)
        d["seconds_ago"] = sec_ago if d.get("last_ping_ts") else None
        d["online"] = bool(d.get("last_ping_ts") and sec_ago <= 120)
        workers.append(d)

    # 4. Android App Releases summary
    latest_apps = clean_doc(list(raj_db.core_db.apk_releases.find({}).sort("version_code", DESCENDING).limit(5)))

    # 5. Global Counts & Alerts
    open_errors = raj_db.logs_db.error_logs.count_documents({"status": "OPEN"})
    open_incidents = raj_db.logs_db.incidents.count_documents({"status": {"$nin": ["RESOLVED", "CLOSED"]}})
    pending_approvals = raj_db.core_db.approval_requests.count_documents({"status": "PENDING"})
    unack_alerts = clean_doc(list(raj_db.logs_db.alerts.find({"acknowledged": {"$ne": True}}).sort("ts", DESCENDING).limit(10)))

    # Month-to-date free instance hours estimate
    day_of_month = datetime.now().day
    est_hours_used = min(FREE_INSTANCE_HOURS_CAP, (day_of_month - 1) * 24 + datetime.now().hour)

    return api_ok({
        "updated_at": now_ist_str(),
        "app_version": APP_VERSION,
        "environment": ENVIRONMENT,
        "system": sys_cfg.get("system") or {},
        "emergency": sys_cfg.get("emergency") or {},
        "termux_global": sys_cfg.get("termux_global") or {},
        "bandwidth": bw,
        "free_hours": {"estimated_used": est_hours_used, "cap": FREE_INSTANCE_HOURS_CAP},
        "ram_cache": ram_cache.stats(),
        "metrics": {
            "uptime_hours": metrics["uptime_hours"],
            "requests_since_boot": metrics["requests_since_boot"],
            "error_rate_pct": metrics["error_rate_pct"],
            "avg_latency_ms": metrics["avg_latency_ms"],
        },
        "coachings": coachings,
        "proxies": proxies,
        "workers": workers,
        "databases": db_ov,
        "latest_apps": latest_apps,
        "counters": {
            "coachings_total": len(coachings),
            "coachings_live": sum(1 for c in coachings if c["status"] == "LIVE"),
            "proxies_total": len(proxies),
            "proxies_healthy": sum(1 for p in proxies if p.get("health_status") == "HEALTHY"),
            "workers_online": sum(1 for w in workers if w["online"]),
            "tg_bots_active": raj_db.core_db.tg_bots.count_documents({"active": {"$ne": False}}),
            "yt_channels_total": raj_db.core_db.yt_channels.count_documents({}),
            "users_total": raj_db.users_db.users.estimated_document_count(),
            "open_errors": open_errors,
            "open_incidents": open_incidents,
            "pending_approvals": pending_approvals,
        },
        "alerts": unack_alerts,
        "circuit_breakers": circuit_breaker.snapshot(),
    })


@bp_admin_ops.route("/api/v1/admin/health/global", methods=["GET"])
@require_admin("global_dashboard", "MONITOR")
def get_global_component_health():
    """Point 41 & 77: Single 15-Component Health Screen."""
    raj_db.ensure_connected()
    sys_cfg = raj_db.get_system_settings()
    bw = bandwidth_guard.get_summary()
    db_ov = raj_db.get_database_overview()
    dep = config_guard.run_dependency_check()
    now_ts = int(time.time())

    maint = bool((sys_cfg.get("system") or {}).get("maintenance_mode"))
    proxies_down = raj_db.core_db.proxies.count_documents({"enabled": True, "health_status": "DOWN"})
    workers_online = raj_db.core_db.worker_devices.count_documents({"revoked": {"$ne": True}, "last_ping_ts": {"$gte": now_ts - 120}})
    bots_active = raj_db.core_db.tg_bots.count_documents({"active": {"$ne": False}})
    open_errs = raj_db.logs_db.error_logs.count_documents({"status": "OPEN"})

    components = [
        {"name": "Render Core API", "status": "MAINTENANCE" if maint else ("WARNING" if bw["mode"] != "NORMAL" else "HEALTHY"), "detail": f"BW {bw['gb_used']}/{bw['cap_gb']} GB ({bw['mode']})"},
        {"name": "MongoDB Multi-Shard", "status": "DOWN" if not db_ov["connected"] else ("WARNING" if db_ov["storage_full"] else "HEALTHY"), "detail": f"{len(db_ov['databases'])} DBs monitored"},
        {"name": "Cloudflare Proxies", "status": "WARNING" if proxies_down > 0 else "HEALTHY", "detail": f"{proxies_down} down"},
        {"name": "Termux Worker Fleet", "status": "HEALTHY" if workers_online > 0 else "WARNING", "detail": f"{workers_online} online"},
        {"name": "Telegram Multi-Bot", "status": "HEALTHY" if bots_active > 0 else "WARNING", "detail": f"{bots_active} active bots"},
        {"name": "YouTube Engine", "status": "HEALTHY" if (sys_cfg.get("termux_global") or {}).get("yt_worker_enabled", True) else "MAINTENANCE", "detail": "YT Failover Pool"},
        {"name": "RAM & Edge Cache", "status": "HEALTHY", "detail": f"{ram_cache.stats()['used_mb']} MB / {ram_cache.stats()['max_mb']} MB"},
        {"name": "Error Monitor", "status": "WARNING" if open_errs > 10 else "HEALTHY", "detail": f"{open_errs} open error groups"},
        {"name": "Dependency Graph", "status": "HEALTHY" if dep["ok"] else "WARNING", "detail": f"{len(dep['blockers'])} blockers, {len(dep['warnings'])} warnings"},
    ]
    return api_ok({"components": components, "dependencies": dep, "checked_at": now_ist_str()})


# =========================================================================
# 3. CLOUDFLARE PROXY REGISTRY & FORMAT BUILDER
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/proxies", methods=["GET"])
@require_admin("proxies", "VIEW")
def list_proxies():
    raj_db.ensure_connected()
    rows = clean_doc(list(raj_db.core_db.proxies.find({}).sort("priority", ASCENDING)))
    return api_ok({"proxies": rows})


@bp_admin_ops.route("/api/v1/admin/proxies", methods=["POST"])
@require_admin("proxies", "CREATE")
def save_proxy():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    ok_v, errs = config_guard.validate_proxy_payload(data)
    if not ok_v:
        return api_err("Validation failed", 400, {"errors": errs})

    pid = str(data.get("proxy_id") or "").strip() or new_id("px")
    existing = raj_db.core_db.proxies.find_one({"proxy_id": pid})

    doc = {
        "proxy_id": pid,
        "name": str(data.get("name") or "").strip(),
        "url": str(data.get("url") or "").strip().rstrip("/"),
        "proxy_type": str(data.get("proxy_type") or "universal").lower(),  # universal | api | stream | segment
        "request_format": str(data.get("request_format") or "path_proxy").lower(),  # query | path_proxy | path_stream | header_target | custom_template
        "custom_template": str(data.get("custom_template") or "").strip(),
        "access_key": str(data.get("access_key") or "").strip(),
        "priority": int(data.get("priority", 1)),
        "enabled": bool(data.get("enabled", True)),
        "daily_quota_limit": int(data.get("daily_quota_limit", 100000)),
        "notes": str(data.get("notes") or "")[:240],
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.proxies.update_one(
        {"proxy_id": pid},
        {
            "$set": doc,
            "$inc": {"_version": 1},
            "$setOnInsert": {
                "created_at": now_ist_str(),
                "health_status": "UNKNOWN",
                "requests_today": 0,
                "errors_today": 0,
                "last_latency_ms": 0,
            },
        },
        upsert=True,
    )
    raj_proxy_engine.invalidate_proxy_cache(pid)
    saved = clean_doc(raj_db.core_db.proxies.find_one({"proxy_id": pid}))
    raj_db.save_config_version("proxy", pid, clean_doc(existing) if existing else {}, saved, _actor_name(), "Proxy saved")
    obs_engine.log_audit(_actor_name(), "proxies", "EDIT" if existing else "CREATE", pid, old_val=existing, new_val=saved, ip=get_client_ip())
    return api_ok({"proxy": saved}, message="Cloudflare Proxy saved")


@bp_admin_ops.route("/api/v1/admin/proxies/<proxy_id>", methods=["DELETE"])
@require_admin("proxies", "DELETE")
def delete_proxy(proxy_id):
    raj_db.ensure_connected()
    old = raj_db.core_db.proxies.find_one({"proxy_id": proxy_id})
    if not old:
        return api_err("Proxy not found", 404)
    raj_db.core_db.proxies.delete_one({"proxy_id": proxy_id})
    raj_proxy_engine.invalidate_proxy_cache(proxy_id)
    obs_engine.log_audit(_actor_name(), "proxies", "DELETE", proxy_id, old_val=clean_doc(old), ip=get_client_ip())
    return api_ok(message="Proxy deleted")


@bp_admin_ops.route("/api/v1/admin/proxies/test", methods=["POST"])
@require_admin("proxies", "TEST")
def test_proxies_endpoint():
    data = request.get_json(silent=True) or {}
    pid = str(data.get("proxy_id") or "").strip()
    if pid:
        res = raj_proxy_engine.test_proxy_health(pid)
        return api_ok({"result": res})
    results = raj_proxy_engine.test_all_proxies_health()
    return api_ok({"results": results})


# =========================================================================
# 4. SYSTEM SETTINGS, SAFE CONFIG MODE, VERSIONING, DIFF & ROLLBACK (25, 36, 46)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/settings", methods=["GET"])
@require_admin("global_dashboard", "VIEW")
def get_settings():
    return api_ok({"settings": raj_db.get_system_settings()})


@bp_admin_ops.route("/api/v1/admin/settings", methods=["POST"])
@require_admin("global_dashboard", "EDIT")
def save_settings():
    data = request.get_json(silent=True) or {}
    expected_version = data.pop("expected_version", None)
    reason = str(data.pop("reason", "") or "")
    dry_run = bool(data.pop("dry_run", False))

    if dry_run:
        before = raj_db.get_system_settings()
        preview = deep_merge(before, data)
        diff = compute_dict_diff(before, preview)
        dep = config_guard.run_dependency_check()
        return api_ok({"dry_run": True, "diff": diff, "dependencies": dep})

    ok, updated, err = raj_db.save_system_settings(data, admin_actor=_actor_name(), reason=reason, expected_version=expected_version)
    if not ok:
        return api_err(err, 409, {"latest": updated})

    ram_cache.purge()
    obs_engine.log_audit(_actor_name(), "system_settings", "EDIT", "master_config", new_val=data, reason=reason, ip=get_client_ip())
    event_bus.emit("system.settings.updated", {"actor": _actor_name(), "sections": list(data.keys())})
    return api_ok({"settings": updated, "dependencies": config_guard.run_dependency_check()}, message="Settings saved")


@bp_admin_ops.route("/api/v1/admin/settings/reset", methods=["POST"])
@require_admin("global_dashboard", "EDIT")
def reset_settings_section():
    data = request.get_json(silent=True) or {}
    section = str(data.get("section") or "").strip()
    if section not in DEFAULT_SYSTEM_SETTINGS:
        return api_err(f"Unknown settings section: {section}")
    ok, updated, err = raj_db.save_system_settings(
        {section: copy.deepcopy(DEFAULT_SYSTEM_SETTINGS[section])},
        admin_actor=_actor_name(),
        reason=f"Reset {section} to default",
    )
    if not ok:
        return api_err(err, 409)
    obs_engine.log_audit(_actor_name(), "system_settings", "RESET", section, ip=get_client_ip())
    return api_ok({"settings": updated}, message=f"Section '{section}' reset to default")


@bp_admin_ops.route("/api/v1/admin/versions", methods=["GET"])
@require_admin("staging_deploy", "VIEW")
def list_versions():
    scope = request.args.get("scope")
    target_id = request.args.get("target_id")
    limit = int(request.args.get("limit", 30))
    return api_ok({"versions": raj_db.list_config_versions(scope, target_id, limit)})


@bp_admin_ops.route("/api/v1/admin/versions/rollback", methods=["POST"])
@require_admin("staging_deploy", "ROLLBACK")
def rollback_version():
    data = request.get_json(silent=True) or {}
    vid = str(data.get("version_id") or "").strip()
    reason = str(data.get("reason") or "Admin rollback")
    if not vid:
        return api_err("version_id required")
    ok, msg = raj_db.rollback_config_version(vid, actor=_actor_name(), reason=reason)
    if not ok:
        return api_err(msg, 400)
    ram_cache.purge()
    raj_proxy_engine.invalidate_coaching_cache()
    raj_proxy_engine.invalidate_proxy_cache()
    obs_engine.log_audit(_actor_name(), "versions", "ROLLBACK", vid, reason=reason, ip=get_client_ip())
    return api_ok(message=msg)


@bp_admin_ops.route("/api/v1/admin/cache/flush", methods=["POST"])
@require_admin("global_dashboard", "EDIT")
def flush_cache():
    data = request.get_json(silent=True) or {}
    prefix = str(data.get("prefix") or "")
    cleared = ram_cache.purge(prefix)
    circuit_breaker.reset()
    obs_engine.log_audit(_actor_name(), "cache", "FLUSH", prefix or "ALL", new_val={"cleared": cleared}, ip=get_client_ip())
    return api_ok({"cleared": cleared}, message=f"Flushed {cleared} RAM cache entries & reset circuit breakers")


# =========================================================================
# 5. OBSERVABILITY, TRACES, LOGS, ERRORS, INCIDENTS, SLA & COST (76-82, 101-102, 134-140)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/obs/summary", methods=["GET"])
@require_admin("observability", "MONITOR")
def obs_summary():
    raj_db.ensure_connected()
    return api_ok({
        "metrics": obs_engine.get_metrics_summary(),
        "bandwidth": bandwidth_guard.get_summary(),
        "ram_cache": ram_cache.stats(),
        "circuit_breakers": circuit_breaker.snapshot(),
        "services": clean_doc(list(raj_db.core_db.service_catalog.find({}))),
        "dependency_check": config_guard.run_dependency_check(),
    })


@bp_admin_ops.route("/api/v1/admin/obs/logs", methods=["GET"])
@require_admin("observability", "LOG")
def list_logs():
    raj_db.ensure_connected()
    cat = str(request.args.get("category") or "audit").lower()
    limit = max(1, min(200, int(request.args.get("limit", 50))))
    q_txt = str(request.args.get("q") or "").strip()

    coll_map = {
        "audit": "audit_logs",
        "error": "error_logs",
        "traces": "traces",
        "app": "app_logs",
        "api": "api_logs",
        "security": "security_logs",
        "worker": "worker_logs",
        "deployment": "deployment_logs",
        "payment": "payment_logs",
        "notification": "notification_logs",
        "alerts": "alerts",
        "webhooks": "webhook_deliveries",
    }
    cname = coll_map.get(cat, "audit_logs")
    q = {}
    if q_txt:
        rgx = {"$regex": re.escape(q_txt), "$options": "i"}
        q["$or"] = [{"message": rgx}, {"action": rgx}, {"module": rgx}, {"service": rgx}, {"endpoint": rgx}, {"actor": rgx}]

    rows = clean_doc(list(raj_db.logs_db[cname].find(q).sort("ts", DESCENDING).limit(limit)))
    return api_ok({"category": cat, "logs": rows})


@bp_admin_ops.route("/api/v1/admin/obs/errors/update", methods=["POST"])
@require_admin("observability", "EDIT")
def update_error_status():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    eid = str(data.get("error_id") or "").strip()
    if not eid:
        return api_err("error_id required")
    raj_db.logs_db.error_logs.update_one(
        {"error_id": eid},
        {"$set": {
            "status": str(data.get("status") or "RESOLVED").upper(),
            "assigned_to": str(data.get("assigned_to") or _actor_name()),
            "resolution_note": str(data.get("resolution_note") or "")[:300],
            "updated_at": now_ist_str(),
        }},
    )
    return api_ok(message="Error status updated")


@bp_admin_ops.route("/api/v1/admin/obs/incidents", methods=["GET", "POST"])
@require_admin("observability", "VIEW")
def manage_incidents():
    raj_db.ensure_connected()
    if request.method == "GET":
        rows = clean_doc(list(raj_db.logs_db.incidents.find({}).sort("ts", DESCENDING).limit(50)))
        return api_ok({"incidents": rows})

    data = request.get_json(silent=True) or {}
    iid = str(data.get("incident_id") or "").strip() or new_id("inc")
    doc = {
        "incident_id": iid,
        "title": str(data.get("title") or "Untitled Incident").strip(),
        "severity": str(data.get("severity") or "MEDIUM").upper(),
        "affected_service": str(data.get("affected_service") or "api"),
        "status": str(data.get("status") or "INVESTIGATING").upper(),  # INVESTIGATING | IDENTIFIED | MONITORING | RESOLVED
        "owner": str(data.get("owner") or _actor_name()),
        "notes": str(data.get("notes") or "")[:1000],
        "post_mortem": str(data.get("post_mortem") or "")[:2000],
        "updated_at": now_ist_str(),
        "ts": int(time.time()),
    }
    if doc["status"] == "RESOLVED":
        doc["resolved_at"] = now_ist_str()
    raj_db.logs_db.incidents.update_one(
        {"incident_id": iid},
        {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}},
        upsert=True,
    )
    obs_engine.log_audit(_actor_name(), "incidents", "UPSERT", iid, new_val=doc, ip=get_client_ip())
    return api_ok({"incident": clean_doc(raj_db.logs_db.incidents.find_one({"incident_id": iid}))}, message="Incident saved")


@bp_admin_ops.route("/api/v1/admin/obs/alerts/ack", methods=["POST"])
@require_admin("observability", "EDIT")
def ack_alerts():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    aid = str(data.get("alert_id") or "").strip()
    q = {"alert_id": aid} if aid else {"acknowledged": {"$ne": True}}
    res = raj_db.logs_db.alerts.update_many(q, {"$set": {"acknowledged": True, "ack_by": _actor_name(), "ack_at": now_ist_str()}})
    return api_ok({"acknowledged_count": res.modified_count})


@bp_admin_ops.route("/api/v1/admin/obs/cost-quota", methods=["GET", "POST"])
@require_admin("observability", "VIEW")
def cost_and_quota_planner():
    """Points 136 & 137: Infrastructure Cost Monitor + Resource Quota Planner."""
    raj_db.ensure_connected()
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        raj_db.core_db.cost_quotas.update_one(
            {"_id": "planner"},
            {"$set": {
                "monthly_budget_inr": float(data.get("monthly_budget_inr", 0)),
                "items": data.get("items") or [],
                "quotas": data.get("quotas") or {},
                "updated_at": now_ist_str(),
            }},
            upsert=True,
        )
    doc = clean_doc(raj_db.core_db.cost_quotas.find_one({"_id": "planner"})) or {
        "monthly_budget_inr": 0,
        "items": [
            {"category": "Hosting (Render Free)", "monthly_inr": 0, "limit": "750 hrs / 4.5 GB cap"},
            {"category": "Edge Proxy (Cloudflare)", "monthly_inr": 0, "limit": "100k req/day per worker"},
            {"category": "Database (MongoDB Atlas)", "monthly_inr": 0, "limit": "450 MB/shard"},
            {"category": "Heavy Media (Termux)", "monthly_inr": 0, "limit": "Local Android"},
        ],
        "quotas": {"bandwidth_gb": 4.5, "db_mb_per_shard": 450, "yt_uploads_daily_per_key": 15},
    }
    return api_ok({"planner": doc, "live_bandwidth": bandwidth_guard.get_summary()})


# =========================================================================
# 6. DATABASE CONTROL CENTER & SECRET VAULT (POINTS 50-52)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/db/overview", methods=["GET"])
@require_admin("db_secrets", "VIEW")
def db_overview():
    return api_ok({
        "overview": raj_db.get_database_overview(),
        "anomalies": raj_db.detect_db_anomalies(),
    })


@bp_admin_ops.route("/api/v1/admin/db/schema", methods=["GET"])
@require_admin("db_secrets", "VIEW")
def db_schema_view():
    db_key = request.args.get("db", "core")
    coll = request.args.get("collection", "coachings")
    return api_ok({"inspection": raj_db.inspect_collection_schema(db_key, coll)})


@bp_admin_ops.route("/api/v1/admin/db/cleanup", methods=["POST"])
@require_admin("db_secrets", "DELETE")
def db_safe_cleanup():
    res = raj_db.run_safe_retention_cleanup()
    obs_engine.log_audit(_actor_name(), "database", "RETENTION_CLEANUP", "logs_db", new_val=res, ip=get_client_ip())
    return api_ok({"cleanup": res}, message="Retention-based safe cleanup completed")


@bp_admin_ops.route("/api/v1/admin/secrets", methods=["GET", "POST"])
@require_admin("db_secrets", "VIEW")
def manage_secrets():
    if request.method == "GET":
        return api_ok({"secrets": raj_db.list_secrets_masked(request.args.get("env"))})

    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()
    val = str(data.get("value") or "").strip()
    if not name or not val:
        return api_err("name and value required")
    meta = raj_db.set_secret(
        name=name,
        value=val,
        env=data.get("env"),
        allowed_modules=data.get("allowed_modules") or ["*"],
        expires_at=data.get("expires_at", ""),
        actor=_actor_name(),
    )
    obs_engine.log_audit(_actor_name(), "secret_vault", "SET_OR_ROTATE", meta["name"], new_val={"fingerprint": meta["fingerprint"]}, ip=get_client_ip())
    return api_ok({"secret": meta}, message=f"Secret '{meta['name']}' encrypted & saved (use {{{{SECRET:{meta['name']}}}}})")


@bp_admin_ops.route("/api/v1/admin/secrets/revoke", methods=["POST"])
@require_admin("db_secrets", "DELETE")
def revoke_secret_ep():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()
    if not name:
        return api_err("name required")
    ok = raj_db.revoke_secret(name, env=data.get("env"), actor=_actor_name())
    if not ok:
        return api_err("Secret not found", 404)
    obs_engine.log_audit(_actor_name(), "secret_vault", "REVOKE", name, ip=get_client_ip())
    return api_ok(message=f"Secret '{name}' revoked")


# =========================================================================
# 7. IF-THEN AUTOMATION RULES, WEBHOOKS, INTEGRATIONS & CRON (56, 86-90, 138-141)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/automation/rules", methods=["GET", "POST"])
@require_admin("automation_rules", "VIEW")
def manage_automation_rules():
    raj_db.ensure_connected()
    if request.method == "GET":
        return api_ok({"rules": clean_doc(list(raj_db.core_db.automation_rules.find({}).sort("updated_at", DESCENDING)))})

    data = request.get_json(silent=True) or {}
    rid = str(data.get("rule_id") or "").strip() or new_id("rule")
    doc = {
        "rule_id": rid,
        "name": str(data.get("name") or "Automation Rule").strip(),
        "trigger": str(data.get("trigger") or "proxy.failure").strip(),
        "conditions": data.get("conditions") or [],
        "actions": data.get("actions") or [{"type": "alert", "params": {"severity": "WARNING"}}],
        "cooldown_sec": max(10, int(data.get("cooldown_sec", 300))),
        "enabled": bool(data.get("enabled", True)),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.automation_rules.update_one({"rule_id": rid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    obs_engine.log_audit(_actor_name(), "automation", "UPSERT_RULE", rid, new_val=doc, ip=get_client_ip())
    return api_ok({"rule": doc}, message="Automation rule saved")


@bp_admin_ops.route("/api/v1/admin/automation/rules/<rule_id>", methods=["DELETE"])
@require_admin("automation_rules", "DELETE")
def delete_automation_rule(rule_id):
    raj_db.ensure_connected()
    raj_db.core_db.automation_rules.delete_one({"rule_id": rule_id})
    return api_ok(message="Rule deleted")


@bp_admin_ops.route("/api/v1/admin/automation/webhooks", methods=["GET", "POST"])
@require_admin("automation_rules", "VIEW")
def manage_webhooks():
    raj_db.ensure_connected()
    if request.method == "GET":
        hooks = clean_doc(list(raj_db.core_db.webhooks.find({})))
        return api_ok({
            "webhooks": redact_sensitive(hooks),
            "event_catalog": [
                "user.created", "course.published", "payment.success",
                "exam.submitted", "certificate.issued", "proxy.failure",
                "worker.offline", "system.settings.updated", "emergency.triggered",
            ],
        })

    data = request.get_json(silent=True) or {}
    wid = str(data.get("webhook_id") or "").strip() or new_id("wh")
    url = str(data.get("url") or "").strip()
    if not url.startswith(("http://", "https://")):
        return api_err("Valid webhook URL required")
    doc = {
        "webhook_id": wid,
        "name": str(data.get("name") or "Webhook").strip(),
        "url": url,
        "events": data.get("events") or ["*"],
        "secret": str(data.get("secret") or ""),
        "retries": max(1, min(5, int(data.get("retries", 2)))),
        "timeout_sec": max(3, min(20, int(data.get("timeout_sec", 8)))),
        "enabled": bool(data.get("enabled", True)),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.webhooks.update_one({"webhook_id": wid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    return api_ok({"webhook": redact_sensitive(doc)}, message="Webhook saved")


@bp_admin_ops.route("/api/v1/admin/automation/webhooks/test", methods=["POST"])
@require_admin("automation_rules", "TEST")
def test_webhook():
    data = request.get_json(silent=True) or {}
    event_bus.emit(str(data.get("event") or "system.test"), {"test": True, "triggered_by": _actor_name()})
    return api_ok(message="Test webhook event dispatched")


# =========================================================================
# 8. STAGING / PRODUCTION DIFF, DRIFT, PROMOTION & APPROVALS (27-28, 91-92, 157-159)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/ops/staging", methods=["GET", "POST"])
@require_admin("staging_deploy", "VIEW")
def staging_and_drift():
    raj_db.ensure_connected()
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        action = str(data.get("action") or "save_staging").lower()
        live = raj_db.get_system_settings()

        if action == "lock_baseline":
            raj_db.core_db.staging_configs.update_one(
                {"_id": "expected_production_baseline"},
                {"$set": {"snapshot": live, "locked_by": _actor_name(), "updated_at": now_ist_str()}},
                upsert=True,
            )
            return api_ok(message="Expected Production Baseline locked for Drift Detection")

        if action == "save_staging":
            stg = deep_merge(live, data.get("config") or {})
            raj_db.core_db.staging_configs.update_one(
                {"_id": "staging_draft"},
                {"$set": {"snapshot": stg, "updated_by": _actor_name(), "updated_at": now_ist_str()}},
                upsert=True,
            )
            return api_ok({"diff": compute_dict_diff(live, stg)}, message="Staging draft saved")

        if action == "promote_to_production":
            stg_doc = raj_db.core_db.staging_configs.find_one({"_id": "staging_draft"})
            if not stg_doc or not stg_doc.get("snapshot"):
                return api_err("No staging draft exists to promote")
            ok, updated, err = raj_db.save_system_settings(stg_doc["snapshot"], _actor_name(), reason="Promoted from Staging")
            if not ok:
                return api_err(err, 409)
            raj_db.core_db.staging_configs.update_one(
                {"_id": "expected_production_baseline"},
                {"$set": {"snapshot": updated, "locked_by": _actor_name(), "updated_at": now_ist_str()}},
                upsert=True,
            )
            raj_db.logs_db.deployment_logs.insert_one({
                "deploy_id": new_id("dep"),
                "action": "PROMOTE_STAGING_TO_PROD",
                "actor": _actor_name(),
                "version": APP_VERSION,
                "created_at": now_ist_str(),
                "ts": int(time.time()),
            })
            return api_ok({"settings": updated}, message="Staging promoted to Production & Baseline updated")

    live = raj_db.get_system_settings()
    stg_doc = raj_db.core_db.staging_configs.find_one({"_id": "staging_draft"})
    diff = compute_dict_diff(live, stg_doc["snapshot"]) if (stg_doc and stg_doc.get("snapshot")) else {"has_changes": False, "added": [], "removed": [], "changed": []}
    approvals = clean_doc(list(raj_db.core_db.approval_requests.find({}).sort("ts", DESCENDING).limit(30)))
    deployments = clean_doc(list(raj_db.logs_db.deployment_logs.find({}).sort("ts", DESCENDING).limit(20)))
    return api_ok({
        "staging_exists": bool(stg_doc),
        "staging_updated_at": stg_doc.get("updated_at", "") if stg_doc else "",
        "staging_vs_prod_diff": diff,
        "drift": config_guard.detect_config_drift(),
        "approvals": approvals,
        "deployments": deployments,
    })


@bp_admin_ops.route("/api/v1/admin/ops/approvals", methods=["POST"])
@require_admin("staging_deploy", "APPROVE")
def handle_approvals():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    op = str(data.get("op") or "create").lower()

    if op == "create":
        req = security_engine.create_approval_request(
            action_type=data.get("action_type", "CONFIG_CHANGE"),
            target_id=data.get("target_id", "master_config"),
            payload=data.get("payload") or {},
            requested_by=_actor_name(),
            reason=data.get("reason", ""),
        )
        return api_ok({"approval": req}, message="Approval request created")

    aid = str(data.get("approval_id") or "").strip()
    if not aid:
        return api_err("approval_id required")
    status = "APPROVED" if op == "approve" else "REJECTED"
    raj_db.core_db.approval_requests.update_one(
        {"approval_id": aid},
        {"$set": {
            "status": status,
            "reviewed_by": _actor_name(),
            "review_note": str(data.get("note") or "")[:240],
            "updated_at": now_ist_str(),
        }},
    )
    obs_engine.log_audit(_actor_name(), "approvals", status, aid, ip=get_client_ip())
    return api_ok(message=f"Approval {status}")


# =========================================================================
# 9. BACKUP, RESTORE PREVIEW, DR DRILL & TELEGRAM EXPORT (POINTS 14, 39, 95, 131-132)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/backup/status", methods=["GET"])
@require_admin("backup_dr", "BACKUP")
def backup_status():
    raj_db.ensure_connected()
    hist = clean_doc(list(raj_db.logs_db.backup_history.find({}).sort("ts", DESCENDING).limit(20)))
    return api_ok({
        "supported_modules": sorted(list(raj_db.BACKUP_TABLES.keys())),
        "dr_sequence": ["MongoDB Atlas", "Render Core API", "Cloudflare Workers", "Termux Fleet", "Universal Portal", "Android App"],
        "history": hist,
    })


@bp_admin_ops.route("/api/v1/admin/backup/export", methods=["GET"])
@require_admin("backup_dr", "EXPORT")
def export_backup_file():
    raw_mods = str(request.args.get("modules") or "").strip()
    mods = [m.strip() for m in raw_mods.split(",") if m.strip()] if raw_mods else None
    redact = request.args.get("redact", "1") != "0"
    bundle = raj_db.export_ecosystem_backup(modules=mods, redact_secrets=redact)
    raw = json.dumps(bundle, indent=2, ensure_ascii=False, default=str)
    fname = f"Raj_MasterOS_Backup_{int(time.time())}.json"
    raj_db.logs_db.backup_history.insert_one({
        "event": "EXPORT_DOWNLOAD",
        "actor": _actor_name(),
        "counts": bundle["counts"],
        "checksum": bundle["checksum_sha256"][:16],
        "created_at": now_ist_str(),
        "ts": int(time.time()),
    })
    return Response(
        raw,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@bp_admin_ops.route("/api/v1/admin/backup/send-tg", methods=["POST"])
@require_admin("backup_dr", "BACKUP")
def send_backup_to_telegram():
    raj_db.ensure_connected()
    bot_tok, chats = alert_manager._get_bot_and_chats()
    if not bot_tok or not chats:
        return api_err("Admin Panel mein pehle Telegram Bot aur Admin Chat IDs set karein.")

    bundle = raj_db.export_ecosystem_backup(redact_secrets=True)
    raw_bytes = json.dumps(bundle, indent=2, ensure_ascii=False, default=str).encode("utf-8")
    fname = f"Raj_OS_Backup_{now_ist_str().replace(':', '-').replace(' ', '_')}.json"
    caption = f"💾 <b>Raj Master OS Backup</b>\nDate: {now_ist_str()}\nSHA256: <code>{bundle['checksum_sha256'][:16]}</code>"

    sent = 0
    for cid in chats:
        try:
            r = requests.post(
                f"https://api.telegram.org/bot{bot_tok}/sendDocument",
                data={"chat_id": cid, "caption": caption, "parse_mode": "HTML"},
                files={"document": (fname, io.BytesIO(raw_bytes), "application/json")},
                timeout=20,
            )
            if r.ok:
                sent += 1
        except Exception:
            pass

    raj_db.logs_db.backup_history.insert_one({
        "event": "TELEGRAM_BACKUP",
        "actor": _actor_name(),
        "sent_chats": sent,
        "checksum": bundle["checksum_sha256"][:16],
        "created_at": now_ist_str(),
        "ts": int(time.time()),
    })
    return api_ok({"sent_chats": sent}, message=f"JSON Backup sent to {sent} Telegram chat(s)")


@bp_admin_ops.route("/api/v1/admin/backup/import", methods=["POST"])
@require_admin("backup_dr", "RESTORE")
def import_backup_json():
    payload = request.get_json(silent=True) or {}
    dry_run = bool(request.args.get("dry_run") == "1" or payload.get("_dry_run"))
    selective = payload.get("_selective_modules")
    ok, result = raj_db.import_ecosystem_backup(payload, selective_modules=selective, dry_run=dry_run)
    if not ok:
        return api_err(result.get("message", "Import failed"), 400, result)
    if not dry_run:
        ram_cache.purge()
        raj_proxy_engine.invalidate_coaching_cache()
        raj_proxy_engine.invalidate_proxy_cache()
        obs_engine.log_audit(_actor_name(), "backup", "RESTORE", "ecosystem", new_val=result, ip=get_client_ip())
    return api_ok(result, message="Dry-run preview ready" if dry_run else "Ecosystem restored successfully")


@bp_admin_ops.route("/api/v1/admin/backup/dr-drill", methods=["POST"])
@require_admin("backup_dr", "TEST")
def run_dr_drill():
    """Point 131: Non-destructive Backup Restore Verification Drill."""
    bundle = raj_db.export_ecosystem_backup(modules=["system_settings", "proxies", "coachings"], redact_secrets=True)
    ok, report = raj_db.validate_backup_payload(bundle)
    raj_db.logs_db.backup_history.insert_one({
        "event": "DR_DRILL",
        "actor": _actor_name(),
        "passed": ok,
        "checksum": bundle["checksum_sha256"][:16],
        "created_at": now_ist_str(),
        "ts": int(time.time()),
    })
    return api_ok({"passed": ok, "report": report}, message="DR Restore Verification Drill PASSED" if ok else "DR Drill FAILED")


# =========================================================================
# 10. DYNAMIC AUTO-DISCOVERY FEATURE MODULE BUILDER (AUTO-RENDERS IN ADMIN UI!)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/system/custom-modules", methods=["GET", "POST"])
@require_admin("custom_modules", "VIEW")
def manage_custom_modules():
    raj_db.ensure_connected()
    if request.method == "GET":
        mods = clean_doc(list(raj_db.core_db.custom_modules.find({}).sort("order", ASCENDING)))
        return api_ok({"custom_modules": mods})

    data = request.get_json(silent=True) or {}
    ok, mod, err = raj_db.create_or_update_custom_module(data, actor=_actor_name())
    if not ok:
        return api_err(err, 400)
    obs_engine.log_audit(_actor_name(), "custom_modules", "UPSERT_MODULE", mod["id"], new_val=mod, ip=get_client_ip())
    return api_ok({"module": mod, "all_modules": raj_db.list_all_modules()}, message=f"Feature module '{mod['name']}' is now live in Admin Panel!")


@bp_admin_ops.route("/api/v1/admin/system/custom-modules/<mod_id>", methods=["DELETE"])
@require_admin("custom_modules", "DELETE")
def delete_custom_module(mod_id):
    raj_db.ensure_connected()
    raj_db.core_db.custom_modules.delete_one({"id": mod_id})
    return api_ok({"all_modules": raj_db.list_all_modules()}, message="Custom module removed")


@bp_admin_ops.route("/api/v1/admin/system/custom-modules/<mod_id>/records", methods=["GET", "POST"])
@require_admin("custom_modules", "VIEW")
def manage_custom_module_records(mod_id):
    raj_db.ensure_connected()
    mod = raj_db.core_db.custom_modules.find_one({"id": mod_id})
    if not mod:
        return api_err("Custom module not found", 404)

    if request.method == "GET":
        q = {"module_id": mod_id}
        if request.args.get("coaching_slug"):
            q["coaching_slug"] = request.args.get("coaching_slug")
        rows = clean_doc(list(raj_db.core_db.custom_module_records.find(q).sort("created_ts", DESCENDING).limit(100)))
        return api_ok({"module": clean_doc(mod), "records": rows})

    data = request.get_json(silent=True) or {}
    rec_id = str(data.get("record_id") or "").strip() or new_id("rec")
    doc = {
        "record_id": rec_id,
        "module_id": mod_id,
        "coaching_slug": str(data.get("coaching_slug") or ""),
        "values": data.get("values") or data,
        "updated_by": _actor_name(),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.custom_module_records.update_one(
        {"record_id": rec_id, "module_id": mod_id},
        {"$set": doc, "$setOnInsert": {"created_at": now_ist_str(), "created_ts": int(time.time())}},
        upsert=True,
    )
    obs_engine.log_audit(_actor_name(), f"custom:{mod_id}", "UPSERT", rec_id, new_val=doc, ip=get_client_ip())
    return api_ok({"record": doc}, message="Record saved")


@bp_admin_ops.route("/api/v1/admin/system/custom-modules/<mod_id>/records/<rec_id>", methods=["DELETE"])
@require_admin("custom_modules", "DELETE")
def delete_custom_module_record(mod_id, rec_id):
    raj_db.ensure_connected()
    raj_db.core_db.custom_module_records.delete_one({"module_id": mod_id, "record_id": rec_id})
    return api_ok(message="Record deleted")


# =========================================================================
# 11. MASTER GLOBAL SEARCH & SETTINGS SEARCH (POINTS 9, 35, 47)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/search/global", methods=["GET"])
@require_admin("global_dashboard", "VIEW")
def master_global_search():
    raj_db.ensure_connected()
    q = str(request.args.get("q") or "").strip()
    if len(q) < 2:
        return api_ok({"query": q, "results": {}, "settings_matches": []})

    rgx = {"$regex": re.escape(q), "$options": "i"}
    results = {
        "coachings": clean_doc(list(raj_db.core_db.coachings.find({"$or": [{"name": rgx}, {"slug": rgx}]}, {"slug": 1, "name": 1, "status": 1}).limit(8))),
        "custom_urls": clean_doc(list(raj_db.core_db.custom_routes.find({"$or": [{"slug": rgx}, {"coaching_slug": rgx}]}).limit(8))),
        "proxies": clean_doc(list(raj_db.core_db.proxies.find({"$or": [{"name": rgx}, {"url": rgx}]}).limit(8))),
        "users": clean_doc(list(raj_db.users_db.users.find({"$or": [{"name": rgx}, {"phone": rgx}, {"user_id": rgx}]}, {"user_id": 1, "name": 1, "phone": 1, "coaching_slug": 1}).limit(8))),
        "courses": raj_db.find_all_course_shards("courses", {"$or": [{"course_name": rgx}, {"course_id": rgx}]}, {"course_id": 1, "course_name": 1, "coaching_slug": 1}, limit=8),
        "lectures": raj_db.find_all_course_shards("lectures", {"$or": [{"title": rgx}, {"lecture_id": rgx}]}, {"lecture_id": 1, "title": 1, "course_name": 1, "coaching_slug": 1}, limit=8),
        "exams": clean_doc(list(raj_db.users_db.cbt_exams.find({"$or": [{"title": rgx}, {"exam_id": rgx}]}, {"exam_id": 1, "title": 1, "coaching_slug": 1}).limit(8))),
        "errors": clean_doc(list(raj_db.logs_db.error_logs.find({"$or": [{"message": rgx}, {"endpoint": rgx}]}).limit(6))),
    }

    # Point 47: Instant Master Settings Search
    flat = _flatten_dict(redact_sensitive(raj_db.get_system_settings()))
    ql = q.lower()
    settings_matches = [item for item in flat if ql in item["path"].lower() or ql in str(item["value"]).lower()][:20]

    return api_ok({"query": q, "results": results, "settings_matches": settings_matches})


# =========================================================================
# 12. RED EMERGENCY CONTROL CENTER (POINT 34 — ALL 16 KILL-SWITCHES)
# =========================================================================
@bp_admin_ops.route("/api/v1/admin/emergency", methods=["GET", "POST"])
@require_admin("emergency_center", "EMERGENCY_STOP")
def red_emergency_center():
    raj_db.ensure_connected()
    if request.method == "GET":
        s = raj_db.get_system_settings()
        return api_ok({
            "emergency": s.get("emergency") or {},
            "system": {
                "maintenance_mode": (s.get("system") or {}).get("maintenance_mode", False),
                "read_only_mode": (s.get("system") or {}).get("read_only_mode", False),
            },
            "termux_global": s.get("termux_global") or {},
        })

    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return api_err("Emergency actions require confirm=true", 400)

    action = str(data.get("action") or "").strip().upper()
    enable = bool(data.get("enable", True))
    reason = str(data.get("reason") or "Emergency action from Red Panel")
    actor = _actor_name()

    updates = {"emergency": {"last_emergency_note": f"{action} ({'ON' if enable else 'OFF'}) by {actor}", "updated_at": now_ist_str()}}

    if action == "STOP_ALL":
        updates["emergency"].update({
            "stop_all": enable, "stop_api": enable, "stop_login": enable,
            "stop_upload": enable, "stop_scanner": enable, "stop_termux": enable,
            "stop_telegram": enable, "stop_youtube": enable, "emergency_lockdown": enable,
        })
        updates["system"] = {"maintenance_mode": enable}
        updates["termux_global"] = {"state": "PAUSED" if enable else "RUNNING", "yt_worker_enabled": not enable, "tg_worker_enabled": not enable}
    elif action == "STOP_API":
        updates["emergency"]["stop_api"] = enable
    elif action == "STOP_LOGIN":
        updates["emergency"]["stop_login"] = enable
    elif action == "STOP_UPLOAD":
        updates["emergency"]["stop_upload"] = enable
        updates["termux_global"] = {"state": "PAUSED" if enable else "RUNNING"}
    elif action == "STOP_SCANNER":
        updates["emergency"]["stop_scanner"] = enable
    elif action == "STOP_TERMUX":
        updates["emergency"]["stop_termux"] = enable
        updates["termux_global"] = {"state": "PAUSED" if enable else "RUNNING"}
    elif action == "STOP_TELEGRAM":
        updates["emergency"]["stop_telegram"] = enable
        updates["termux_global"] = {"tg_worker_enabled": not enable}
    elif action == "STOP_YOUTUBE":
        updates["emergency"]["stop_youtube"] = enable
        updates["termux_global"] = {"yt_worker_enabled": not enable}
    elif action == "GLOBAL_MAINTENANCE":
        updates["system"] = {"maintenance_mode": enable, "maintenance_message": str(data.get("message") or "Emergency maintenance in progress.")}
    elif action == "GLOBAL_READ_ONLY":
        updates["system"] = {"read_only_mode": enable}
    elif action == "DISABLE_REGISTRATION":
        updates["emergency"]["disable_registration"] = enable
    elif action == "DISABLE_PAYMENTS":
        updates["emergency"]["disable_payments"] = enable
    elif action == "GLOBAL_LOGOUT":
        raj_db.users_db.user_sessions.update_many({}, {"$set": {"revoked": True, "revoked_at": now_ist_str()}})
    elif action == "REVOKE_ALL_WORKER_TOKENS":
        raj_db.core_db.worker_devices.update_many({}, {"$set": {"revoked": True, "updated_at": now_ist_str()}})
    elif action == "FLUSH_ALL_CACHE":
        ram_cache.purge()
        circuit_breaker.reset()
    else:
        return api_err(f"Unknown emergency action: {action}")

    ok, updated, err = raj_db.save_system_settings(updates, admin_actor=actor, reason=f"EMERGENCY: {action} - {reason}")
    if not ok:
        return api_err(err, 409)

    ram_cache.purge()
    obs_engine.log_audit(actor, "emergency_center", action, "global", new_val={"enable": enable, "reason": reason}, ip=get_client_ip())
    alert_manager.send_telegram_alert(
        f"EMERGENCY: {action}",
        f"Triggered by <b>{actor}</b> -> <b>{'ACTIVATED' if enable else 'CLEARED'}</b>\nReason: {reason}",
        severity="CRITICAL",
        alert_key=f"emg_{action}",
        cooldown_sec=5,
    )
    event_bus.emit("emergency.triggered", {"action": action, "enable": enable, "actor": actor})
    return api_ok({"settings": updated}, message=f"Emergency action '{action}' applied")
