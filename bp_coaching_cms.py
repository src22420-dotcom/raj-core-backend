# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 7/22: bp_coaching_cms.py
# Blueprint 2: Per-Coaching Separate Folders, 1-Click Clone & Templates,
# Unlimited Custom URLs, Built-In Live API Workbench, Token Vault,
# Full Course CMS (Draft/Schedule/Archive/Bulk/QA/Validation/Override),
# Multi-Coaching Dual Scanner (YT/TG), Queue/DLQ, YouTube Quota & Storage
# Analytics, Telegram Multi-Bot Pool & 1-Click Channel Restore Jobs
# =========================================================================

import base64
import copy
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone

import requests
from flask import Blueprint, g, request
from pymongo import ASCENDING, DESCENDING

try:
    from zoneinfo import ZoneInfo
    PT_TZ = ZoneInfo("America/Los_Angeles")
except Exception:
    PT_TZ = timezone(timedelta(hours=-8))

from raj_config import DEFAULT_COACHING_TEMPLATE, IST
from raj_core_engine import (
    alert_manager,
    api_err,
    api_ok,
    config_guard,
    event_bus,
    get_client_ip,
    obs_engine,
    ram_cache,
    require_admin,
)
from raj_db import (
    clean_doc,
    deep_merge,
    new_id,
    now_ist,
    now_ist_str,
    raj_db,
    redact_sensitive,
)
from raj_proxy_engine import raj_proxy_engine

bp_coaching_cms = Blueprint("bp_coaching_cms", __name__)

# In-memory scanner state per process (Render 512MB safe — only 1 scan thread at a time)
_SCAN_LOCK = threading.RLock()
_SCAN_STATE = {
    "running": False,
    "stop_requested": False,
    "status": "IDLE",
    "coaching_slug": "",
    "scan_target": "both",
    "current_phase": "Ready",
    "progress_percent": 0,
    "courses_total": 0,
    "courses_done": 0,
    "new_lectures_queued": 0,
    "requeued_missing": 0,
    "existing_skipped": 0,
    "started_at": "",
    "finished_at": "",
    "logs": [],
}


def _actor_name():
    act = getattr(g, "admin_actor", None) or {}
    return str(act.get("username") or "raj_super")


def _scan_log(msg):
    line = f"[{now_ist().strftime('%I:%M:%S %p')}] {msg}"
    with _SCAN_LOCK:
        _SCAN_STATE["logs"].append(line)
        if len(_SCAN_STATE["logs"]) > 120:
            _SCAN_STATE["logs"] = _SCAN_STATE["logs"][-120:]


def _extract_yt_id(raw):
    s = str(raw or "").strip()
    m = re.search(r"(?:youtu\.be/|v=|embed/|shorts/|live/)([A-Za-z0-9_-]{11})", s)
    if m:
        return m.group(1)
    return s if re.fullmatch(r"[A-Za-z0-9_-]{11}", s) else s


def _extract_drive_id(raw):
    s = str(raw or "").strip()
    m = re.search(r"/d/([A-Za-z0-9_-]{15,})", s) or re.search(r"[?&]id=([A-Za-z0-9_-]{15,})", s)
    return m.group(1) if m else s


def _decode_jwt_uid(token_str):
    try:
        parts = str(token_str or "").strip().split(".")
        if len(parts) >= 2:
            p = parts[1].replace("-", "+").replace("_", "/")
            p += "=" * (-len(p) % 4)
            payload = json.loads(base64.b64decode(p).decode("utf-8", errors="ignore"))
            for key in ("id", "userid", "user_id", "sub", "uid"):
                if payload.get(key):
                    return str(payload[key])
    except Exception:
        pass
    return ""


def _compute_yt_quota_reset_info():
    """YouTube API v3 daily quota resets at 12:00 AM Pacific Time (PT)."""
    now_pt = datetime.now(PT_TZ)
    nxt_pt = (now_pt + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    nxt_ist = nxt_pt.astimezone(IST)
    rem_sec = max(0, int((nxt_pt - now_pt).total_seconds()))
    hrs, rem = divmod(rem_sec, 3600)
    mins = rem // 60
    return {
        "today_pt": now_pt.strftime("%Y-%m-%d"),
        "reset_ts": int(nxt_pt.timestamp()),
        "reset_ist": nxt_ist.strftime("%d-%m-%Y %I:%M %p IST"),
        "remaining_sec": rem_sec,
        "remaining_text": f"{hrs}h {mins}m",
    }


def _format_rem_sec(sec):
    sec = max(0, int(sec or 0))
    if sec == 0:
        return "Ready Now"
    h, r = divmod(sec, 3600)
    m = r // 60
    return f"{h}h {m}m"


# =========================================================================
# 1. PER-COACHING SEPARATE FOLDERS CRUD, 1-CLICK CLONE & TEMPLATES (37, 38)
# =========================================================================
@bp_coaching_cms.route("/api/v1/admin/coachings", methods=["GET"])
@require_admin("coachings", "VIEW")
def list_coachings():
    raj_db.ensure_connected()
    rows = []
    for c in raj_db.core_db.coachings.find({}).sort("name", ASCENDING):
        d = clean_doc(c)
        slug = d["slug"]
        d["stats"] = {
            "custom_urls_active": raj_db.core_db.custom_routes.count_documents({"coaching_slug": slug, "status": "ACTIVE"}),
            "custom_urls_total": raj_db.core_db.custom_routes.count_documents({"coaching_slug": slug}),
            "users_count": raj_db.users_db.users.count_documents({"coaching_slug": slug}),
            "courses_count": sum(sh["db"].courses.count_documents({"coaching_slug": slug}) for sh in raj_db.course_shards),
            "lectures_count": sum(sh["db"].lectures.count_documents({"coaching_slug": slug}) for sh in raj_db.course_shards),
        }
        rows.append(d)
    return api_ok({"coachings": rows, "default_template": DEFAULT_COACHING_TEMPLATE})


@bp_coaching_cms.route("/api/v1/admin/coachings/<slug>", methods=["GET"])
@require_admin("coachings", "VIEW")
def get_single_coaching(slug):
    c = raj_proxy_engine.get_coaching(slug)
    if not c:
        return api_err("Coaching not found", 404)
    routes = clean_doc(list(raj_db.core_db.custom_routes.find({"coaching_slug": c["slug"]}).sort("created_at", DESCENDING)))
    tokens = []
    for sh in raj_db.course_shards:
        for td in sh["db"].scanner_tokens.find({"coaching_slug": c["slug"]}):
            t = clean_doc(td)
            raw_t = str(t.get("token") or "")
            t["token_masked"] = f"{raw_t[:12]}...{raw_t[-6:]}" if len(raw_t) > 20 else "***"
            t.pop("token", None)
            tokens.append(t)
    return api_ok({"coaching": c, "custom_routes": routes, "scanner_tokens": tokens})


@bp_coaching_cms.route("/api/v1/admin/coachings", methods=["POST"])
@require_admin("coachings", "CREATE")
def create_or_update_coaching():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    expected_version = data.pop("expected_version", None)
    reason = str(data.pop("reason", "") or "")

    ok_v, errs, warns = config_guard.validate_coaching_payload(data)
    if not ok_v:
        return api_err("Coaching validation failed", 400, {"errors": errs, "warnings": warns})

    raw_slug = str(data.get("slug") or data.get("name") or "").strip().lower()
    slug = re.sub(r"[^a-z0-9-]+", "-", raw_slug).strip("-")
    if not slug:
        return api_err("Valid slug required")

    existing = raj_db.core_db.coachings.find_one({"slug": slug})
    if existing:
        merged = deep_merge(clean_doc(existing), data)
        merged["slug"] = slug
        merged.pop("_id", None)
        ok_u, updated, err_u = raj_db.update_with_lock(
            raj_db.core_db, "coachings", {"slug": slug}, merged, expected_version
        )
        if not ok_u:
            return api_err(err_u, 409, {"latest": updated})
        raj_proxy_engine.invalidate_coaching_cache(slug)
        raj_db.save_config_version("coaching", slug, clean_doc(existing), updated, _actor_name(), reason or "Coaching updated")
        obs_engine.log_audit(_actor_name(), "coachings", "EDIT", slug, old_val=existing, new_val=updated, reason=reason, ip=get_client_ip())
        return api_ok({"coaching": updated, "warnings": warns}, message=f"Coaching '{slug}' updated")

    doc = raj_db.build_new_coaching_doc(data, actor=_actor_name())
    raj_db.core_db.coachings.insert_one(doc)
    raj_proxy_engine.invalidate_coaching_cache(slug)
    saved = clean_doc(raj_db.core_db.coachings.find_one({"slug": slug}))

    # Auto-create default active Custom URL matching the coaching slug
    raj_db.core_db.custom_routes.update_one(
        {"slug": slug},
        {"$setOnInsert": {
            "slug": slug,
            "coaching_slug": slug,
            "label": "Default Primary URL",
            "status": "ACTIVE",
            "redirect_to": "",
            "disabled_message": "",
            "expires_at": "",
            "access_pin": "",
            "allowed_course_ids": [],
            "ui_override": {},
            "hits": 0,
            "created_by": _actor_name(),
            "created_at": now_ist_str(),
            "updated_at": now_ist_str(),
        }},
        upsert=True,
    )

    raj_db.save_config_version("coaching", slug, {}, saved, _actor_name(), "Coaching created")
    obs_engine.log_audit(_actor_name(), "coachings", "CREATE", slug, new_val=saved, ip=get_client_ip())
    return api_ok({"coaching": saved, "warnings": warns}, message=f"Coaching '{saved['name']}' created", status_code=201)


@bp_coaching_cms.route("/api/v1/admin/coachings/<slug>/status", methods=["POST"])
@require_admin("coachings", "EDIT")
def quick_toggle_coaching_status(slug):
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    status = str(data.get("status") or "LIVE").upper()
    if status not in ("LIVE", "MAINTENANCE", "DISABLED"):
        return api_err("Status must be LIVE, MAINTENANCE, or DISABLED")
    upd = {"status": status, "updated_at": now_ist_str()}
    if "maintenance_message" in data:
        upd["maintenance_message"] = str(data["maintenance_message"])[:400]
    res = raj_db.core_db.coachings.update_one({"slug": slug}, {"$set": upd, "$inc": {"_version": 1}})
    if res.matched_count == 0:
        return api_err("Coaching not found", 404)
    raj_proxy_engine.invalidate_coaching_cache(slug)
    obs_engine.log_audit(_actor_name(), "coachings", "STATUS_CHANGE", slug, new_val=upd, ip=get_client_ip())
    return api_ok({"slug": slug, "status": status}, message=f"Coaching '{slug}' set to {status}")


@bp_coaching_cms.route("/api/v1/admin/coachings/<slug>/clone", methods=["POST"])
@require_admin("coachings", "CREATE")
def clone_coaching(slug):
    """Point 38: 1-Click Clone Coaching Profile with new Name/Slug/URL/Logo."""
    raj_db.ensure_connected()
    src = raj_db.core_db.coachings.find_one({"slug": slug})
    if not src:
        return api_err("Source coaching not found", 404)
    data = request.get_json(silent=True) or {}
    new_name = str(data.get("name") or f"{src.get('name', slug)} Copy").strip()
    raw_new_slug = str(data.get("slug") or new_name).strip().lower()
    new_slug = re.sub(r"[^a-z0-9-]+", "-", raw_new_slug).strip("-")
    if not new_slug or raj_db.core_db.coachings.find_one({"slug": new_slug}):
        return api_err(f"Target slug '{new_slug}' is invalid or already exists", 409)

    cloned = copy.deepcopy(clean_doc(src))
    cloned.pop("_id", None)
    cloned["slug"] = new_slug
    cloned["name"] = new_name
    if data.get("logo_url"):
        cloned["logo_url"] = str(data["logo_url"]).strip()
    if data.get("accent_color"):
        cloned["accent_color"] = str(data["accent_color"]).strip()
    if data.get("api_base_url"):
        cloned.setdefault("api_config", {})["api_base_url"] = str(data["api_base_url"]).strip()
    if data.get("tg_group_id") is not None:
        cloned.setdefault("archiver_config", {})["tg_group_id"] = str(data["tg_group_id"]).strip()

    cloned["_version"] = 1
    cloned["cloned_from"] = slug
    cloned["created_by"] = _actor_name()
    cloned["created_at"] = now_ist_str()
    cloned["updated_at"] = now_ist_str()
    raj_db.core_db.coachings.insert_one(cloned)
    raj_proxy_engine.invalidate_coaching_cache(new_slug)

    obs_engine.log_audit(_actor_name(), "coachings", "CLONE", new_slug, new_val={"from": slug}, ip=get_client_ip())
    return api_ok({"coaching": clean_doc(cloned)}, message=f"Cloned '{slug}' -> '{new_slug}'!", status_code=201)


@bp_coaching_cms.route("/api/v1/admin/coachings/<slug>", methods=["DELETE"])
@require_admin("coachings", "DELETE")
def delete_coaching(slug):
    raj_db.ensure_connected()
    old = raj_db.core_db.coachings.find_one({"slug": slug})
    if not old:
        return api_err("Coaching not found", 404)
    raj_db.core_db.coachings.delete_one({"slug": slug})
    raj_db.core_db.custom_routes.delete_many({"coaching_slug": slug})
    raj_proxy_engine.invalidate_coaching_cache(slug)
    obs_engine.log_audit(_actor_name(), "coachings", "DELETE", slug, old_val=clean_doc(old), ip=get_client_ip())
    return api_ok(message=f"Coaching '{slug}' and its custom URLs deleted")


# =========================================================================
# 2. UNLIMITED CUSTOM URL MANAGER (CREATE / DISABLE / REDIRECT / PIN / EXPIRY)
# =========================================================================
@bp_coaching_cms.route("/api/v1/admin/custom-routes", methods=["GET", "POST"])
@require_admin("custom_urls", "VIEW")
def manage_custom_routes():
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {}
        if request.args.get("coaching_slug"):
            q["coaching_slug"] = str(request.args.get("coaching_slug")).strip().lower()
        rows = clean_doc(list(raj_db.core_db.custom_routes.find(q).sort("updated_at", DESCENDING)))
        return api_ok({"routes": rows})

    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    raw_slug = str(data.get("slug") or "").strip().lower()
    r_slug = re.sub(r"[^a-z0-9-]+", "-", raw_slug).strip("-")

    if not c_slug or not raj_db.core_db.coachings.find_one({"slug": c_slug}):
        return api_err("Valid coaching_slug required")
    if not r_slug:
        return api_err("Valid custom URL slug required (e.g. rwa-2026-vip)")

    status = str(data.get("status") or "ACTIVE").upper()
    if status not in ("ACTIVE", "DISABLED", "REDIRECT"):
        return api_err("Status must be ACTIVE, DISABLED, or REDIRECT")

    doc = {
        "slug": r_slug,
        "coaching_slug": c_slug,
        "label": str(data.get("label") or r_slug).strip(),
        "status": status,
        "redirect_to": str(data.get("redirect_to") or "").strip(),
        "disabled_message": str(data.get("disabled_message") or "").strip(),
        "expires_at": str(data.get("expires_at") or "").strip(),
        "access_pin": str(data.get("access_pin") or "").strip(),
        "allowed_course_ids": [str(x).strip() for x in (data.get("allowed_course_ids") or []) if str(x).strip()],
        "ui_override": data.get("ui_override") if isinstance(data.get("ui_override"), dict) else {},
        "updated_by": _actor_name(),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.custom_routes.update_one(
        {"slug": r_slug},
        {"$set": doc, "$setOnInsert": {"hits": 0, "created_by": _actor_name(), "created_at": now_ist_str()}},
        upsert=True,
    )
    ram_cache.purge("route::")
    obs_engine.log_audit(_actor_name(), "custom_urls", "UPSERT", r_slug, new_val=doc, ip=get_client_ip())
    return api_ok({"route": clean_doc(raj_db.core_db.custom_routes.find_one({"slug": r_slug}))}, message=f"Custom URL '?u={r_slug}' saved!")


@bp_coaching_cms.route("/api/v1/admin/custom-routes/<route_slug>", methods=["DELETE"])
@require_admin("custom_urls", "DELETE")
def delete_custom_route(route_slug):
    raj_db.ensure_connected()
    raj_db.core_db.custom_routes.delete_one({"slug": route_slug})
    ram_cache.purge("route::")
    obs_engine.log_audit(_actor_name(), "custom_urls", "DELETE", route_slug, ip=get_client_ip())
    return api_ok(message=f"Custom URL '{route_slug}' deleted")


# =========================================================================
# 3. BUILT-IN LIVE API WORKBENCH (MINI-POSTMAN INSIDE ADMIN PANEL)
# =========================================================================
@bp_coaching_cms.route("/api/v1/admin/workbench/test", methods=["POST"])
@require_admin("api_workbench", "TEST")
def workbench_test_endpoint():
    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    ep_key = str(data.get("endpoint_key") or "my_courses").strip()
    if not c_slug:
        return api_err("coaching_slug required")

    token = str(data.get("token") or "").strip()
    uid = str(data.get("uid") or "").strip() or _decode_jwt_uid(token)

    # Auto-pick active scanner token for this coaching if blank
    if not token:
        for sh in raj_db.course_shards:
            td = sh["db"].scanner_tokens.find_one({"coaching_slug": c_slug, "active": {"$ne": False}})
            if td and td.get("token"):
                token = str(td["token"])
                uid = uid or str(td.get("user_id") or "")
                break

    res = raj_proxy_engine.run_workbench_test(
        coaching_slug=c_slug,
        endpoint_key=ep_key,
        params=data.get("params") or {},
        token=token,
        uid=uid,
        override_proxy_id=str(data.get("override_proxy_id") or "").strip(),
    )
    return api_ok({"workbench": res})


# =========================================================================
# 4. PER-COACHING TOKEN VAULT & LIVE VERIFICATION
# =========================================================================
@bp_coaching_cms.route("/api/v1/admin/tokens", methods=["GET", "POST", "DELETE"])
@require_admin("coachings", "VIEW")
def manage_scanner_tokens():
    raj_db.ensure_connected()
    if request.method == "GET":
        c_slug = str(request.args.get("coaching_slug") or "").strip().lower()
        q = {"coaching_slug": c_slug} if c_slug else {}
        rows = raj_db.find_all_course_shards("scanner_tokens", q)
        for r in rows:
            rt = str(r.get("token") or "")
            r["token_masked"] = f"{rt[:10]}...{rt[-6:]}" if len(rt) > 18 else "***"
            r.pop("token", None)
        return api_ok({"tokens": rows})

    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    if not c_slug:
        return api_err("coaching_slug required")

    if request.method == "DELETE":
        uid = str(data.get("user_id") or "").strip()
        for sh in raj_db.course_shards:
            sh["db"].scanner_tokens.delete_many({"coaching_slug": c_slug, "user_id": uid})
        return api_ok(message="Scanner token removed")

    raw_tok = str(data.get("token") or "").strip()
    if not raw_tok:
        return api_err("Token required")
    uid = str(data.get("user_id") or "").strip() or _decode_jwt_uid(raw_tok) or new_id("uid")
    label = str(data.get("label") or f"Account {uid}").strip()

    # Optional live verify against coaching's `my_courses` endpoint
    courses_preview = []
    verified = False
    verify_msg = "Saved"
    if data.get("verify", True):
        test_res = raj_proxy_engine.execute_endpoint(c_slug, "my_courses", token=raw_tok, uid=uid, use_cache=False)
        if test_res.get("ok"):
            verified = True
            norm = test_res.get("normalized")
            courses_preview = norm if isinstance(norm, list) else (test_res.get("data") if isinstance(test_res.get("data"), list) else [])
            verify_msg = f"Verified ({len(courses_preview)} courses found)"
        else:
            verify_msg = f"Saved (Verify note: {test_res.get('error', 'Failed')})"

    doc = {
        "coaching_slug": c_slug,
        "user_id": uid,
        "label": label,
        "token": raw_tok,
        "active": True,
        "verified": verified,
        "courses_count": len(courses_preview),
        "updated_at": now_ist_str(),
    }
    ok_u, shard_lbl = raj_db.update_one_course_shards(
        "scanner_tokens", {"coaching_slug": c_slug, "user_id": uid}, {"$set": doc}, upsert_if_missing=True
    )
    if not ok_u:
        return api_err(f"DB Error: {shard_lbl}", 507)

    obs_engine.log_audit(_actor_name(), "tokens", "SAVE_TOKEN", f"{c_slug}:{uid}", ip=get_client_ip())
    return api_ok({
        "user_id": uid,
        "verified": verified,
        "courses": courses_preview,
    }, message=verify_msg)


# =========================================================================
# 5. FULL COURSE CMS + QA + VALIDATION + MANUAL OVERRIDE (POINTS 4, 15-16, 65-67)
# =========================================================================
def _compute_course_stats(coaching_slug, course_id):
    yt_done = yt_pend = yt_fail = 0
    tg_done = tg_pend = tg_fail = 0
    total = 0
    total_bytes = 0
    for sh in raj_db.course_shards:
        for l in sh["db"].lectures.find(
            {"coaching_slug": coaching_slug, "course_id": str(course_id)},
            {"yt_video_id": 1, "yt_status": 1, "tg_video_msg_id": 1, "tg_status": 1, "video_size_bytes": 1, "pdf_size_bytes": 1},
        ):
            total += 1
            total_bytes += int(l.get("video_size_bytes") or 0) + int(l.get("pdf_size_bytes") or 0)
            if l.get("yt_video_id") or l.get("yt_status") == "completed":
                yt_done += 1
            elif l.get("yt_status") == "failed":
                yt_fail += 1
            elif l.get("yt_status") != "skipped":
                yt_pend += 1

            if l.get("tg_video_msg_id") or l.get("tg_status") == "completed":
                tg_done += 1
            elif l.get("tg_status") == "failed":
                tg_fail += 1
            elif l.get("tg_status") != "skipped":
                tg_pend += 1

    yt_pct = round((yt_done / max(1, total)) * 100) if total else 0
    tg_pct = round((tg_done / max(1, total)) * 100) if total else 0
    return {
        "total_lectures": total,
        "storage_gb": round(total_bytes / (1024 ** 3), 2),
        "yt_stats": {"completed": yt_done, "pending": yt_pend, "failed": yt_fail, "progress_pct": yt_pct},
        "tg_stats": {"completed": tg_done, "pending": tg_pend, "failed": tg_fail, "progress_pct": tg_pct},
    }


@bp_coaching_cms.route("/api/v1/admin/cms/courses", methods=["GET", "POST"])
@require_admin("cms_content", "VIEW")
def cms_courses():
    raj_db.ensure_connected()
    if request.method == "GET":
        c_slug = str(request.args.get("coaching_slug") or "").strip().lower()
        status_f = str(request.args.get("publish_status") or "").strip().lower()
        q = {}
        if c_slug:
            q["coaching_slug"] = c_slug
        if status_f:
            q["publish_status"] = status_f

        courses = raj_db.find_all_course_shards("courses", q)
        for c in courses:
            c.update(_compute_course_stats(c.get("coaching_slug", ""), c.get("course_id", "")))
        courses.sort(key=lambda x: (0 if x.get("priority") == "high" else 1, str(x.get("course_name", ""))))
        return api_ok({"courses": courses})

    # Create / Edit Course (supports Draft, Scheduled Publish, Archive, Tags, Category)
    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    course_id = str(data.get("course_id") or "").strip() or new_id("crs")
    name = str(data.get("course_name") or "").strip()
    if not c_slug or not name:
        return api_err("coaching_slug and course_name required")

    pub_status = str(data.get("publish_status") or "published").lower()  # draft | scheduled | published | archived
    # Point 66: Pre-Publish Automatic Content Validation
    if pub_status == "published" and not data.get("skip_validation"):
        missing = []
        if len(name) < 2:
            missing.append("course_name")
        if missing:
            return api_err("Pre-publish checklist failed", 400, {"missing_fields": missing})

    doc = {
        "coaching_slug": c_slug,
        "course_id": course_id,
        "course_name": name,
        "description": str(data.get("description") or "")[:1000],
        "category": str(data.get("category") or "General"),
        "tags": data.get("tags") if isinstance(data.get("tags"), list) else [],
        "source_logo": str(data.get("exam_logo") or data.get("source_logo") or "").strip(),
        "exam_logo": str(data.get("exam_logo") or data.get("source_logo") or "").strip(),
        "publish_status": pub_status,
        "scheduled_publish_at": str(data.get("scheduled_publish_at") or ""),
        "tg_channel_id": str(data.get("tg_channel_id") or "").strip(),
        "tg_channel_link": str(data.get("tg_channel_link") or "").strip(),
        "upload_mode": str(data.get("upload_mode") or "both").lower(),
        "priority": str(data.get("priority") or "normal").lower(),
        "playback_mode": str(data.get("playback_mode") or "vault_first").lower(),
        "is_paid": bool(data.get("is_paid", True)),
        "price_inr": float(data.get("price_inr", 0)),
        "updated_at": now_ist_str(),
    }
    ok_u, lbl = raj_db.update_one_course_shards(
        "courses",
        {"coaching_slug": c_slug, "course_id": course_id},
        {"$set": doc, "$setOnInsert": {"created_at": now_ist_str(), "thumb_status": "pending"}},
        upsert_if_missing=True,
    )
    if not ok_u:
        return api_err(f"Storage Error: {lbl}", 507)

    if pub_status == "published":
        event_bus.emit("course.published", {"coaching_slug": c_slug, "course_id": course_id, "course_name": name})
    obs_engine.log_audit(_actor_name(), "cms_courses", "UPSERT", f"{c_slug}:{course_id}", new_val=doc, ip=get_client_ip())
    return api_ok({"course": doc}, message="Course saved")


@bp_coaching_cms.route("/api/v1/admin/cms/courses/delete", methods=["POST"])
@require_admin("cms_content", "DELETE")
def cms_delete_or_archive_course():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    course_id = str(data.get("course_id") or "").strip()
    hard_delete = bool(data.get("hard_delete", False))
    if not c_slug or not course_id:
        return api_err("coaching_slug and course_id required")

    if not hard_delete:
        raj_db.update_one_course_shards(
            "courses", {"coaching_slug": c_slug, "course_id": course_id},
            {"$set": {"publish_status": "archived", "updated_at": now_ist_str()}}
        )
        return api_ok(message=f"Course #{course_id} archived safely (can be restored anytime)")

    for sh in raj_db.course_shards:
        sh["db"].courses.delete_many({"coaching_slug": c_slug, "course_id": course_id})
        sh["db"].subjects.delete_many({"coaching_slug": c_slug, "course_id": course_id})
        sh["db"].topics.delete_many({"coaching_slug": c_slug, "course_id": course_id})
        sh["db"].lectures.delete_many({"coaching_slug": c_slug, "course_id": course_id})
    obs_engine.log_audit(_actor_name(), "cms_courses", "HARD_DELETE", f"{c_slug}:{course_id}", ip=get_client_ip())
    return api_ok(message=f"Course #{course_id} permanently deleted")


@bp_coaching_cms.route("/api/v1/admin/cms/subjects", methods=["GET", "POST"])
@require_admin("cms_content", "VIEW")
def cms_subjects():
    raj_db.ensure_connected()
    if request.method == "GET":
        c_slug = str(request.args.get("coaching_slug") or "").strip().lower()
        cid = str(request.args.get("course_id") or "").strip()
        q = {"coaching_slug": c_slug, "course_id": cid}
        rows = raj_db.find_all_course_shards("subjects", q)
        return api_ok({"subjects": rows})

    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    cid = str(data.get("course_id") or "").strip()
    sid = str(data.get("subject_id") or "").strip() or new_id("sub")
    if not c_slug or not cid:
        return api_err("coaching_slug and course_id required")

    upd = {"updated_at": now_ist_str()}
    for k in ("subject_name", "subject_logo", "tg_channel_id", "tg_topic_id", "tg_topic_index_msg_id"):
        if k in data:
            upd[k] = str(data[k] or "").strip()
    ok_u, lbl = raj_db.update_one_course_shards(
        "subjects",
        {"coaching_slug": c_slug, "course_id": cid, "subject_id": sid},
        {"$set": upd, "$setOnInsert": {"coaching_slug": c_slug, "course_id": cid, "subject_id": sid, "created_at": now_ist_str()}},
        upsert_if_missing=True,
    )
    if not ok_u:
        return api_err(lbl, 507)
    return api_ok(message="Subject & Topic-Wise TG Settings saved")


@bp_coaching_cms.route("/api/v1/admin/cms/topics", methods=["GET", "POST"])
@require_admin("cms_content", "VIEW")
def cms_topics():
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {
            "coaching_slug": str(request.args.get("coaching_slug") or "").strip().lower(),
            "course_id": str(request.args.get("course_id") or "").strip(),
            "subject_id": str(request.args.get("subject_id") or "").strip(),
        }
        return api_ok({"topics": raj_db.find_all_course_shards("topics", q)})

    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    cid = str(data.get("course_id") or "").strip()
    sid = str(data.get("subject_id") or "").strip()
    tid = str(data.get("topic_id") or "").strip() or new_id("top")
    upd = {
        "coaching_slug": c_slug, "course_id": cid, "subject_id": sid, "topic_id": tid,
        "topic_name": str(data.get("topic_name") or "Topic").strip(),
        "chapter_name": str(data.get("chapter_name") or "").strip(),
        "order": int(data.get("order", 0)),
        "updated_at": now_ist_str(),
    }
    raj_db.update_one_course_shards("topics", {"coaching_slug": c_slug, "course_id": cid, "subject_id": sid, "topic_id": tid}, {"$set": upd}, upsert_if_missing=True)
    return api_ok({"topic": upd}, message="Topic/Chapter saved")


@bp_coaching_cms.route("/api/v1/admin/cms/lectures", methods=["GET", "POST"])
@require_admin("cms_content", "VIEW")
def cms_lectures():
    raj_db.ensure_connected()
    if request.method == "GET":
        q = {}
        for k in ("coaching_slug", "course_id", "subject_id", "topic_id", "status"):
            if request.args.get(k):
                q[k] = str(request.args.get(k)).strip()
        rows = raj_db.find_all_course_shards("lectures", q, limit=300)
        rows.sort(key=lambda x: (int(x.get("seq_index", 0)), int(x.get("ts", 0))))
        return api_ok({"lectures": rows})

    # Manual Lecture Create / Override (Auto-extracts YT /live/, /shorts/, youtu.be/ & Drive IDs!)
    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    lid = str(data.get("lecture_id") or "").strip() or new_id("lec")
    if not c_slug:
        return api_err("coaching_slug required")

    upd = {"updated_at": now_ist_str()}
    if "title" in data:
        upd["title"] = str(data["title"]).strip()
    if "yt_video_id" in data:
        yt_id = _extract_yt_id(data["yt_video_id"])
        upd["yt_video_id"] = yt_id
        if yt_id:
            upd["yt_status"] = "completed"
            upd["yt_error"] = ""
    if "drive_pdf1_id" in data:
        upd["drive_pdf1_id"] = _extract_drive_id(data["drive_pdf1_id"])
    if "drive_pdf2_id" in data:
        upd["drive_pdf2_id"] = _extract_drive_id(data["drive_pdf2_id"])
    if "drive_thumb_id" in data:
        tid = _extract_drive_id(data["drive_thumb_id"])
        upd["drive_thumb_id"] = tid
        if tid:
            upd["drive_thumb_url"] = f"https://lh3.googleusercontent.com/d/{tid}=w1000"
    if "tg_video_msg_id" in data:
        mv = str(data["tg_video_msg_id"] or "").strip()
        upd["tg_video_msg_id"] = mv
        if mv:
            upd["tg_status"] = "completed"
            upd["tg_error"] = ""
    for k in ("tg_pdf1_msg_id", "tg_pdf2_msg_id", "source_video_url", "source_pdf1_url", "source_pdf2_url", "publish_status", "scheduled_unlock_at"):
        if k in data:
            upd[k] = str(data[k] or "").strip()
    if upd.get("yt_video_id") or upd.get("tg_video_msg_id"):
        upd["status"] = "completed"
        upd["error_message"] = ""

    on_insert = {
        "coaching_slug": c_slug,
        "lecture_id": lid,
        "course_id": str(data.get("course_id") or ""),
        "subject_id": str(data.get("subject_id") or ""),
        "topic_id": str(data.get("topic_id") or ""),
        "course_name": str(data.get("course_name") or ""),
        "subject_name": str(data.get("subject_name") or ""),
        "topic_name": str(data.get("topic_name") or ""),
        "seq_index": int(data.get("seq_index", 0)),
        "seq_code": str(data.get("seq_index", 0)).zfill(3),
        "created_at": now_ist_str(),
        "ts": int(time.time()),
    }
    for k in list(upd.keys()):
        on_insert.pop(k, None)

    ok_u, lbl = raj_db.update_one_course_shards(
        "lectures",
        {"coaching_slug": c_slug, "lecture_id": lid},
        {"$set": upd, "$setOnInsert": on_insert},
        upsert_if_missing=True,
    )
    if not ok_u:
        return api_err(lbl, 507)
    obs_engine.log_audit(_actor_name(), "cms_lectures", "OVERRIDE", f"{c_slug}:{lid}", new_val=upd, ip=get_client_ip())
    return api_ok({"lecture_id": lid, "updated": upd}, message="Lecture links updated & activated")


@bp_coaching_cms.route("/api/v1/admin/cms/bulk-edit", methods=["POST"])
@require_admin("cms_content", "EDIT")
def cms_bulk_edit_lectures():
    """Point 4.19: Bulk Edit Lectures (publish_status, priority, reset status)."""
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    ids = [str(x).strip() for x in (data.get("lecture_ids") or []) if str(x).strip()]
    patch = data.get("patch") or {}
    if not c_slug or not ids or not isinstance(patch, dict):
        return api_err("coaching_slug, lecture_ids[] and patch{} required")

    allowed_keys = {"publish_status", "status", "yt_status", "tg_status", "scheduled_unlock_at"}
    clean_patch = {k: v for k, v in patch.items() if k in allowed_keys}
    clean_patch["updated_at"] = now_ist_str()

    modified = 0
    for sh in raj_db.course_shards:
        r = sh["db"].lectures.update_many(
            {"coaching_slug": c_slug, "lecture_id": {"$in": ids}},
            {"$set": clean_patch},
        )
        modified += r.modified_count
    obs_engine.log_audit(_actor_name(), "cms_lectures", "BULK_EDIT", c_slug, new_val={"count": modified, "patch": clean_patch}, ip=get_client_ip())
    return api_ok({"modified_count": modified}, message=f"Bulk updated {modified} lecture(s)")


@bp_coaching_cms.route("/api/v1/admin/cms/qa-audit", methods=["GET"])
@require_admin("cms_content", "VALIDATE")
def cms_content_qa_audit():
    """Points 65 & 67: Content Quality Control — Missing Thumbs, Missing PDFs, Duplicates & Health Score."""
    raj_db.ensure_connected()
    c_slug = str(request.args.get("coaching_slug") or "").strip().lower()
    cid = str(request.args.get("course_id") or "").strip()
    q = {}
    if c_slug:
        q["coaching_slug"] = c_slug
    if cid:
        q["course_id"] = cid

    lecs = raj_db.find_all_course_shards("lectures", q)
    total = len(lecs)
    missing_thumb = []
    missing_video = []
    missing_pdf = []
    seen_titles = {}
    duplicates = []

    for l in lecs:
        lid = l.get("lecture_id", "")
        title = str(l.get("title") or "").strip()
        if not l.get("drive_thumb_id") and not l.get("source_thumb"):
            missing_thumb.append(lid)
        if not l.get("yt_video_id") and not l.get("tg_video_msg_id") and not l.get("source_video_url"):
            missing_video.append(lid)
        if l.get("source_pdf1_url") and not l.get("drive_pdf1_id") and not l.get("tg_pdf1_msg_id"):
            missing_pdf.append(lid)
        tkey = f"{l.get('course_id')}::{l.get('subject_id')}::{title.lower()}"
        if title and tkey in seen_titles:
            duplicates.append({"title": title, "ids": [seen_titles[tkey], lid]})
        elif title:
            seen_titles[tkey] = lid

    issues_count = len(missing_video) + len(missing_thumb) + len(missing_pdf) + len(duplicates)
    health_score = round(max(0.0, 100.0 - ((issues_count / max(1, total)) * 100.0)), 1) if total else 100.0

    return api_ok({
        "total_checked": total,
        "course_health_score_pct": health_score,
        "missing_video_count": len(missing_video),
        "missing_thumb_count": len(missing_thumb),
        "missing_pdf_count": len(missing_pdf),
        "duplicate_lectures_count": len(duplicates),
        "samples": {
            "missing_video": missing_video[:20],
            "missing_thumb": missing_thumb[:20],
            "missing_pdf": missing_pdf[:20],
            "duplicates": duplicates[:20],
        },
        "audited_at": now_ist_str(),
    })


# =========================================================================
# 6. MULTI-COACHING DUAL SCANNER (BOTH / ONLY YT / ONLY TG) & QUEUE CONTROL
# =========================================================================
def _run_background_scan(coaching_slug, course_id_filter, scan_target, token_override, uid_override):
    try:
        with _SCAN_LOCK:
            _SCAN_STATE.update({
                "running": True,
                "stop_requested": False,
                "status": "SCANNING",
                "coaching_slug": coaching_slug,
                "scan_target": scan_target,
                "current_phase": f"Fetching courses for {coaching_slug}...",
                "progress_percent": 5,
                "courses_total": 0,
                "courses_done": 0,
                "new_lectures_queued": 0,
                "requeued_missing": 0,
                "existing_skipped": 0,
                "started_at": now_ist_str(),
                "finished_at": "",
                "logs": [],
            })
        _scan_log(f"Started scan for '{coaching_slug}' (Target: {scan_target.upper()})")

        tok = token_override
        uid = uid_override
        if not tok:
            for sh in raj_db.course_shards:
                td = sh["db"].scanner_tokens.find_one({"coaching_slug": coaching_slug, "active": {"$ne": False}})
                if td and td.get("token"):
                    tok = str(td["token"])
                    uid = str(td.get("user_id") or "")
                    break

        if not tok:
            _scan_log("❌ No active scanner token found for this coaching!")
            with _SCAN_LOCK:
                _SCAN_STATE["status"] = "ERROR"
                _SCAN_STATE["current_phase"] = "No scanner token"
            return

        res_c = raj_proxy_engine.execute_endpoint(coaching_slug, "my_courses", token=tok, uid=uid, use_cache=False)
        if not res_c.get("ok"):
            _scan_log(f"❌ Courses API failed: {res_c.get('error')}")
            with _SCAN_LOCK:
                _SCAN_STATE["status"] = "ERROR"
                _SCAN_STATE["current_phase"] = str(res_c.get("error", "API Failed"))
            return

        raw_courses = res_c.get("normalized") if isinstance(res_c.get("normalized"), list) else (res_c.get("data") if isinstance(res_c.get("data"), list) else [])
        if course_id_filter:
            raw_courses = [c for c in raw_courses if str(c.get("id") or c.get("course_id") or "") == str(course_id_filter)]

        with _SCAN_LOCK:
            _SCAN_STATE["courses_total"] = len(raw_courses)
        _scan_log(f"Found {len(raw_courses)} course(s) to scan.")

        for c_idx, c_obj in enumerate(raw_courses, start=1):
            if _SCAN_STATE["stop_requested"]:
                _scan_log("⏹ Scan stopped by Admin.")
                break

            cid = str(c_obj.get("id") or c_obj.get("course_id") or "").strip()
            cname = str(c_obj.get("title") or c_obj.get("course_name") or f"Batch_{cid}").strip()
            clogo = str(c_obj.get("logo") or c_obj.get("exam_logo") or "").strip()
            if not cid:
                continue

            with _SCAN_LOCK:
                _SCAN_STATE["current_phase"] = f"Scanning Batch: {cname}"
                _SCAN_STATE["progress_percent"] = min(95, int(((c_idx - 1) / max(1, len(raw_courses))) * 90) + 5)

            raj_db.update_one_course_shards(
                "courses",
                {"coaching_slug": coaching_slug, "course_id": cid},
                {
                    "$set": {"course_name": cname, "exam_logo": clogo, "source_logo": clogo, "updated_at": now_ist_str()},
                    "$setOnInsert": {
                        "coaching_slug": coaching_slug, "course_id": cid, "publish_status": "published",
                        "upload_mode": scan_target, "priority": "normal", "playback_mode": "vault_first",
                        "thumb_status": "pending", "created_at": now_ist_str(),
                    },
                },
                upsert_if_missing=True,
            )

            res_sub = raj_proxy_engine.execute_endpoint(coaching_slug, "subjects", params={"course_id": cid}, token=tok, uid=uid)
            subs = res_sub.get("normalized") if isinstance(res_sub.get("normalized"), list) else (res_sub.get("data") if isinstance(res_sub.get("data"), list) else [])
            seq_counter = 0

            for s_obj in subs:
                if _SCAN_STATE["stop_requested"]:
                    break
                sid = str(s_obj.get("id") or s_obj.get("subjectid") or "").strip()
                sname = str(s_obj.get("title") or s_obj.get("subject_name") or f"Subject_{sid}").strip()
                slogo = str(s_obj.get("logo") or s_obj.get("subject_logo") or "").strip()
                if not sid:
                    continue

                raj_db.update_one_course_shards(
                    "subjects",
                    {"coaching_slug": coaching_slug, "course_id": cid, "subject_id": sid},
                    {
                        "$set": {"subject_name": sname, "subject_logo": slogo, "source_logo": slogo, "updated_at": now_ist_str()},
                        "$setOnInsert": {"coaching_slug": coaching_slug, "course_id": cid, "subject_id": sid, "logo_status": "pending", "created_at": now_ist_str()},
                    },
                    upsert_if_missing=True,
                )

                res_top = raj_proxy_engine.execute_endpoint(coaching_slug, "topics", params={"course_id": cid, "subject_id": sid}, token=tok, uid=uid)
                tops = res_top.get("normalized") if isinstance(res_top.get("normalized"), list) else (res_top.get("data") if isinstance(res_top.get("data"), list) else [])

                for t_obj in tops:
                    if _SCAN_STATE["stop_requested"]:
                        break
                    tid = str(t_obj.get("id") or t_obj.get("topicid") or "").strip()
                    tname = str(t_obj.get("title") or t_obj.get("topic_name") or f"Topic_{tid}").strip()
                    if not tid:
                        continue

                    raj_db.update_one_course_shards(
                        "topics",
                        {"coaching_slug": coaching_slug, "course_id": cid, "subject_id": sid, "topic_id": tid},
                        {"$set": {"topic_name": tname, "updated_at": now_ist_str()}, "$setOnInsert": {"coaching_slug": coaching_slug, "course_id": cid, "subject_id": sid, "topic_id": tid, "created_at": now_ist_str()}},
                        upsert_if_missing=True,
                    )

                    res_lec = raj_proxy_engine.execute_endpoint(
                        coaching_slug, "lectures",
                        params={"course_id": cid, "subject_id": sid, "topic_id": tid},
                        token=tok, uid=uid,
                    )
                    lecs = res_lec.get("normalized") if isinstance(res_lec.get("normalized"), list) else (res_lec.get("data") if isinstance(res_lec.get("data"), list) else [])

                    for l_obj in lecs:
                        lid = str(l_obj.get("id") or l_obj.get("lecture_id") or "").strip()
                        if not lid:
                            continue
                        seq_counter += 1
                        ltitle = str(l_obj.get("title") or l_obj.get("Title") or f"Class #{lid}").strip()
                        lthumb = str(l_obj.get("thumb") or l_obj.get("thumbnail") or "").strip()
                        ldate = str(l_obj.get("date") or l_obj.get("date_and_time") or "").strip()

                        _, existing_l = raj_db.find_one_course_shards("lectures", {"coaching_slug": coaching_slug, "lecture_id": lid})
                        if existing_l:
                            need_yt = scan_target in ("both", "only_yt") and not existing_l.get("yt_video_id")
                            need_tg = scan_target in ("both", "only_tg") and not existing_l.get("tg_video_msg_id")
                            if need_yt or need_tg:
                                upd_m = {"status": "pending", "updated_at": now_ist_str()}
                                if need_yt:
                                    upd_m["yt_status"] = "pending"
                                if need_tg:
                                    upd_m["tg_status"] = "pending"
                                raj_db.update_one_course_shards("lectures", {"coaching_slug": coaching_slug, "lecture_id": lid}, {"$set": upd_m})
                                with _SCAN_LOCK:
                                    _SCAN_STATE["requeued_missing"] += 1
                            else:
                                with _SCAN_LOCK:
                                    _SCAN_STATE["existing_skipped"] += 1
                        else:
                            new_doc = {
                                "coaching_slug": coaching_slug,
                                "course_id": cid,
                                "course_name": cname,
                                "subject_id": sid,
                                "subject_name": sname,
                                "topic_id": tid,
                                "topic_name": tname,
                                "lecture_id": lid,
                                "title": ltitle,
                                "source_thumb": lthumb,
                                "date_and_time": ldate,
                                "seq_index": seq_counter,
                                "seq_code": str(seq_counter).zfill(3),
                                "status": "pending",
                                "yt_status": "pending" if scan_target in ("both", "only_yt") else "skipped",
                                "tg_status": "pending" if scan_target in ("both", "only_tg") else "skipped",
                                "yt_video_id": "",
                                "tg_video_msg_id": "",
                                "drive_pdf1_id": "",
                                "drive_pdf2_id": "",
                                "retry_count": 0,
                                "created_at": now_ist_str(),
                                "updated_at": now_ist_str(),
                                "ts": int(time.time()),
                            }
                            ok_u, _ = raj_db.update_one_course_shards(
                                "lectures", {"coaching_slug": coaching_slug, "lecture_id": lid}, {"$setOnInsert": new_doc}, upsert_if_missing=True
                            )
                            if ok_u:
                                with _SCAN_LOCK:
                                    _SCAN_STATE["new_lectures_queued"] += 1

            with _SCAN_LOCK:
                _SCAN_STATE["courses_done"] = c_idx
            _scan_log(f"✅ Completed batch '{cname}' ({seq_counter} classes checked)")

        with _SCAN_LOCK:
            _SCAN_STATE["progress_percent"] = 100
            _SCAN_STATE["status"] = "STOPPED" if _SCAN_STATE["stop_requested"] else "COMPLETED"
            _SCAN_STATE["current_phase"] = "Scan complete"
            _SCAN_STATE["finished_at"] = now_ist_str()
    except Exception as e:
        _scan_log(f"❌ Scan exception: {str(e)[:160]}")
        obs_engine.record_error("scanner", coaching_slug, str(e))
        with _SCAN_LOCK:
            _SCAN_STATE["status"] = "ERROR"
            _SCAN_STATE["current_phase"] = str(e)[:120]
    finally:
        with _SCAN_LOCK:
            _SCAN_STATE["running"] = False


@bp_coaching_cms.route("/api/v1/admin/scanner/status", methods=["GET"])
@require_admin("cms_content", "MONITOR")
def scanner_status():
    with _SCAN_LOCK:
        st = copy.deepcopy(_SCAN_STATE)
    return api_ok({"scan": st})


@bp_coaching_cms.route("/api/v1/admin/scanner/start", methods=["POST"])
@require_admin("cms_content", "CREATE")
def scanner_start():
    if (raj_db.get_system_settings().get("emergency") or {}).get("stop_scanner"):
        return api_err("Scanner is halted via RED Emergency Center", 423)

    with _SCAN_LOCK:
        if _SCAN_STATE["running"]:
            return api_err("A scan is already running. Stop it first.", 409)

    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "").strip().lower()
    if not c_slug:
        return api_err("coaching_slug required")

    target = str(data.get("scan_target") or "both").lower()
    if target not in ("both", "only_yt", "only_tg"):
        target = "both"

    threading.Thread(
        target=_run_background_scan,
        args=(c_slug, str(data.get("course_id") or "").strip(), target, str(data.get("token") or "").strip(), str(data.get("user_id") or "").strip()),
        daemon=True,
    ).start()
    return api_ok(message=f"Scan started for '{c_slug}' ({target.upper()})")


@bp_coaching_cms.route("/api/v1/admin/scanner/stop", methods=["POST"])
@require_admin("cms_content", "EDIT")
def scanner_stop():
    with _SCAN_LOCK:
        _SCAN_STATE["stop_requested"] = True
    return api_ok(message="Stop signal sent to scanner")


@bp_coaching_cms.route("/api/v1/admin/queue/action", methods=["POST"])
@require_admin("cms_content", "EDIT")
def queue_actions():
    """Points 17: Queue Retry Failed, Recheck Scope, Clear Pending/Failed & Dead-Letter View."""
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    action = str(data.get("action") or "retry_failed").lower()
    target = str(data.get("target") or "both").lower()  # both | yt | tg
    c_slug = str(data.get("coaching_slug") or "").strip().lower()

    base_q = {}
    if c_slug:
        base_q["coaching_slug"] = c_slug
    for k in ("course_id", "subject_id", "topic_id", "lecture_id"):
        if data.get(k):
            base_q[k] = str(data[k]).strip()

    if action == "clear_pending_failed":
        q = {**base_q, "status": {"$in": ["pending", "failed", "processing"]}, "yt_video_id": "", "tg_video_msg_id": ""}
        deleted = sum(sh["db"].lectures.delete_many(q).deleted_count for sh in raj_db.course_shards)
        return api_ok({"deleted_count": deleted}, message=f"Cleared {deleted} incomplete queue item(s)")

    if action == "retry_failed":
        q = dict(base_q)
        if target == "yt":
            q["$or"] = [{"yt_status": "failed"}, {"status": "failed"}]
        elif target == "tg":
            q["$or"] = [{"tg_status": "failed"}, {"status": "failed"}]
        else:
            q["status"] = {"$in": ["failed", "processing"]}

        upd = {"status": "pending", "retry_count": 0, "next_retry_ts": 0, "error_message": "", "updated_at": now_ist_str()}
        if target in ("both", "yt"):
            upd["yt_status"] = "pending"
            upd["yt_error"] = ""
        if target in ("both", "tg"):
            upd["tg_status"] = "pending"
            upd["tg_error"] = ""
        count = sum(sh["db"].lectures.update_many(q, {"$set": upd}).modified_count for sh in raj_db.course_shards)
        return api_ok({"reset_count": count}, message=f"Reset {count} failed item(s) to pending ({target.upper()})")

    if action == "recheck":
        upd = {"status": "pending", "retry_count": 0, "next_retry_ts": 0, "updated_at": now_ist_str()}
        if target in ("both", "yt"):
            upd["yt_status"] = "pending"
        if target in ("both", "tg"):
            upd["tg_status"] = "pending"
        count = sum(sh["db"].lectures.update_many(base_q, {"$set": upd}).modified_count for sh in raj_db.course_shards)
        return api_ok({"requeued_count": count}, message=f"Re-queued {count} lecture(s) ({target.upper()})")

    return api_err(f"Unknown queue action: {action}")


# =========================================================================
# 7. YOUTUBE QUOTA RENEWAL IST + PER-CHANNEL & TG STORAGE ANALYTICS
# =========================================================================
@bp_coaching_cms.route("/api/v1/admin/analytics/channels", methods=["GET"])
@require_admin("yt_tg_analytics", "VIEW")
def get_channel_quota_and_storage_analytics():
    raj_db.ensure_connected()
    qr = _compute_yt_quota_reset_info()
    now_ts = int(time.time())

    # Aggregate lectures across all shards by YT channel & TG channel
    yt_agg = {}
    tg_agg = {}
    totals = {"yt_videos": 0, "yt_bytes": 0, "tg_videos": 0, "tg_pdfs": 0, "tg_bytes": 0, "drive_pdf_bytes": 0}

    for sh in raj_db.course_shards:
        for l in sh["db"].lectures.find(
            {},
            {
                "course_name": 1, "yt_video_id": 1, "yt_channel_key": 1, "yt_channel_title": 1,
                "tg_video_msg_id": 1, "tg_pdf1_msg_id": 1, "tg_pdf2_msg_id": 1, "tg_channel_id": 1,
                "drive_pdf1_id": 1, "drive_pdf2_id": 1, "video_size_bytes": 1, "pdf_size_bytes": 1,
            },
        ):
            v_bytes = int(l.get("video_size_bytes") or 0)
            p_bytes = int(l.get("pdf_size_bytes") or 0)
            cname = str(l.get("course_name") or "")

            if l.get("drive_pdf1_id") or l.get("drive_pdf2_id"):
                totals["drive_pdf_bytes"] += p_bytes

            if l.get("yt_video_id"):
                totals["yt_videos"] += 1
                totals["yt_bytes"] += v_bytes
                ck = str(l.get("yt_channel_key") or "legacy_untracked")
                slot = yt_agg.setdefault(ck, {"videos": 0, "bytes": 0, "courses": set(), "title": l.get("yt_channel_title") or ck})
                slot["videos"] += 1
                slot["bytes"] += v_bytes
                if cname:
                    slot["courses"].add(cname)

            tg_ch = str(l.get("tg_channel_id") or "").strip()
            has_tg_v = bool(l.get("tg_video_msg_id"))
            tg_p_cnt = (1 if l.get("tg_pdf1_msg_id") else 0) + (1 if l.get("tg_pdf2_msg_id") else 0)
            if has_tg_v or tg_p_cnt > 0:
                if has_tg_v:
                    totals["tg_videos"] += 1
                    totals["tg_bytes"] += v_bytes
                totals["tg_pdfs"] += tg_p_cnt
                totals["tg_bytes"] += p_bytes if tg_p_cnt > 0 else 0
                ch_key = tg_ch or "Unassigned_Channel"
                tslot = tg_agg.setdefault(ch_key, {"videos": 0, "pdfs": 0, "bytes": 0, "courses": set()})
                if has_tg_v:
                    tslot["videos"] += 1
                    tslot["bytes"] += v_bytes
                tslot["pdfs"] += tg_p_cnt
                tslot["bytes"] += p_bytes if tg_p_cnt > 0 else 0
                if cname:
                    tslot["courses"].add(cname)

    # Merge registered yt_channels telemetry docs
    yt_channels = []
    seen_ck = set()
    for ch in raj_db.core_db.yt_channels.find({}).sort("client_key", ASCENDING):
        ck = ch["client_key"]
        seen_ck.add(ck)
        agg = yt_agg.get(ck, {"videos": 0, "bytes": 0, "courses": set()})
        is_today = ch.get("today_date_pt") == qr["today_pt"]
        today_up = int(ch.get("today_uploads", 0)) if is_today else 0
        today_units = int(ch.get("today_quota_units", 0)) if is_today else 0
        today_bytes = int(ch.get("today_bytes", 0)) if is_today else 0
        lim_est = max(1, int(ch.get("daily_limit_est", 15)))
        q_cap = max(1600, int(ch.get("daily_quota_cap", 10000)))
        resets_at = int(ch.get("limit_resets_at_ts", 0))
        status = ch.get("status", "READY")
        if status in ("UPLOAD_LIMIT_FULL", "API_QUOTA_FULL") and resets_at and now_ts >= resets_at:
            status = "READY"
        rem_sec = max(0, resets_at - now_ts) if status in ("UPLOAD_LIMIT_FULL", "API_QUOTA_FULL") and resets_at > now_ts else qr["remaining_sec"]
        next_renew_ist = datetime.fromtimestamp(resets_at, IST).strftime("%d-%m-%Y %I:%M %p IST") if (status == "UPLOAD_LIMIT_FULL" and resets_at > now_ts) else qr["reset_ist"]

        yt_channels.append({
            "client_key": ck,
            "channel_id": ch.get("channel_id", ""),
            "channel_title": ch.get("channel_title") or ck,
            "status": status,
            "today_uploads": today_up,
            "daily_limit_est": lim_est,
            "remaining_uploads_est": max(0, lim_est - today_up),
            "today_quota_units": today_units,
            "daily_quota_cap": q_cap,
            "quota_used_pct": min(100, round((today_units / q_cap) * 100)),
            "today_mb": round(today_bytes / (1024 ** 2), 1),
            "total_videos": agg["videos"],
            "total_mb": round(agg["bytes"] / (1024 ** 2), 1),
            "total_gb": round(agg["bytes"] / (1024 ** 3), 2),
            "next_renew_ist": next_renew_ist,
            "cooldown_remaining_text": _format_rem_sec(rem_sec),
            "courses": sorted(list(agg["courses"]))[:8],
            "last_error": ch.get("last_error", ""),
        })

    for ck, agg in yt_agg.items():
        if ck not in seen_ck:
            yt_channels.append({
                "client_key": ck,
                "channel_id": "",
                "channel_title": agg.get("title") or "Legacy / Manual YT Links",
                "status": "LEGACY",
                "today_uploads": 0, "daily_limit_est": 15, "remaining_uploads_est": 15,
                "today_quota_units": 0, "daily_quota_cap": 10000, "quota_used_pct": 0,
                "today_mb": 0, "total_videos": agg["videos"],
                "total_mb": round(agg["bytes"] / (1024 ** 2), 1),
                "total_gb": round(agg["bytes"] / (1024 ** 3), 2),
                "next_renew_ist": qr["reset_ist"], "cooldown_remaining_text": qr["remaining_text"],
                "courses": sorted(list(agg["courses"]))[:8], "last_error": "",
            })

    tg_channels = [
        {
            "channel_id": cid,
            "videos": d["videos"],
            "pdfs": d["pdfs"],
            "total_mb": round(d["bytes"] / (1024 ** 2), 1),
            "total_gb": round(d["bytes"] / (1024 ** 3), 2),
            "courses": sorted(list(d["courses"]))[:8],
        }
        for cid, d in sorted(tg_agg.items(), key=lambda x: x[1]["bytes"], reverse=True)
    ]

    return api_ok({
        "analytics": {
            "quota_reset": qr,
            "totals": {
                "yt_channels_count": len(yt_channels),
                "yt_videos": totals["yt_videos"],
                "yt_mb": round(totals["yt_bytes"] / (1024 ** 2), 1),
                "yt_gb": round(totals["yt_bytes"] / (1024 ** 3), 2),
                "tg_channels_count": len(tg_channels),
                "tg_videos": totals["tg_videos"],
                "tg_pdfs": totals["tg_pdfs"],
                "tg_mb": round(totals["tg_bytes"] / (1024 ** 2), 1),
                "tg_gb": round(totals["tg_bytes"] / (1024 ** 3), 2),
                "drive_pdf_mb": round(totals["drive_pdf_bytes"] / (1024 ** 2), 1),
            },
            "yt_channels": yt_channels,
            "tg_channels": tg_channels,
        }
    })


@bp_coaching_cms.route("/api/v1/admin/analytics/yt-channel/meta", methods=["POST"])
@require_admin("yt_tg_analytics", "EDIT")
def update_yt_channel_meta():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    ck = str(data.get("client_key") or "").strip()
    if not ck:
        return api_err("client_key required")
    raj_db.core_db.yt_channels.update_one(
        {"client_key": ck},
        {"$set": {
            "channel_title": str(data.get("channel_title") or ck).strip(),
            "daily_limit_est": max(1, int(data.get("daily_limit_est", 15))),
            "daily_quota_cap": max(1600, int(data.get("daily_quota_cap", 10000))),
            "updated_at": now_ist_str(),
        }},
        upsert=True,
    )
    return get_channel_quota_and_storage_analytics()


# =========================================================================
# 8. TELEGRAM MULTI-BOT ROTATION POOL & 1-CLICK CHANNEL RESTORE JOBS
# =========================================================================
@bp_coaching_cms.route("/api/v1/admin/tg-bots", methods=["GET", "POST", "DELETE"])
@require_admin("yt_tg_analytics", "VIEW")
def manage_tg_bots():
    raj_db.ensure_connected()
    if request.method == "GET":
        rows = clean_doc(list(raj_db.core_db.tg_bots.find({}).sort("order", ASCENDING)))
        for b in rows:
            tok = str(b.get("token") or "")
            b["token_masked"] = f"{tok[:10]}...{tok[-6:]}" if len(tok) > 18 else "***"
            b.pop("token", None)
        return api_ok({"bots": rows})

    data = request.get_json(silent=True) or {}
    if request.method == "DELETE":
        bid = str(data.get("bot_id") or "").strip()
        raj_db.core_db.tg_bots.delete_one({"bot_id": bid})
        return api_ok(message="Telegram Bot deleted")

    bid = str(data.get("bot_id") or "").strip() or new_id("bot")
    upd = {
        "bot_id": bid,
        "label": str(data.get("label") or f"Bot-{bid[-4:]}").strip(),
        "order": int(data.get("order", 1)),
        "active": bool(data.get("active", True)),
        "updated_at": now_ist_str(),
    }
    if str(data.get("token") or "").strip():
        upd["token"] = str(data["token"]).strip()

    raj_db.core_db.tg_bots.update_one(
        {"bot_id": bid},
        {"$set": upd, "$setOnInsert": {"uploads_count": 0, "flood_until_ts": 0, "last_error": "", "created_at": now_ist_str()}},
        upsert=True,
    )
    obs_engine.log_audit(_actor_name(), "tg_bots", "UPSERT", bid, new_val={"label": upd["label"], "active": upd["active"]}, ip=get_client_ip())
    return api_ok(message="Telegram Bot saved")


@bp_coaching_cms.route("/api/v1/admin/restore-jobs", methods=["GET", "POST"])
@require_admin("yt_tg_analytics", "RESTORE")
def manage_restore_jobs():
    raj_db.ensure_connected()
    if request.method == "GET":
        rows = clean_doc(list(raj_db.core_db.restore_jobs.find({}).sort("ts", DESCENDING).limit(30)))
        return api_ok({"jobs": rows})

    data = request.get_json(silent=True) or {}
    cid = str(data.get("course_id") or "").strip()
    tch = str(data.get("target_channel_id") or "").strip()
    if not cid or not tch:
        return api_err("course_id and target_channel_id required")

    jid = new_id("rst")
    doc = {
        "job_id": jid,
        "coaching_slug": str(data.get("coaching_slug") or "").strip().lower(),
        "course_id": cid,
        "subject_id": str(data.get("subject_id") or "").strip(),
        "target_channel_id": tch,
        "target_topic_id": str(data.get("target_topic_id") or "").strip(),
        "status": "pending",
        "done_count": 0,
        "total_count": 0,
        "error": "",
        "created_by": _actor_name(),
        "created_at": now_ist_str(),
        "updated_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.core_db.restore_jobs.insert_one(doc)
    obs_engine.log_audit(_actor_name(), "restore_jobs", "CREATE", jid, new_val=doc, ip=get_client_ip())
    return api_ok({"job": clean_doc(doc)}, message="1-Click Channel Restore job queued for Termux Worker")
