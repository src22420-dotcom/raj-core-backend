# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 10B/22: raj_server.py
# Main Waitress Production Server, API Gateway (v1/v2), Gzip (~85% saving),
# ETag (304), 4.5GB Hard Bandwidth Guard, 180-Byte /ping Zero-Sleep Route,
# Global Crash-Proof Error Boundary, Auto Self-Check, OpenAPI Docs &
# Universal White-Label Student Portal Public APIs (Stream-Only, No TG)
# =========================================================================

import gzip
import hashlib
import json
import os
import time
import traceback

from flask import Flask, Response, g, jsonify, request
from pymongo import ASCENDING, DESCENDING
from waitress import serve

import raj_db as _raj_db_mod
from bp_admin_ops import bp_admin_ops
from bp_coaching_cms import bp_coaching_cms
from bp_rwa_pro_vault import bp_rwa_pro_vault
from bp_rwa_sky import bp_rwa_sky
from bp_termux_kit import bp_termux_kit
from bp_ui_apps import bp_ui_apps
from bp_users_cbt import bp_users_cbt
from raj_config import (
    ALLOWED_ORIGINS,
    APP_VERSION,
    ENVIRONMENT,
    PORT,
    WAITRESS_THREADS,
)
from raj_core_engine import (
    api_err,
    api_ok,
    bandwidth_guard,
    config_guard,
    get_client_ip,
    obs_engine,
    ram_cache,
    traffic_guard,
)
from raj_db import clean_doc, new_id, now_ist_str, raj_db
from raj_proxy_engine import raj_proxy_engine

# Share raj_db's active connections seamlessly with bp_rwa_sky (zero extra RAM / env mismatch)
if not hasattr(_raj_db_mod, "get_core_db"):
    def _sky_get_core_db():
        raj_db.ensure_connected()
        return getattr(raj_db, "users_db", None)

    def _sky_get_all_course_dbs():
        raj_db.ensure_connected()
        shards = getattr(raj_db, "course_shards", None) or []
        dbs = [sh["db"] for sh in shards if isinstance(sh, dict) and sh.get("db") is not None]
        if not dbs and getattr(raj_db, "users_db", None) is not None:
            return [raj_db.users_db]
        return dbs

    _raj_db_mod.get_core_db = _sky_get_core_db
    _raj_db_mod.get_all_course_dbs = _sky_get_all_course_dbs

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB request cap for RAM safety

# Register all 6 modular Blueprints
app.register_blueprint(bp_admin_ops)
app.register_blueprint(bp_coaching_cms)
app.register_blueprint(bp_users_cbt)
app.register_blueprint(bp_ui_apps)
app.register_blueprint(bp_termux_kit)
app.register_blueprint(bp_rwa_sky)
app.register_blueprint(bp_rwa_pro_vault)


# =========================================================================
# 1. GLOBAL API GATEWAY HOOKS (CORS, RATE LIMIT, 4.5GB GUARD, GZIP, ETAG)
# =========================================================================
def _cors_origin_for_request():
    origin = (request.headers.get("Origin") or "").strip()
    if not ALLOWED_ORIGINS or "*" in ALLOWED_ORIGINS:
        return origin or "*"
    if origin and origin.rstrip("/").lower() in ALLOWED_ORIGINS:
        return origin
    return ALLOWED_ORIGINS[0]


@app.before_request
def gateway_before_request():
    g.start_ts = time.time()
    g.trace_id = (request.headers.get("X-Trace-Id") or new_id("trc")).strip()
    g.trace_spans = []

    if request.method == "OPTIONS":
        resp = Response("", status=204)
        resp.headers["Access-Control-Allow-Origin"] = _cors_origin_for_request()
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = (
            "Content-Type, Authorization, Cache-Control, X-Raj-Admin-Key, X-Raj-Worker-Token, "
            "X-User-Token, X-Admin-Key, X-Master-Key, X-Raj-Session, X-Admin-Token, "
            "X-Idempotency-Key, X-Trace-Id, If-None-Match, "
            "X-RWA-Ts, X-RWA-Sign, X-RWA-Enc, X-RWA-Device, X-RWA-App"
        )
        resp.headers["Access-Control-Max-Age"] = "86400"
        return resp

    path = request.path.lower()

    # Ultra-tiny zero-sleep keep-alive route bypasses heavy checks
    if path == "/ping":
        return None

    ip = get_client_ip()
    is_admin = path.startswith("/api/v1/admin") or path.startswith("/api/v2/admin") or path.startswith("/api/v1/system")
    is_health = path.startswith("/api/health") or path == "/api/v1/sky/health"

    # 1. IP Blocklist & Rate Limiter
    ip_ok, ip_err = traffic_guard.check_ip_access(ip, is_admin_route=is_admin)
    if not ip_ok:
        return api_err(ip_err, 403)

    if not is_admin and not is_health:
        rpm_limit = 90
        try:
            if raj_db.connected:
                sec = raj_db.get_system_settings().get("security") or {}
                rpm_limit = int(sec.get("per_ip_rpm", 90))
        except Exception:
            pass
        rl_ok, _ = traffic_guard.check_rate_limit(f"ip::{ip}", limit_per_min=rpm_limit)
        if not rl_ok:
            return api_err("Rate limit exceeded. Kripya thodi der baad try karein.", 429)

    # 2. Emergency Stop & 4.5 GB Hard Bandwidth Lock (Public routes only — Admin ALWAYS stays reachable!)
    if not is_admin and not is_health and not path.startswith("/api/v1/worker"):
        if bandwidth_guard.get_mode() == "LOCKED":
            return api_err(
                "Monthly bandwidth safety guard active (4.2/4.5 GB). Cached edge fallback use karein.",
                503,
                {"bandwidth_mode": "LOCKED"},
            )
        try:
            if raj_db.connected:
                emg = raj_db.get_system_settings().get("emergency") or {}
                if emg.get("stop_all") or emg.get("stop_api") or emg.get("emergency_lockdown"):
                    return api_err("Public API temporarily paused by Administrator.", 503, {"emergency": True})
        except Exception:
            pass

    return None


@app.after_request
def gateway_after_request(resp):
    path = request.path.lower()
    is_ping = (path == "/ping")

    # 1. CORS & Security Headers
    resp.headers["Access-Control-Allow-Origin"] = _cors_origin_for_request()
    resp.headers["Access-Control-Expose-Headers"] = (
        "X-Raj-Cache-TTL, X-Raj-Bandwidth-Mode, X-Trace-Id, ETag, Content-Disposition"
    )
    resp.headers["Vary"] = "Origin, Accept-Encoding"
    resp.headers["X-Trace-Id"] = getattr(g, "trace_id", "")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    # 2. ETag (304 Not Modified) + Gzip (~85% bandwidth saving) on eligible JSON/text responses
    raw_len = 0
    if not resp.direct_passthrough and not is_ping:
        try:
            data_bytes = resp.get_data()
            raw_len = len(data_bytes)
            mime = (resp.mimetype or "").lower()
            compressible = mime in ("application/json", "text/plain", "text/html", "application/xml", "application/manifest+json", "text/csv")

            if request.method == "GET" and resp.status_code == 200 and raw_len > 0 and compressible:
                etag = f'W/"{hashlib.md5(data_bytes).hexdigest()[:16]}"'
                resp.headers["ETag"] = etag
                if request.headers.get("If-None-Match") == etag:
                    resp.set_data(b"")
                    resp.status_code = 304
                    resp.headers.pop("Content-Encoding", None)
                    resp.headers["Content-Length"] = "0"
                    data_bytes = b""
                    raw_len = 0

            if (
                raw_len >= 1024
                and compressible
                and "gzip" in (request.headers.get("Accept-Encoding") or "").lower()
                and not resp.headers.get("Content-Encoding")
            ):
                gz_bytes = gzip.compress(data_bytes, compresslevel=6)
                if len(gz_bytes) < raw_len:
                    resp.set_data(gz_bytes)
                    resp.headers["Content-Encoding"] = "gzip"
                    resp.headers["Content-Length"] = str(len(gz_bytes))
                    raw_len = len(gz_bytes)
        except Exception:
            pass
    else:
        try:
            raw_len = int(resp.headers.get("Content-Length") or len(resp.get_data()))
        except Exception:
            raw_len = 180

    # 3. Record Exact Outbound Bytes into 4.5 GB Bandwidth Guard & Observability
    total_out_est = raw_len + 240  # body + HTTP headers estimate
    req_in_len = int(request.content_length or 0)
    bandwidth_guard.record(total_out_est, bytes_in=req_in_len, is_ping=is_ping)

    lat_ms = (time.time() - getattr(g, "start_ts", time.time())) * 1000.0
    if not is_ping:
        obs_engine.record_http_metric(request.path, request.method, resp.status_code, lat_ms, total_out_est, getattr(g, "trace_id", ""))
        actor = (getattr(g, "admin_actor", None) or {}).get("username", "")
        obs_engine.save_trace(
            getattr(g, "trace_id", ""),
            request.method,
            request.path,
            resp.status_code,
            lat_ms,
            spans=getattr(g, "trace_spans", []),
            actor=actor,
        )

    return resp


# =========================================================================
# 2. CRASH-PROOF GLOBAL ERROR BOUNDARY (NEVER KILLS RENDER PROCESS)
# =========================================================================
@app.errorhandler(404)
def handle_404(_e):
    return api_err("Endpoint not found", 404, {"path": request.path})


@app.errorhandler(405)
def handle_405(_e):
    return api_err(f"Method {request.method} not allowed on {request.path}", 405)


@app.errorhandler(413)
def handle_413(_e):
    return api_err("Request payload too large (Max 16 MB)", 413)


@app.errorhandler(Exception)
def handle_unexpected_exception(err):
    trace_id = getattr(g, "trace_id", new_id("trc"))
    err_str = f"{type(err).__name__}: {str(err)}"
    obs_engine.record_error(
        service="raj_server",
        endpoint=request.path,
        message=err_str,
        trace_id=trace_id,
        severity="CRITICAL",
        meta={"method": request.method, "tb": traceback.format_exc()[-600:]},
    )
    return api_err(
        "Internal server error safely caught (zero crash).",
        500,
        {"trace_id": trace_id, "detail": err_str[:180]},
    )


# =========================================================================
# 3. ZERO-SLEEP /ping, AUTO SELF-CHECK & API DOCS (POINTS 12.10, 104)
# =========================================================================
@app.route("/", methods=["GET"])
def root_info():
    return api_ok({
        "service": "Raj Project — Master Control OS",
        "version": APP_VERSION,
        "environment": ENVIRONMENT,
        "api_versions": {"v1": "active", "v2": "active"},
        "bandwidth_mode": bandwidth_guard.get_mode(),
        "time_ist": now_ist_str(),
    }, cache_ttl=300)


@app.route("/ping", methods=["GET"])
def zero_sleep_ping():
    """Ultra-tiny ~180 byte response for Cloudflare 10-Min Zero-Sleep Cron (<1 MB/month)."""
    return Response('{"ok":1}', status=200, mimetype="application/json")


@app.route("/api/health/selfcheck", methods=["GET"])
def system_selfcheck():
    """Automated Startup & Live Health Self-Check across DB, Blueprints, Cache & Guards."""
    db_ok = raj_db.connected
    bw = bandwidth_guard.get_summary()
    dep = config_guard.run_dependency_check() if db_ok else {"ok": False, "blockers": ["DB offline"], "warnings": []}
    blueprints = sorted(list(app.blueprints.keys()))
    routes_count = len(list(app.url_map.iter_rules()))

    overall_ok = bool(db_ok and bw["mode"] != "LOCKED")
    return api_ok({
        "healthy": overall_ok,
        "version": APP_VERSION,
        "environment": ENVIRONMENT,
        "db_connected": db_ok,
        "db_error": raj_db.init_error,
        "blueprints_loaded": blueprints,
        "routes_registered": routes_count,
        "bandwidth": bw,
        "ram_cache": ram_cache.stats(),
        "dependencies": dep,
        "checked_at": now_ist_str(),
    }, status_code=200 if overall_ok else 503)


@app.route("/api/v1/docs", methods=["GET"])
def api_catalog_docs():
    """Point 12.10 & 12.11: Machine-readable live OpenAPI-style endpoint catalog."""
    routes = []
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
        if rule.endpoint == "static":
            continue
        methods = sorted(m for m in rule.methods if m not in ("HEAD", "OPTIONS"))
        routes.append({"path": rule.rule, "methods": methods, "endpoint": rule.endpoint})
    return api_ok({
        "openapi_summary": "Raj Master Control OS API",
        "version": APP_VERSION,
        "total_endpoints": len(routes),
        "endpoints": routes,
    }, cache_ttl=1800)


# =========================================================================
# 4. UNIVERSAL WHITE-LABEL STUDENT PORTAL PUBLIC APIs (STREAM-ONLY, NO TG!)
# =========================================================================
@app.route("/api/v1/public/resolve", methods=["GET"])
@app.route("/api/v2/public/resolve", methods=["GET"])
def public_resolve_portal_slug():
    """Resolves `?u=<custom-slug>` into safe portal config (Zero Secrets)."""
    slug = str(request.args.get("u") or request.args.get("slug") or "").strip()
    pin = str(request.args.get("pin") or "").strip()
    res = raj_proxy_engine.resolve_custom_route(slug, pin=pin)
    status = 200 if res.get("ok") else (404 if res.get("action") == "NOT_FOUND" else 200)
    return api_ok(res, status_code=status, cache_ttl=300 if res.get("ok") else 0)


@app.route("/api/v1/public/<coaching_slug>/courses", methods=["GET"])
def public_list_courses(coaching_slug):
    raj_db.ensure_connected()
    c_slug = coaching_slug.strip().lower()
    ck = f"pub_crs::{c_slug}"
    hit, _ = ram_cache.get(ck)
    if hit:
        return api_ok({"courses": hit}, cache_ttl=600)

    rows = raj_db.find_all_course_shards(
        "courses",
        {"coaching_slug": c_slug, "publish_status": {"$nin": ["draft", "archived"]}},
    )
    safe_courses = []
    for c in rows:
        safe_courses.append({
            "course_id": c.get("course_id", ""),
            "course_name": c.get("course_name", ""),
            "description": c.get("description", ""),
            "category": c.get("category", ""),
            "exam_logo": c.get("drive_thumb_url") or c.get("exam_logo") or "",
            "is_paid": bool(c.get("is_paid", True)),
            "price_inr": float(c.get("price_inr", 0)),
            "playback_mode": c.get("playback_mode", "vault_first"),
            "tags": c.get("tags") or [],
        })
    ram_cache.set(ck, safe_courses, ttl_sec=600)
    return api_ok({"courses": safe_courses}, cache_ttl=600)


@app.route("/api/v1/public/<coaching_slug>/subjects/<course_id>", methods=["GET"])
def public_list_subjects(coaching_slug, course_id):
    raj_db.ensure_connected()
    c_slug = coaching_slug.strip().lower()
    ck = f"pub_sub::{c_slug}::{course_id}"
    hit, _ = ram_cache.get(ck)
    if hit:
        return api_ok({"subjects": hit}, cache_ttl=600)

    rows = raj_db.find_all_course_shards("subjects", {"coaching_slug": c_slug, "course_id": str(course_id)})
    safe = [
        {
            "subject_id": s.get("subject_id", ""),
            "subject_name": s.get("subject_name", ""),
            "subject_logo": s.get("drive_logo_url") or s.get("subject_logo") or "",
        }
        for s in rows
    ]
    ram_cache.set(ck, safe, ttl_sec=600)
    return api_ok({"subjects": safe}, cache_ttl=600)


@app.route("/api/v1/public/<coaching_slug>/topics/<course_id>/<subject_id>", methods=["GET"])
def public_list_topics(coaching_slug, course_id, subject_id):
    raj_db.ensure_connected()
    c_slug = coaching_slug.strip().lower()
    ck = f"pub_top::{c_slug}::{course_id}::{subject_id}"
    hit, _ = ram_cache.get(ck)
    if hit:
        return api_ok({"topics": hit}, cache_ttl=600)

    rows = raj_db.find_all_course_shards(
        "topics",
        {"coaching_slug": c_slug, "course_id": str(course_id), "subject_id": str(subject_id)},
    )
    rows.sort(key=lambda x: (int(x.get("order", 0)), str(x.get("topic_name", ""))))
    safe = [
        {
            "topic_id": t.get("topic_id", ""),
            "topic_name": t.get("topic_name", ""),
            "chapter_name": t.get("chapter_name", ""),
        }
        for t in rows
    ]
    ram_cache.set(ck, safe, ttl_sec=600)
    return api_ok({"topics": safe}, cache_ttl=600)


@app.route("/api/v1/public/<coaching_slug>/lectures/<course_id>/<subject_id>/<topic_id>", methods=["GET"])
def public_list_lectures(coaching_slug, course_id, subject_id, topic_id):
    """Stream-Only Student Listing: Returns clean YT/Drive IDs only (NO Telegram links/IDs!)."""
    raj_db.ensure_connected()
    c_slug = coaching_slug.strip().lower()
    rows = raj_db.find_all_course_shards(
        "lectures",
        {
            "coaching_slug": c_slug,
            "course_id": str(course_id),
            "subject_id": str(subject_id),
            "topic_id": str(topic_id),
            "publish_status": {"$ne": "draft"},
        },
    )
    rows.sort(key=lambda x: (int(x.get("seq_index", 0)), int(x.get("ts", 0))))
    safe = []
    for l in rows:
        safe.append({
            "lecture_id": l.get("lecture_id", ""),
            "seq_code": l.get("seq_code") or str(l.get("seq_index", 0)).zfill(3),
            "title": l.get("title", ""),
            "date_and_time": l.get("date_and_time", ""),
            "thumbnail": l.get("drive_thumb_url") or l.get("source_thumb") or "",
            "has_yt": bool(l.get("yt_video_id")),
            "has_pdf1": bool(l.get("drive_pdf1_id") or l.get("source_pdf1_url")),
            "has_pdf2": bool(l.get("drive_pdf2_id") or l.get("source_pdf2_url")),
        })
    return api_ok({"lectures": safe}, cache_ttl=300)


@app.route("/api/v1/public/<coaching_slug>/lecture/<lecture_id>/play", methods=["GET"])
def public_play_lecture_stream_only(coaching_slug, lecture_id):
    """
    Stream-Only Playback Resolver:
    - Priority 1 (vault_first): Clean Unlisted YouTube ID + Google Drive PDFs
    - Priority 2 (hls_live / fallback): Masked Cloudflare Proxy HLS stream
    - NEVER exposes Telegram links, tokens, or raw upstream URLs to students!
    """
    raj_db.ensure_connected()
    c_slug = coaching_slug.strip().lower()
    _, lec = raj_db.find_one_course_shards("lectures", {"coaching_slug": c_slug, "lecture_id": str(lecture_id)})
    if not lec:
        return api_err("Class not found", 404)

    _, course = raj_db.find_one_course_shards("courses", {"coaching_slug": c_slug, "course_id": str(lec.get("course_id", ""))})
    playback_mode = (course or {}).get("playback_mode", "vault_first")

    yt_id = str(lec.get("yt_video_id") or "").strip()
    pdf1_url = f"https://drive.google.com/file/d/{lec['drive_pdf1_id']}/preview" if lec.get("drive_pdf1_id") else ""
    pdf2_url = f"https://drive.google.com/file/d/{lec['drive_pdf2_id']}/preview" if lec.get("drive_pdf2_id") else ""

    stream_type = "youtube" if (playback_mode == "vault_first" and yt_id) else "hls"
    stream_source = yt_id if stream_type == "youtube" else ""

    # JIT Live HLS resolution if YouTube archive not present or course set to hls_live
    if not stream_source:
        raw_src = str(lec.get("source_video_url") or "").strip()
        if not raw_src:
            # Fetch fresh link via coaching's configured `video_details` endpoint
            tok, uid = "", ""
            for sh in raj_db.course_shards:
                td = sh["db"].scanner_tokens.find_one({"coaching_slug": c_slug, "active": {"$ne": False}})
                if td and td.get("token"):
                    tok, uid = str(td["token"]), str(td.get("user_id") or "")
                    break
            if tok:
                vr = raj_proxy_engine.execute_endpoint(
                    c_slug,
                    "video_details",
                    params={"course_id": lec.get("course_id", ""), "lecture_id": lecture_id},
                    token=tok,
                    uid=uid,
                    use_cache=True,
                    cache_ttl=180,
                )
                ml = vr.get("media_links") or {}
                raw_src = ml.get("best_video", "")
                if not pdf1_url and ml.get("pdf1"):
                    pdf1_url = raj_proxy_engine.wrap_stream_url_for_coaching(c_slug, ml["pdf1"])
                if not pdf2_url and ml.get("pdf2"):
                    pdf2_url = raj_proxy_engine.wrap_stream_url_for_coaching(c_slug, ml["pdf2"])

        if raw_src:
            if not raw_src.startswith("http") and 10 <= len(raw_src) <= 15:
                stream_type = "youtube"
                stream_source = raw_src
            else:
                stream_type = "hls"
                stream_source = raj_proxy_engine.wrap_stream_url_for_coaching(c_slug, raw_src)
        elif yt_id:
            stream_type = "youtube"
            stream_source = yt_id

    if not stream_source:
        return api_err("Video stream abhi process ho raha hai. Thodi der baad try karein.", 404)

    return api_ok({
        "lecture_id": lecture_id,
        "title": lec.get("title", ""),
        "stream_type": stream_type,   # youtube | hls
        "stream_source": stream_source,
        "pdf1_url": pdf1_url,
        "pdf2_url": pdf2_url,
        "thumbnail": lec.get("drive_thumb_url") or lec.get("source_thumb") or "",
    }, cache_ttl=120)


@app.route("/api/v1/public/<coaching_slug>/cbt/exams", methods=["GET"])
def public_list_cbt_exams(coaching_slug):
    raj_db.ensure_connected()
    c_slug = coaching_slug.strip().lower()
    rows = clean_doc(
        list(
            raj_db.users_db.cbt_exams.find(
                {"coaching_slug": {"$in": [c_slug, "global"]}, "publish_status": "published"},
                {"inline_questions": 0},
            ).sort("ts", DESCENDING).limit(80)
        )
    )
    return api_ok({"exams": rows}, cache_ttl=300)


@app.route("/api/v1/public/<coaching_slug>/cbt/exam/<exam_id>", methods=["GET"])
def public_get_cbt_exam_questions(coaching_slug, exam_id):
    raj_db.ensure_connected()
    ex = raj_db.users_db.cbt_exams.find_one({"exam_id": exam_id, "publish_status": "published"})
    if not ex:
        return api_err("Exam not found", 404)
    ex_c = clean_doc(ex)

    # Hydrate section question_ids from Question Bank if present
    all_qids = []
    for sec in (ex_c.get("sections") or []):
        all_qids.extend(sec.get("question_ids") or [])
    q_map = {}
    if all_qids:
        for qd in raj_db.users_db.question_bank.find({"q_id": {"$in": all_qids}}):
            q_map[qd["q_id"]] = clean_doc(qd)

    return api_ok({"exam": ex_c, "questions_map": q_map}, cache_ttl=300)


@app.route("/api/v1/public/<coaching_slug>/watch-progress", methods=["POST"])
def public_record_watch_progress(coaching_slug):
    """Point 64: Learning & Watch Analytics ingestion."""
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    uid = str(data.get("user_id") or "").strip()
    lid = str(data.get("lecture_id") or "").strip()
    if not uid or not lid:
        return api_err("user_id and lecture_id required")
    pos = max(0, int(data.get("position_sec", 0)))
    dur = max(0, int(data.get("duration_sec", 0)))
    pct = min(100, round((pos / dur) * 100)) if dur > 0 else 0

    raj_db.users_db.watch_history.update_one(
        {"user_id": uid, "lecture_id": lid},
        {
            "$set": {
                "coaching_slug": coaching_slug.strip().lower(),
                "course_id": str(data.get("course_id") or ""),
                "title": str(data.get("title") or ""),
                "position_sec": pos,
                "duration_sec": dur,
                "completion_pct": pct,
                "updated_at": now_ist_str(),
                "ts": int(time.time()),
            },
            "$inc": {"views": 1},
            "$setOnInsert": {"created_at": now_ist_str()},
        },
        upsert=True,
    )
    raj_db.users_db.users.update_one({"user_id": uid}, {"$set": {"last_active_ts": int(time.time())}})
    return api_ok({"completion_pct": pct})


@app.route("/api/v1/public/<coaching_slug>/auth/passthrough", methods=["POST"])
def public_coaching_auth_passthrough(coaching_slug):
    """Dynamic upstream coaching login (send_otp / verify_otp / login_pass) via Admin-configured endpoints."""
    if (raj_db.get_system_settings().get("emergency") or {}).get("stop_login"):
        return api_err("Login temporarily disabled by Admin.", 503)
    data = request.get_json(silent=True) or {}
    ep_key = str(data.get("action") or "send_otp").strip()
    if ep_key not in ("send_otp", "verify_otp", "login_pass", "user_profile"):
        return api_err("Invalid auth action")

    res = raj_proxy_engine.execute_endpoint(
        coaching_slug=coaching_slug.strip().lower(),
        endpoint_key=ep_key,
        params={
            "phone": data.get("phone", ""),
            "otp": data.get("otp", ""),
            "pass": data.get("password", ""),
        },
        token=str(data.get("token") or ""),
        uid=str(data.get("uid") or ""),
        use_cache=False,
    )
    if not res.get("ok"):
        return api_err(res.get("error") or "Upstream login failed", res.get("status_code") or 400)
    return api_ok({"normalized": res.get("normalized"), "data": res.get("data")})


if __name__ == "__main__":
    print(f"🚀 Starting Raj Master Control OS ({APP_VERSION}) on 0.0.0.0:{PORT} | Threads={WAITRESS_THREADS}")
    serve(app, host="0.0.0.0", port=PORT, threads=WAITRESS_THREADS)
