# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 9/22: bp_ui_apps.py
# Blueprint 4: Website UI/Page/Banner/Popup/FAQ/Menu/Footer Builder,
# SEO & Auto XML Sitemap, PWA Dynamic Manifest, Deep Link Manager,
# Android APK Releases & Remote Policy, Feature Flags & Rollouts,
# Notifications/Announcements, Forms/Surveys/Feedback/Reviews,
# Domains/SSL, Localization/Translations, Legal Consent & Data Dictionary
# =========================================================================

import hashlib
import json
import re
import time
from xml.sax.saxutils import escape as xml_escape

from flask import Blueprint, Response, g, request
from pymongo import ASCENDING, DESCENDING

from raj_core_engine import (
    alert_manager,
    api_err,
    api_ok,
    event_bus,
    get_client_ip,
    obs_engine,
    ram_cache,
    require_admin,
)
from raj_db import (
    clean_doc,
    new_id,
    now_ist_str,
    raj_db,
)

bp_ui_apps = Blueprint("bp_ui_apps", __name__)


def _actor_name():
    act = getattr(g, "admin_actor", None) or {}
    return str(act.get("username") or "raj_super")


def _slugify(raw):
    return re.sub(r"[^a-z0-9-]+", "-", str(raw or "").strip().lower()).strip("-")


# =========================================================================
# 1. WEBSITE PAGE BUILDER, BANNERS, POPUPS, FAQS, MENUS & FOOTERS (1, 2)
# =========================================================================
@bp_ui_apps.route("/api/v1/admin/ui/pages", methods=["GET", "POST"])
@require_admin("ui_page_builder", "VIEW")
def manage_pages():
    raj_db.ensure_connected()
    if request.method == "GET":
        c_slug = str(request.args.get("coaching_slug") or "").strip().lower()
        q = {"coaching_slug": c_slug} if c_slug else {}
        return api_ok({
            "pages": clean_doc(list(raj_db.core_db.pages.find(q).sort("updated_at", DESCENDING))),
            "banners": clean_doc(list(raj_db.core_db.banners.find(q).sort("order", ASCENDING))),
            "popups": clean_doc(list(raj_db.core_db.popups.find(q).sort("updated_at", DESCENDING))),
            "faqs": clean_doc(list(raj_db.core_db.faqs.find(q).sort("order", ASCENDING))),
            "menus": clean_doc(list(raj_db.core_db.menus.find(q))),
            "footers": clean_doc(list(raj_db.core_db.footers.find(q))),
        })

    data = request.get_json(silent=True) or {}
    c_slug = str(data.get("coaching_slug") or "global").strip().lower()
    slug = _slugify(data.get("slug") or data.get("title") or "")
    if not slug:
        return api_err("Page slug or title required")

    pid = str(data.get("page_id") or "").strip() or f"{c_slug}__{slug}"
    doc = {
        "page_id": pid,
        "coaching_slug": c_slug,
        "slug": slug,
        "page_type": str(data.get("page_type") or "custom").lower(),  # home | about | contact | terms | privacy | refund | 404 | maintenance | custom
        "title": str(data.get("title") or slug.title()).strip(),
        "sections": data.get("sections") if isinstance(data.get("sections"), list) else [],  # drag-and-drop ordered blocks
        "html_content": str(data.get("html_content") or ""),
        "seo": {
            "meta_title": str((data.get("seo") or {}).get("meta_title") or data.get("title") or ""),
            "meta_description": str((data.get("seo") or {}).get("meta_description") or ""),
            "canonical_url": str((data.get("seo") or {}).get("canonical_url") or ""),
            "robots": str((data.get("seo") or {}).get("robots") or "index,follow"),
            "og_title": str((data.get("seo") or {}).get("og_title") or ""),
            "og_description": str((data.get("seo") or {}).get("og_description") or ""),
            "og_image": str((data.get("seo") or {}).get("og_image") or ""),
            "structured_data": (data.get("seo") or {}).get("structured_data") or {},
            "search_indexed": bool((data.get("seo") or {}).get("search_indexed", True)),
        },
        "device_overrides": data.get("device_overrides") if isinstance(data.get("device_overrides"), dict) else {},
        "published": bool(data.get("published", True)),
        "updated_by": _actor_name(),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.pages.update_one({"page_id": pid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    ram_cache.purge("page::")
    obs_engine.log_audit(_actor_name(), "ui_page_builder", "UPSERT_PAGE", pid, new_val={"slug": slug, "published": doc["published"]}, ip=get_client_ip())
    return api_ok({"page": doc}, message=f"Page '{slug}' saved")


@bp_ui_apps.route("/api/v1/admin/ui/pages/<page_id>", methods=["DELETE"])
@require_admin("ui_page_builder", "DELETE")
def delete_page(page_id):
    raj_db.ensure_connected()
    raj_db.core_db.pages.delete_one({"page_id": page_id})
    ram_cache.purge("page::")
    return api_ok(message="Page deleted")


@bp_ui_apps.route("/api/v1/admin/ui/components", methods=["POST", "DELETE"])
@require_admin("ui_page_builder", "EDIT")
def manage_ui_components():
    """Unified CRUD for Banners, Popups, FAQs, Header Menus & Footers."""
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    comp = str(data.get("component") or "").strip().lower()
    coll_map = {
        "banner": ("banners", "banner_id"),
        "popup": ("popups", "popup_id"),
        "faq": ("faqs", "faq_id"),
        "menu": ("menus", "menu_id"),
        "footer": ("footers", "footer_id"),
    }
    if comp not in coll_map:
        return api_err("component must be banner, popup, faq, menu, or footer")

    cname, id_key = coll_map[comp]
    item_id = str(data.get(id_key) or data.get("id") or "").strip() or new_id(comp[:3])

    if request.method == "DELETE":
        raj_db.core_db[cname].delete_one({id_key: item_id})
        ram_cache.purge("ui::")
        return api_ok(message=f"{comp} deleted")

    doc = dict(data)
    doc.pop("component", None)
    doc[id_key] = item_id
    doc["coaching_slug"] = str(data.get("coaching_slug") or "global").strip().lower()
    doc["enabled"] = bool(data.get("enabled", True))
    doc["order"] = int(data.get("order", 0))
    doc["updated_by"] = _actor_name()
    doc["updated_at"] = now_ist_str()

    raj_db.core_db[cname].update_one({id_key: item_id}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    ram_cache.purge("ui::")
    obs_engine.log_audit(_actor_name(), "ui_page_builder", f"UPSERT_{comp.upper()}", item_id, ip=get_client_ip())
    return api_ok({comp: doc}, message=f"{comp.title()} saved")


@bp_ui_apps.route("/api/v1/public/pages/<slug>", methods=["GET"])
def public_get_page(slug):
    raj_db.ensure_connected()
    c_slug = str(request.args.get("coaching_slug") or "global").strip().lower()
    ck = f"page::{c_slug}::{slug}"
    hit, _ = ram_cache.get(ck)
    if hit:
        return api_ok(hit, cache_ttl=600)

    page = raj_db.core_db.pages.find_one({"coaching_slug": c_slug, "slug": slug, "published": True})
    if not page and c_slug != "global":
        page = raj_db.core_db.pages.find_one({"coaching_slug": "global", "slug": slug, "published": True})
    if not page:
        return api_err("Page not found", 404)

    banners = clean_doc(list(raj_db.core_db.banners.find({"coaching_slug": {"$in": [c_slug, "global"]}, "enabled": True}).sort("order", ASCENDING)))
    popups = clean_doc(list(raj_db.core_db.popups.find({"coaching_slug": {"$in": [c_slug, "global"]}, "enabled": True})))
    faqs = clean_doc(list(raj_db.core_db.faqs.find({"coaching_slug": {"$in": [c_slug, "global"]}, "enabled": True}).sort("order", ASCENDING)))
    payload = {"page": clean_doc(page), "banners": banners, "popups": popups, "faqs": faqs}
    ram_cache.set(ck, payload, ttl_sec=600)
    return api_ok(payload, cache_ttl=600)


# =========================================================================
# 2. AUTO XML SITEMAP & DYNAMIC PWA MANIFEST (POINTS 3.5, 109)
# =========================================================================
@bp_ui_apps.route("/api/v1/public/sitemap.xml", methods=["GET"])
def public_auto_sitemap():
    raj_db.ensure_connected()
    base = str(request.args.get("base_url") or request.host_url).strip().rstrip("/")
    urls = [f"{base}/"]

    for r in raj_db.core_db.custom_routes.find({"status": "ACTIVE"}, {"slug": 1}):
        urls.append(f"{base}/portal.html?u={r['slug']}")
    for p in raj_db.core_db.pages.find({"published": True, "seo.search_indexed": {"$ne": False}}, {"slug": 1, "coaching_slug": 1}):
        urls.append(f"{base}/portal.html?u={p['coaching_slug']}&page={p['slug']}")

    xml_items = "".join(f"<url><loc>{xml_escape(u)}</loc><changefreq>daily</changefreq></url>" for u in sorted(set(urls)))
    xml_body = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{xml_items}</urlset>'
    return Response(xml_body, mimetype="application/xml", headers={"Cache-Control": "public, max-age=3600"})


@bp_ui_apps.route("/api/v1/public/manifest.json", methods=["GET"])
def public_pwa_manifest():
    raj_db.ensure_connected()
    sys_cfg = raj_db.get_system_settings()
    pwa = sys_cfg.get("pwa_offline") or {}
    ui = sys_cfg.get("ui_global") or {}
    c_slug = str(request.args.get("u") or "").strip().lower()
    name = pwa.get("app_name") or ui.get("site_title") or "Raj Study Pro"
    short_name = pwa.get("short_name") or name[:12]
    theme_color = pwa.get("theme_color") or "#0284c7"

    if c_slug:
        c = raj_db.core_db.coachings.find_one({"slug": c_slug})
        if c:
            name = c.get("name") or name
            short_name = name[:12]
            theme_color = c.get("accent_color") or theme_color

    manifest = {
        "name": name,
        "short_name": short_name,
        "start_url": f"./portal.html?u={c_slug}" if c_slug else "./portal.html",
        "display": "standalone",
        "background_color": pwa.get("background_color") or "#f0f9ff",
        "theme_color": theme_color,
        "icons": [
            {"src": ui.get("favicon_url") or "https://placehold.co/192x192/0284c7/ffffff.png?text=R", "sizes": "192x192", "type": "image/png"},
            {"src": ui.get("header_logo_url") or "https://placehold.co/512x512/0284c7/ffffff.png?text=RAJ", "sizes": "512x512", "type": "image/png"},
        ],
    }
    return Response(json.dumps(manifest), mimetype="application/manifest+json", headers={"Cache-Control": "public, max-age=1800"})


# =========================================================================
# 3. ANDROID APK RELEASES, REMOTE CONFIG & FEATURE FLAGS (19-21, 71-75, 154)
# =========================================================================
@bp_ui_apps.route("/api/v1/admin/apps/releases", methods=["GET", "POST"])
@require_admin("android_apk", "VIEW")
def manage_apk_releases():
    raj_db.ensure_connected()
    if request.method == "GET":
        releases = clean_doc(list(raj_db.core_db.apk_releases.find({}).sort("version_code", DESCENDING).limit(40)))
        flags = clean_doc(list(raj_db.core_db.feature_flags.find({}).sort("flag_id", ASCENDING)))
        links = clean_doc(list(raj_db.core_db.deep_links.find({}).sort("updated_at", DESCENDING).limit(60)))
        return api_ok({"releases": releases, "feature_flags": flags, "deep_links": links})

    data = request.get_json(silent=True) or {}
    op = str(data.get("op") or "create").lower()

    if op == "rollback":
        rid = str(data.get("release_id") or "").strip()
        rel = raj_db.core_db.apk_releases.find_one({"release_id": rid})
        if not rel:
            return api_err("Release not found", 404)
        channel = rel.get("channel", "stable")
        c_slug = rel.get("coaching_slug", "global")
        raj_db.core_db.apk_releases.update_many({"coaching_slug": c_slug, "channel": channel}, {"$set": {"is_active": False}})
        raj_db.core_db.apk_releases.update_one({"release_id": rid}, {"$set": {"is_active": True, "updated_at": now_ist_str()}})
        ram_cache.purge("app_cfg::")
        obs_engine.log_audit(_actor_name(), "android_apk", "ROLLBACK", rid, ip=get_client_ip())
        return api_ok(message=f"Rolled back active {channel} APK to v{rel.get('version_name')}")

    rid = str(data.get("release_id") or "").strip() or new_id("apk")
    c_slug = str(data.get("coaching_slug") or "global").strip().lower()
    channel = str(data.get("channel") or "stable").strip().lower()  # stable | beta
    is_active = bool(data.get("is_active", True))

    if is_active:
        raj_db.core_db.apk_releases.update_many({"coaching_slug": c_slug, "channel": channel}, {"$set": {"is_active": False}})

    doc = {
        "release_id": rid,
        "coaching_slug": c_slug,
        "package_name": str(data.get("package_name") or "com.raj.studypro").strip(),
        "channel": channel,
        "version_code": int(data.get("version_code", 1)),
        "version_name": str(data.get("version_name") or "1.0.0").strip(),
        "min_supported_version_code": int(data.get("min_supported_version_code", 1)),
        "recommended_version_code": int(data.get("recommended_version_code", data.get("version_code", 1))),
        "force_update": bool(data.get("force_update", False)),
        "soft_update": bool(data.get("soft_update", True)),
        "apk_url": str(data.get("apk_url") or "").strip(),
        "checksum_sha256": str(data.get("checksum_sha256") or "").strip(),
        "min_android_sdk": int(data.get("min_android_sdk", 24)),
        "release_notes": str(data.get("release_notes") or "")[:1000],
        "vpn_block_enabled": bool(data.get("vpn_block_enabled", True)),
        "screenshot_block_enabled": bool(data.get("screenshot_block_enabled", True)),
        "offline_screen_enabled": bool(data.get("offline_screen_enabled", True)),
        "emergency_disable": bool(data.get("emergency_disable", False)),
        "portal_start_url": str(data.get("portal_start_url") or "").strip(),
        "is_active": is_active,
        "qa_status": str(data.get("qa_status") or "APPROVED").upper(),
        "updated_by": _actor_name(),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.apk_releases.update_one({"release_id": rid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    ram_cache.purge("app_cfg::")
    obs_engine.log_audit(_actor_name(), "android_apk", "RELEASE", rid, new_val={"v": doc["version_name"], "channel": channel}, ip=get_client_ip())
    return api_ok({"release": doc}, message=f"APK Release v{doc['version_name']} ({channel}) saved")


@bp_ui_apps.route("/api/v1/admin/apps/feature-flags", methods=["POST", "DELETE"])
@require_admin("android_apk", "EDIT")
def manage_feature_flags():
    """Points 20, 75 & 154: Feature Flags + Percentage/Coaching/Version Rollouts + Dependencies."""
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    fid = re.sub(r"[^A-Z0-9_]+", "_", str(data.get("flag_id") or "").strip().upper()).strip("_")
    if not fid:
        return api_err("flag_id required (e.g. NEW_BORDERLESS_PLAYER)")

    if request.method == "DELETE":
        raj_db.core_db.feature_flags.delete_one({"flag_id": fid})
        ram_cache.purge("app_cfg::")
        return api_ok(message=f"Feature flag '{fid}' deleted")

    enabled = bool(data.get("enabled", True))
    depends_on = [str(x).strip().upper() for x in (data.get("depends_on") or []) if str(x).strip()]

    # Point 154: Feature Dependency Graph Warning
    dep_warnings = []
    if enabled and depends_on:
        for dep_id in depends_on:
            dep_doc = raj_db.core_db.feature_flags.find_one({"flag_id": dep_id})
            if dep_doc and not dep_doc.get("enabled"):
                dep_warnings.append(f"Dependency '{dep_id}' is currently DISABLED.")

    doc = {
        "flag_id": fid,
        "label": str(data.get("label") or fid).strip(),
        "enabled": enabled,
        "rollout_stage": str(data.get("rollout_stage") or "full").lower(),  # internal | beta | percentage | coaching | full
        "rollout_pct": max(0, min(100, int(data.get("rollout_pct", 100)))),
        "allowed_coachings": [str(x).strip().lower() for x in (data.get("allowed_coachings") or []) if str(x).strip()],
        "min_app_version": int(data.get("min_app_version", 0)),
        "allowed_users": [str(x).strip() for x in (data.get("allowed_users") or []) if str(x).strip()],
        "depends_on": depends_on,
        "updated_by": _actor_name(),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.feature_flags.update_one({"flag_id": fid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    ram_cache.purge("app_cfg::")
    obs_engine.log_audit(_actor_name(), "feature_flags", "UPSERT", fid, new_val=doc, ip=get_client_ip())
    return api_ok({"flag": doc, "dependency_warnings": dep_warnings}, message=f"Feature flag '{fid}' saved")


def _evaluate_flags(coaching_slug="", app_version=1, user_id=""):
    flags = {}
    for f in raj_db.core_db.feature_flags.find({}):
        fid = f["flag_id"]
        if not f.get("enabled"):
            flags[fid] = False
            continue
        if int(f.get("min_app_version", 0)) > int(app_version):
            flags[fid] = False
            continue
        stage = f.get("rollout_stage", "full")
        if stage == "coaching":
            flags[fid] = coaching_slug in (f.get("allowed_coachings") or [])
        elif stage in ("internal", "beta"):
            flags[fid] = (not f.get("allowed_users")) or (user_id in (f.get("allowed_users") or []))
        elif stage == "percentage":
            pct = int(f.get("rollout_pct", 100))
            seed = user_id or coaching_slug or "anon"
            bucket = int(hashlib.md5(f"{fid}:{seed}".encode()).hexdigest()[:4], 16) % 100
            flags[fid] = bucket < pct
        else:
            flags[fid] = True
    return flags


@bp_ui_apps.route("/api/v1/public/app-config", methods=["GET"])
def public_android_remote_config():
    """Points 19, 21 & 72: Single Remote Config endpoint for Android Kotlin WebView APKs."""
    raj_db.ensure_connected()
    c_slug = str(request.args.get("coaching") or request.args.get("u") or "global").strip().lower()
    channel = str(request.args.get("channel") or "stable").strip().lower()
    cur_ver = int(request.args.get("version_code", 1))
    user_id = str(request.args.get("user_id") or "").strip()

    sys_cfg = raj_db.get_system_settings()
    sys_blk = sys_cfg.get("system") or {}
    emg = sys_cfg.get("emergency") or {}

    rel = raj_db.core_db.apk_releases.find_one({"coaching_slug": c_slug, "channel": channel, "is_active": True})
    if not rel:
        rel = raj_db.core_db.apk_releases.find_one({"coaching_slug": "global", "channel": channel, "is_active": True})
    rel_c = clean_doc(rel) if rel else {}

    latest_v = int(rel_c.get("version_code", 1))
    min_v = int(rel_c.get("min_supported_version_code", 1))
    force_upd = bool(rel_c.get("force_update") and cur_ver < latest_v) or (cur_ver < min_v)
    soft_upd = bool((not force_upd) and rel_c.get("soft_update") and cur_ver < latest_v)

    return api_ok({
        "coaching_slug": c_slug,
        "maintenance": bool(sys_blk.get("maintenance_mode") or emg.get("stop_all") or rel_c.get("emergency_disable")),
        "maintenance_message": sys_blk.get("maintenance_message", ""),
        "update": {
            "latest_version_code": latest_v,
            "latest_version_name": rel_c.get("version_name", "1.0.0"),
            "min_supported_version_code": min_v,
            "force_update": force_upd,
            "soft_update": soft_upd,
            "apk_url": rel_c.get("apk_url", ""),
            "checksum_sha256": rel_c.get("checksum_sha256", ""),
            "release_notes": rel_c.get("release_notes", ""),
        },
        "security_policy": {
            "vpn_block_enabled": bool(rel_c.get("vpn_block_enabled", True)),
            "screenshot_block_enabled": bool(rel_c.get("screenshot_block_enabled", True)),
            "offline_screen_enabled": bool(rel_c.get("offline_screen_enabled", True)),
        },
        "portal_start_url": rel_c.get("portal_start_url", ""),
        "feature_flags": _evaluate_flags(c_slug, cur_ver, user_id),
        "ui": sys_cfg.get("ui_global") or {},
        "player_pdf": sys_cfg.get("player_pdf_global") or {},
        "legal": sys_cfg.get("legal") or {},
    }, cache_ttl=300)


# =========================================================================
# 4. DEEP LINK MANAGER (POINT 111)
# =========================================================================
@bp_ui_apps.route("/api/v1/admin/apps/deep-links", methods=["POST", "DELETE"])
@require_admin("android_apk", "EDIT")
def manage_deep_links():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    code = _slugify(data.get("code") or "") or new_id("dl")
    if request.method == "DELETE":
        raj_db.core_db.deep_links.delete_one({"code": code})
        return api_ok(message="Deep link deleted")

    doc = {
        "code": code,
        "coaching_slug": str(data.get("coaching_slug") or "global").strip().lower(),
        "target_type": str(data.get("target_type") or "lecture").lower(),  # course | subject | topic | lecture | exam | page
        "course_id": str(data.get("course_id") or ""),
        "subject_id": str(data.get("subject_id") or ""),
        "topic_id": str(data.get("topic_id") or ""),
        "lecture_id": str(data.get("lecture_id") or ""),
        "exam_id": str(data.get("exam_id") or ""),
        "enabled": bool(data.get("enabled", True)),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.deep_links.update_one({"code": code}, {"$set": doc, "$setOnInsert": {"hits": 0, "created_at": now_ist_str()}}, upsert=True)
    return api_ok({"deep_link": doc}, message=f"Deep link '?dl={code}' saved")


@bp_ui_apps.route("/api/v1/public/deeplink/<code>", methods=["GET"])
def resolve_deep_link(code):
    raj_db.ensure_connected()
    dl = raj_db.core_db.deep_links.find_one({"code": str(code).strip().lower(), "enabled": True})
    if not dl:
        return api_err("Deep link not found", 404)
    raj_db.core_db.deep_links.update_one({"code": dl["code"]}, {"$inc": {"hits": 1}})
    return api_ok({"deep_link": clean_doc(dl)}, cache_ttl=300)


# =========================================================================
# 5. NOTIFICATIONS & TARGETED ANNOUNCEMENTS (POINTS 10, 62)
# =========================================================================
@bp_ui_apps.route("/api/v1/admin/notifications", methods=["GET", "POST"])
@require_admin("notifications", "VIEW")
def manage_notifications_and_announcements():
    raj_db.ensure_connected()
    if request.method == "GET":
        anns = clean_doc(list(raj_db.core_db.announcements.find({}).sort("ts", DESCENDING).limit(60)))
        hist = clean_doc(list(raj_db.logs_db.notification_logs.find({}).sort("ts", DESCENDING).limit(60)))
        return api_ok({"announcements": anns, "history": hist})

    data = request.get_json(silent=True) or {}
    aid = str(data.get("announcement_id") or "").strip() or new_id("ann")
    title = str(data.get("title") or "Notice").strip()
    message = str(data.get("message") or "").strip()
    if not message:
        return api_err("message required")

    doc = {
        "announcement_id": aid,
        "scope": str(data.get("scope") or "global").lower(),  # global | coaching | course | batch | student
        "coaching_slug": str(data.get("coaching_slug") or "all").lower(),
        "target_id": str(data.get("target_id") or ""),
        "channel": str(data.get("channel") or "in_app").lower(),  # website | in_app | push | telegram | all
        "priority": str(data.get("priority") or "NORMAL").upper(),  # NORMAL | IMPORTANT | CRITICAL
        "title": title,
        "message": message,
        "action_url": str(data.get("action_url") or ""),
        "dismissible": bool(data.get("dismissible", True)),
        "start_at": str(data.get("start_at") or ""),
        "end_at": str(data.get("end_at") or ""),
        "active": bool(data.get("active", True)),
        "created_by": _actor_name(),
        "updated_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.core_db.announcements.update_one({"announcement_id": aid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    ram_cache.purge("ann::")

    if doc["channel"] in ("telegram", "all"):
        alert_manager.send_telegram_alert(title, message, severity="INFO", alert_key=f"ann_{aid}", cooldown_sec=5)

    obs_engine.log_category("notification", "INFO", "announcement", f"[{doc['scope']}] {title}", {"aid": aid})
    return api_ok({"announcement": doc}, message="Announcement published")


@bp_ui_apps.route("/api/v1/public/announcements", methods=["GET"])
def public_announcements():
    raj_db.ensure_connected()
    c_slug = str(request.args.get("coaching_slug") or "all").strip().lower()
    rows = clean_doc(
        list(
            raj_db.core_db.announcements.find(
                {"active": True, "$or": [{"scope": "global"}, {"coaching_slug": c_slug}, {"coaching_slug": "all"}]}
            ).sort("ts", DESCENDING).limit(15)
        )
    )
    return api_ok({"announcements": rows}, cache_ttl=120)


# =========================================================================
# 6. CUSTOM FORMS, SURVEYS, FEEDBACK & REVIEW MODERATION (123–127)
# =========================================================================
@bp_ui_apps.route("/api/v1/admin/engagement/forms", methods=["GET", "POST"])
@require_admin("forms_surveys", "VIEW")
def manage_forms_and_surveys():
    raj_db.ensure_connected()
    if request.method == "GET":
        return api_ok({
            "forms": clean_doc(list(raj_db.core_db.custom_forms.find({}).sort("updated_at", DESCENDING).limit(50))),
            "submissions": clean_doc(list(raj_db.users_db.form_submissions.find({}).sort("ts", DESCENDING).limit(60))),
            "feedbacks": clean_doc(list(raj_db.users_db.feedbacks.find({}).sort("ts", DESCENDING).limit(60))),
            "reviews": clean_doc(list(raj_db.users_db.reviews.find({}).sort("ts", DESCENDING).limit(60))),
        })

    data = request.get_json(silent=True) or {}
    fid = str(data.get("form_id") or "").strip() or new_id("frm")
    doc = {
        "form_id": fid,
        "kind": str(data.get("kind") or "form").lower(),  # form | survey
        "coaching_slug": str(data.get("coaching_slug") or "global").lower(),
        "title": str(data.get("title") or "Custom Form").strip(),
        "description": str(data.get("description") or ""),
        "fields": data.get("fields") or [
            {"key": "name", "label": "Full Name", "type": "text", "required": True},
            {"key": "phone", "label": "Mobile Number", "type": "text", "required": True},
        ],
        "active": bool(data.get("active", True)),
        "updated_by": _actor_name(),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.custom_forms.update_one({"form_id": fid}, {"$set": doc, "$setOnInsert": {"created_at": now_ist_str()}}, upsert=True)
    return api_ok({"form": doc}, message=f"{doc['kind'].title()} saved")


@bp_ui_apps.route("/api/v1/public/forms/<form_id>/submit", methods=["POST"])
def public_submit_form(form_id):
    raj_db.ensure_connected()
    frm = raj_db.core_db.custom_forms.find_one({"form_id": form_id, "active": True})
    if not frm:
        return api_err("Form not found or closed", 404)
    data = request.get_json(silent=True) or {}
    rec = {
        "submission_id": new_id("sub"),
        "form_id": form_id,
        "kind": frm.get("kind", "form"),
        "coaching_slug": frm.get("coaching_slug", "global"),
        "user_id": str(data.get("user_id") or ""),
        "answers": data.get("answers") or data,
        "ip": get_client_ip(),
        "created_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.form_submissions.insert_one(rec)
    return api_ok({"submission_id": rec["submission_id"]}, message="Submitted successfully")


@bp_ui_apps.route("/api/v1/public/feedback", methods=["POST"])
def public_submit_feedback_or_review():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    kind = str(data.get("kind") or "feedback").lower()
    if kind == "review":
        rid = new_id("rev")
        doc = {
            "review_id": rid,
            "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
            "course_id": str(data.get("course_id") or ""),
            "user_id": str(data.get("user_id") or "guest"),
            "student_name": str(data.get("student_name") or "Student"),
            "rating": max(1, min(5, int(data.get("rating", 5)))),
            "comment": str(data.get("comment") or "")[:600],
            "status": "PENDING",  # PENDING | APPROVED | HIDDEN | REJECTED
            "created_at": now_ist_str(),
            "ts": int(time.time()),
        }
        raj_db.users_db.reviews.insert_one(doc)
        return api_ok({"review_id": rid}, message="Review submitted for moderation")

    fb_id = new_id("fb")
    doc = {
        "feedback_id": fb_id,
        "coaching_slug": str(data.get("coaching_slug") or "default").lower(),
        "category": str(data.get("category") or "general").lower(),  # course | teacher | app | website | test | technical
        "user_id": str(data.get("user_id") or ""),
        "message": str(data.get("message") or "")[:1000],
        "rating": int(data.get("rating", 0)),
        "status": "OPEN",
        "created_at": now_ist_str(),
        "ts": int(time.time()),
    }
    raj_db.users_db.feedbacks.insert_one(doc)
    return api_ok({"feedback_id": fb_id}, message="Feedback received")


@bp_ui_apps.route("/api/v1/admin/engagement/reviews/moderate", methods=["POST"])
@require_admin("forms_surveys", "EDIT")
def moderate_review():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    rid = str(data.get("review_id") or "").strip()
    status = str(data.get("status") or "APPROVED").upper()
    if status not in ("APPROVED", "HIDDEN", "REJECTED", "PENDING"):
        return api_err("Invalid review status")
    raj_db.users_db.reviews.update_one({"review_id": rid}, {"$set": {"status": status, "moderated_by": _actor_name(), "updated_at": now_ist_str()}})
    return api_ok(message=f"Review marked {status}")


# =========================================================================
# 7. LOCALIZATION, DOMAINS/SSL, CUSTOM FIELDS, LEGAL & DATA DICTIONARY (29, 31-33, 127-130)
# =========================================================================
@bp_ui_apps.route("/api/v1/admin/system/localization", methods=["GET", "POST"])
@require_admin("localization_legal", "VIEW")
def manage_localization_legal_domains():
    raj_db.ensure_connected()
    if request.method == "GET":
        return api_ok({
            "translations": clean_doc(list(raj_db.core_db.translations.find({}))),
            "domains": clean_doc(list(raj_db.core_db.domains.find({}))),
            "data_dictionary": clean_doc(list(raj_db.core_db.data_dictionary.find({}).sort("field", ASCENDING))),
            "custom_fields_schema": clean_doc(list(raj_db.core_db.custom_fields_schema.find({}))),
            "legal": (raj_db.get_system_settings().get("legal") or {}),
        })

    data = request.get_json(silent=True) or {}
    section = str(data.get("section") or "").lower()

    if section == "translation":
        lang = str(data.get("lang") or "hi").strip().lower()
        strings = data.get("strings") if isinstance(data.get("strings"), dict) else {}
        raj_db.core_db.translations.update_one(
            {"lang": lang},
            {"$set": {"lang": lang, "label": str(data.get("label") or lang.upper()), "strings": strings, "updated_at": now_ist_str()}, "$inc": {"version": 1}},
            upsert=True,
        )
        return api_ok(message=f"Translations for '{lang}' saved")

    if section == "domain":
        dom = str(data.get("domain") or "").strip().lower()
        if not dom:
            return api_err("domain required")
        doc = {
            "domain": dom,
            "coaching_slug": str(data.get("coaching_slug") or "global").lower(),
            "ssl_status": str(data.get("ssl_status") or "ACTIVE").upper(),
            "dns_status": str(data.get("dns_status") or "VERIFIED").upper(),
            "force_https": bool(data.get("force_https", True)),
            "redirect_to": str(data.get("redirect_to") or ""),
            "expires_at": str(data.get("expires_at") or ""),
            "updated_at": now_ist_str(),
        }
        raj_db.core_db.domains.update_one({"domain": dom}, {"$set": doc}, upsert=True)
        return api_ok({"domain": doc}, message=f"Domain '{dom}' saved")

    if section == "custom_field":
        entity = str(data.get("entity") or "user").lower()  # user | course | batch | teacher
        fkey = re.sub(r"[^a-z0-9_]+", "_", str(data.get("field_key") or "").strip().lower()).strip("_")
        if not fkey:
            return api_err("field_key required")
        doc = {
            "entity": entity,
            "field_key": fkey,
            "label": str(data.get("label") or fkey),
            "field_type": str(data.get("field_type") or "text").lower(),
            "required": bool(data.get("required", False)),
            "updated_at": now_ist_str(),
        }
        raj_db.core_db.custom_fields_schema.update_one({"entity": entity, "field_key": fkey}, {"$set": doc}, upsert=True)
        return api_ok({"custom_field": doc}, message="Custom field saved")

    if section == "dictionary":
        field = str(data.get("field") or "").strip()
        if not field:
            return api_err("field name required")
        doc = {
            "field": field,
            "type": str(data.get("type") or "string"),
            "required": bool(data.get("required", False)),
            "source": str(data.get("source") or ""),
            "used_by": data.get("used_by") or [],
            "updated_at": now_ist_str(),
        }
        raj_db.core_db.data_dictionary.update_one({"field": field}, {"$set": doc}, upsert=True)
        return api_ok({"entry": doc}, message="Data dictionary updated")

    if section == "legal":
        legal_upd = data.get("legal") if isinstance(data.get("legal"), dict) else {}
        ok, updated, err = raj_db.save_system_settings({"legal": legal_upd}, admin_actor=_actor_name(), reason="Legal policies updated")
        if not ok:
            return api_err(err, 409)
        return api_ok({"legal": updated.get("legal")}, message="Legal policies updated")

    return api_err("section must be translation, domain, custom_field, dictionary, or legal")
