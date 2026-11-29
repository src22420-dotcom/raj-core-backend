# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 10A/22: bp_termux_kit.py
# Blueprint 5: Paired Termux Worker Fleet Manager, Revocable Pair Tokens,
# Remote Proxy/Segment/YT-TG Controls, Worker Bootstrap & Heartbeat API,
# and 1-Click Portable Termux ZIP Kit Generator (Any Android Phone)
# =========================================================================

import hashlib
import io
import json
import os
import secrets
import time
import zipfile

from flask import Blueprint, Response, g, request
from pymongo import ASCENDING, DESCENDING

from raj_config import (
    CORE_DB_NAME,
    CORE_MONGO_URI,
    COURSE_DB_NAME,
    COURSE_MONGO_URIS,
)
from raj_core_engine import (
    alert_manager,
    api_err,
    api_ok,
    event_bus,
    get_client_ip,
    obs_engine,
    require_admin,
    require_worker_auth,
)
from raj_db import (
    clean_doc,
    new_id,
    now_ist_str,
    raj_db,
)

bp_termux_kit = Blueprint("bp_termux_kit", __name__)

TERMUX_REQUIREMENTS_TXT = """pymongo==4.8.0
dnspython==2.6.1
requests==2.32.3
cryptography==43.0.1
certifi==2024.8.30
google-auth==2.35.0
google-auth-oauthlib==1.2.1
google-api-python-client==2.149.0
pyrofork==2.3.45
tgcrypto==1.2.5
"""

TERMUX_SETUP_SH = """#!/data/data/com.termux/files/usr/bin/bash
set -e
echo "=================================================="
echo "   RAJ PROJECT — PORTABLE TERMUX WORKER SETUP"
echo "=================================================="

pkg update -y && pkg upgrade -y
pkg install -y python ffmpeg git libffi openssl rust binutils

pip install --upgrade pip wheel setuptools
pip install -r requirements.txt

mkdir -p tokens tmp saved_videos tg_sessions

# Create 1-word 'raj' command alias cleanly (no wake-lock spam)
WORK_DIR="$(pwd)"
sed -i '/alias raj=/d' ~/.bashrc 2>/dev/null || true
echo "alias raj='cd \"$WORK_DIR\" && python raj_worker.py'" >> ~/.bashrc

echo ""
echo "✅ Setup Complete!"
echo "👉 Run now: python raj_worker.py"
echo "👉 Next time from anywhere in Termux just type: raj"
"""


def _actor_name():
    act = getattr(g, "admin_actor", None) or {}
    return str(act.get("username") or "raj_super")


def _create_pair_device_record(label, actor):
    wid = new_id("wrk")
    raw_token = f"rajw_{secrets.token_urlsafe(32)}"
    tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    doc = {
        "worker_id": wid,
        "label": str(label or f"Termux-{wid[-4:]}").strip(),
        "pair_token_hash": tok_hash,
        "token_hint": f"{raw_token[:10]}...{raw_token[-4:]}",
        "revoked": False,
        "status": "PAIRED",
        "current_task": "Waiting for first connection...",
        "progress": 0,
        "free_gb": None,
        "battery_pct": None,
        "active_bot": "",
        "active_yt_project": "",
        "active_proxy_mode": "",
        "last_ping_ts": 0,
        "last_ping_at": "",
        "paired_by": actor,
        "created_at": now_ist_str(),
        "updated_at": now_ist_str(),
    }
    raj_db.core_db.worker_devices.insert_one(doc)
    return wid, raw_token, clean_doc(doc)


def _load_worker_script_source():
    """Loads raj_worker.py from repo root if present (added in Phase 4 File 17)."""
    local_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "raj_worker.py")
    if os.path.exists(local_path):
        try:
            with open(local_path, "r", encoding="utf-8") as f:
                return f.read()
        except Exception:
            pass
    return (
        "# Raj Project Termux Worker placeholder.\n"
        "# Phase 4 File 17/22 (raj_worker.py) ko raj-core-backend repo ke root mein\n"
        "# add karein, phir Admin Panel se dobara ZIP download karein.\n"
        "print('Please place Phase 4 raj_worker.py in raj-core-backend repo root and re-download kit.')\n"
    )


# =========================================================================
# 1. ADMIN FLEET VIEW, DEVICE PAIRING, REVOCATION & REMOTE CONTROL
# =========================================================================
@bp_termux_kit.route("/api/v1/admin/termux/fleet", methods=["GET"])
@require_admin("termux_fleet", "VIEW")
def get_termux_fleet():
    raj_db.ensure_connected()
    now_ts = int(time.time())
    devices = []
    for d in raj_db.core_db.worker_devices.find({}).sort("created_at", DESCENDING):
        c = clean_doc(d)
        c.pop("pair_token_hash", None)
        sec_ago = now_ts - int(c.get("last_ping_ts") or 0)
        c["seconds_ago"] = sec_ago if c.get("last_ping_ts") else None
        c["online"] = bool(not c.get("revoked") and c.get("last_ping_ts") and sec_ago <= 120)
        devices.append(c)

    settings = raj_db.get_system_settings()
    proxies = clean_doc(list(raj_db.core_db.proxies.find({"enabled": {"$ne": False}}).sort("priority", ASCENDING)))
    return api_ok({
        "devices": devices,
        "termux_global": settings.get("termux_global") or {},
        "size_guard": settings.get("size_guard") or {},
        "available_proxies": proxies,
        "worker_script_bundled": os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "raj_worker.py")),
    })


@bp_termux_kit.route("/api/v1/admin/termux/pair", methods=["POST"])
@require_admin("termux_fleet", "CREATE")
def pair_new_termux_device():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    label = str(data.get("label") or "My Android Termux").strip()
    wid, raw_tok, doc = _create_pair_device_record(label, _actor_name())
    doc.pop("pair_token_hash", None)

    backend_url = str(data.get("backend_url") or request.host_url).strip().rstrip("/")
    pair_json = {
        "worker_id": wid,
        "label": label,
        "backend_url": backend_url,
        "worker_token": raw_tok,
        "paired_at": now_ist_str(),
    }
    obs_engine.log_audit(_actor_name(), "termux_fleet", "PAIR_DEVICE", wid, new_val={"label": label}, ip=get_client_ip())
    return api_ok({
        "device": doc,
        "pair_json": pair_json,
    }, message="New Termux device paired! Save worker_pair.json or download the 1-Click ZIP Kit.")


@bp_termux_kit.route("/api/v1/admin/termux/revoke", methods=["POST"])
@require_admin("termux_fleet", "DELETE")
def revoke_termux_device():
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    wid = str(data.get("worker_id") or "").strip()
    if not wid:
        return api_err("worker_id required")
    if data.get("delete"):
        raj_db.core_db.worker_devices.delete_one({"worker_id": wid})
        obs_engine.log_audit(_actor_name(), "termux_fleet", "DELETE_DEVICE", wid, ip=get_client_ip())
        return api_ok(message="Worker device removed")

    revoked = bool(data.get("revoked", True))
    raj_db.core_db.worker_devices.update_one(
        {"worker_id": wid},
        {"$set": {"revoked": revoked, "status": "REVOKED" if revoked else "PAIRED", "updated_at": now_ist_str()}},
    )
    obs_engine.log_audit(_actor_name(), "termux_fleet", "REVOKE" if revoked else "UNREVOKE", wid, ip=get_client_ip())
    return api_ok(message=f"Worker device {'revoked' if revoked else 're-enabled'}")


@bp_termux_kit.route("/api/v1/admin/termux/control", methods=["POST"])
@require_admin("termux_fleet", "EDIT")
def update_termux_remote_control():
    """Remote Control for Termux: Separate YT/TG switches, 1/2/4 Proxy Mode, Segments, Fallback Chain & Guards."""
    raj_db.ensure_connected()
    data = request.get_json(silent=True) or {}
    allowed = {
        "state", "yt_worker_enabled", "tg_worker_enabled", "skip_lecture_id",
        "proxy_mode", "active_proxy_count", "selected_proxy_ids",
        "download_threads", "segment_chunk_size", "segment_timeout_sec",
        "segment_max_retries", "alt_link_fallback_chain",
        "storage_guard_enabled", "min_free_gb", "battery_guard_enabled",
        "min_battery_pct", "silent_wakelock_once",
    }
    patch = {k: v for k, v in data.items() if k in allowed}
    if not patch:
        return api_err("No valid termux control fields provided")

    ok, updated, err = raj_db.save_system_settings(
        {"termux_global": patch}, admin_actor=_actor_name(), reason="Remote Termux Control updated"
    )
    if not ok:
        return api_err(err, 409)
    obs_engine.log_audit(_actor_name(), "termux_fleet", "CONTROL_UPDATE", "termux_global", new_val=patch, ip=get_client_ip())
    return api_ok({"termux_global": updated.get("termux_global")}, message="Termux remote control updated")


# =========================================================================
# 2. 1-CLICK PORTABLE TERMUX KIT DOWNLOAD (ZIP OR INDIVIDUAL FILES)
# =========================================================================
@bp_termux_kit.route("/api/v1/admin/termux/download-kit", methods=["GET", "POST"])
@require_admin("termux_fleet", "EXPORT")
def download_portable_termux_kit():
    """
    1-Click Downloadable Kit for running Termux on ANY Android phone:
    ?file=zip (default) | raj_worker.py | requirements.txt | setup.sh | worker_pair.json
    """
    raj_db.ensure_connected()
    req_data = request.get_json(silent=True) or {}
    file_mode = str(request.args.get("file") or req_data.get("file") or "zip").strip().lower()
    label = str(request.args.get("label") or req_data.get("label") or f"Android-Termux-{int(time.time()) % 10000}").strip()
    backend_url = str(request.args.get("backend_url") or req_data.get("backend_url") or request.host_url).strip().rstrip("/")

    if file_mode == "requirements.txt":
        return Response(
            TERMUX_REQUIREMENTS_TXT,
            mimetype="text/plain",
            headers={"Content-Disposition": 'attachment; filename="requirements.txt"'},
        )
    if file_mode == "setup.sh":
        return Response(
            TERMUX_SETUP_SH,
            mimetype="text/x-shellscript",
            headers={"Content-Disposition": 'attachment; filename="setup.sh"'},
        )
    if file_mode == "raj_worker.py":
        return Response(
            _load_worker_script_source(),
            mimetype="text/x-python",
            headers={"Content-Disposition": 'attachment; filename="raj_worker.py"'},
        )

    # Fresh revocable pair credentials for this mobile device
    wid, raw_tok, _ = _create_pair_device_record(label, _actor_name())
    pair_obj = {
        "worker_id": wid,
        "label": label,
        "backend_url": backend_url,
        "worker_token": raw_tok,
        "paired_at": now_ist_str(),
    }
    pair_json_str = json.dumps(pair_obj, indent=2)

    if file_mode == "worker_pair.json":
        return Response(
            pair_json_str,
            mimetype="application/json",
            headers={"Content-Disposition": 'attachment; filename="worker_pair.json"'},
        )

    readme_txt = (
        "RAJ PROJECT — PORTABLE TERMUX WORKER KIT\n"
        "========================================\n"
        f"Paired Device ID : {wid}\n"
        f"Label            : {label}\n"
        f"Backend URL      : {backend_url}\n\n"
        "STEPS ON ANY NEW ANDROID PHONE:\n"
        "1. Termux mein is ZIP ko unzip karein:\n"
        "   unzip Raj_Termux_Kit.zip -d ~/Raj_Worker && cd ~/Raj_Worker\n"
        "2. 1-Command Auto Install chalayein:\n"
        "   bash setup.sh\n"
        "3. Apne YouTube OAuth tokens (yt_token_1.json, yt_token_2.json...) tokens/ folder mein rakhein.\n"
        "4. Worker start karein:\n"
        "   python raj_worker.py   (ya agli baar sirf: raj)\n\n"
        "SECURITY: Phone change ya kho jaane par Raj Admin Panel > Termux Fleet se\n"
        f"Worker ID '{wid}' ko 1 click mein REVOKE kar dein.\n"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("raj_worker.py", _load_worker_script_source())
        zf.writestr("requirements.txt", TERMUX_REQUIREMENTS_TXT)
        zf.writestr("setup.sh", TERMUX_SETUP_SH)
        zf.writestr("worker_pair.json", pair_json_str)
        zf.writestr("README.txt", readme_txt)

    obs_engine.log_audit(_actor_name(), "termux_fleet", "DOWNLOAD_KIT_ZIP", wid, new_val={"label": label}, ip=get_client_ip())
    return Response(
        buf.getvalue(),
        mimetype="application/zip",
        headers={"Content-Disposition": 'attachment; filename="Raj_Termux_Kit.zip"'},
    )


# =========================================================================
# 3. PAIRED TERMUX WORKER RUNTIME ENDPOINTS (TINY JSON, REVOCABLE AUTH)
# =========================================================================
@bp_termux_kit.route("/api/v1/worker/bootstrap", methods=["GET"])
@require_worker_auth
def worker_bootstrap_sync():
    """
    Called by Termux on startup (and every few minutes) to sync live config,
    enabled Cloudflare proxies, active TG bots, and direct MongoDB shard URIs
    so heavy work runs 100% directly on MongoDB (0 MB Render media load).
    """
    raj_db.ensure_connected()
    dev = g.worker_device
    settings = raj_db.get_system_settings()
    proxies = clean_doc(list(raj_db.core_db.proxies.find({"enabled": {"$ne": False}}).sort("priority", ASCENDING)))
    bots = clean_doc(list(raj_db.core_db.tg_bots.find({"active": {"$ne": False}}).sort("order", ASCENDING)))
    coachings = clean_doc(list(raj_db.core_db.coachings.find({})))

    return api_ok({
        "worker_id": dev.get("worker_id"),
        "mongo_direct": {
            "core_uri": CORE_MONGO_URI,
            "core_db": CORE_DB_NAME,
            "course_uris": COURSE_MONGO_URIS,
            "course_db": COURSE_DB_NAME,
        },
        "termux_global": settings.get("termux_global") or {},
        "telegram_core": settings.get("telegram_core") or {},
        "captions": settings.get("captions") or {},
        "inline_buttons": settings.get("inline_buttons") or {},
        "size_guard": settings.get("size_guard") or {},
        "backup_and_reports": settings.get("backup_and_reports") or {},
        "emergency": settings.get("emergency") or {},
        "proxies": proxies,
        "tg_bots": bots,
        "coachings": coachings,
    })


@bp_termux_kit.route("/api/v1/worker/heartbeat", methods=["POST"])
@require_worker_auth
def worker_heartbeat():
    raj_db.ensure_connected()
    dev = g.worker_device
    wid = dev.get("worker_id")
    data = request.get_json(silent=True) or {}

    upd = {
        "status": str(data.get("status") or "ONLINE").upper(),
        "current_task": str(data.get("current_task") or "")[:180],
        "progress": max(0, min(100, int(data.get("progress", 0)))),
        "free_gb": data.get("free_gb"),
        "battery_pct": data.get("battery_pct"),
        "active_bot": str(data.get("active_bot") or "")[:60],
        "active_yt_project": str(data.get("active_yt_project") or "")[:80],
        "active_proxy_mode": str(data.get("active_proxy_mode") or "")[:60],
        "last_ping_at": now_ist_str(),
        "last_ping_ts": int(time.time()),
        "updated_at": now_ist_str(),
    }
    if wid and wid != "master_debug_worker":
        raj_db.core_db.worker_devices.update_one({"worker_id": wid}, {"$set": upd})

    settings = raj_db.get_system_settings()
    return api_ok({
        "termux_global": settings.get("termux_global") or {},
        "emergency": settings.get("emergency") or {},
    })
