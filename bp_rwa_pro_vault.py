# =========================================================================
# RAJ PROJECT — RWA SKY PRO VAULT & MONETIZATION ENGINE | bp_rwa_pro_vault.py
# Modular Blueprint (Zero Touch to Legacy Routes):
#  1. E2E AES-256-CBC Request Decrypt + Response Encrypt (Matches bp_rwa_sky)
#  2. Multi-Google Drive Storage Pool (OAuth2 + Service Account, Auto-Switch)
#  3. 3D Smart Revision Vault (Auto-Create Course->Subject->Topic->Class PDF)
#  4. Manual Series + JSON & Image Test Studio + Auto-Delete Drive Sync
#  5. Live Online Users Radar + Complete Per-User Activity Timeline + Scorecard Sync
#  6. 24h Link Shortener (AroLinks + Multi-Provider) + Strict Device ID Lock + Anti-Bypass
# =========================================================================

import base64
import html as _html
import json
import random
import re
import string
import time
import uuid
from datetime import datetime
from urllib.parse import quote

import requests
from flask import Blueprint, Response, jsonify, request
from pymongo import DESCENDING

from bp_rwa_sky import (
    IST,
    _admin_guard,
    _clean,
    _get_dbs,
    _now_str,
    _now_ts,
    _sky_aes_decrypt_envelope,
    _sky_aes_encrypt_obj,
    _today_str,
)

bp_rwa_pro_vault = Blueprint("bp_rwa_pro_vault", __name__)

_DRIVE_TOKEN_CACHE = {}
_DRIVE_FOLDER_CACHE = {}


@bp_rwa_pro_vault.before_request
def _pro_decrypt_incoming_request():
    """Decrypts E2E AES-256-CBC envelopes sent by Student Portal's skyApi()."""
    if request.method in ("POST", "PUT", "PATCH"):
        try:
            raw = request.get_json(silent=True)
            if isinstance(raw, dict) and isinstance(raw.get("enc"), str):
                dec = _sky_aes_decrypt_envelope(raw)
                if isinstance(dec, dict) and "enc" not in dec:
                    if isinstance(getattr(request, "_cached_json", None), dict):
                        request._cached_json[False] = dec
                        request._cached_json[True] = dec
                    else:
                        request._cached_json = (dec, dec)
        except Exception:
            pass


@bp_rwa_pro_vault.after_request
def _pro_no_cache(resp):
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    try:
        want_enc = (
            request.args.get("_e") == "1"
            or request.headers.get("X-RWA-Enc") == "1"
        )
        if want_enc and not resp.direct_passthrough and resp.mimetype == "application/json":
            raw_body = resp.get_data(as_text=True)
            if raw_body:
                parsed = json.loads(raw_body)
                if isinstance(parsed, dict) and "enc" not in parsed:
                    enc_env = _sky_aes_encrypt_obj(parsed)
                    resp.set_data(json.dumps(enc_env, separators=(",", ":")))
                    resp.headers["X-RWA-Encrypted"] = "1"
    except Exception:
        pass
    return resp


def _b64url(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _safe_str(val, max_len=240):
    return str(val or "").strip()[:max_len]


def _norm_key(val):
    return re.sub(r"\s+", " ", str(val or "").strip()).lower()


def _is_valid_ext_id(val):
    s = str(val or "").strip()
    if not s:
        return False
    if s.lower() in ("undefined", "null", "none", "nan", "-1", "0"):
        return False
    if re.fullmatch(r"1[6789]\d{11}", s):
        return False
    return True


def _infer_topic_from_lecture_title(title_str):
    """Fallback topic extractor when a course has no explicit topic_name (strips trailing Class/Lec/Part #)."""
    s = str(title_str or "").strip()
    if not s:
        return ""
    cleaned = re.sub(
        r"\s*(?:[\-|\(\[,:]+\s*)?(?:class|lec(?:ture)?|part|day|episode|ep|session|video|vid|ch(?:apter)?|#)\s*[\-.:#]?\s*\d+\s*[\)\]]*\s*$",
        "",
        s,
        flags=re.I,
    ).strip(" -|,:;()[]")
    return cleaned if len(cleaned) >= 2 else s


def _find_doc_by_norm_title(col, base_q, title_str, extra_fields=()):
    target = _norm_key(title_str)
    if not target:
        return None
    fields = ("title",) + tuple(extra_fields)
    for d in col.find(base_q):
        for f in fields:
            if _norm_key(d.get(f)) == target:
                return d
    return None


def _auto_merge_duplicate_auto_classes(core_db, slug, uid):
    """Merges old auto-created per-class folders into ONE Topic folder/PDF per topic inside each subject."""
    try:
        cls_docs = list(core_db.sky_rev_classes.find(
            {"coaching_slug": slug, "user_id": uid}
        ).sort("created_ts", 1))
        groups = {}
        for c in cls_docs:
            # Only auto-created folders (leave manually created user folders untouched)
            is_auto = bool(
                str(c.get("source_lecture_id") or "").strip()
                or str(c.get("source_topic_id") or "").strip()
                or c.get("is_topic_folder")
            )
            if not is_auto:
                continue
            sub_id = str(c.get("subject_id") or "").strip()
            if not sub_id:
                continue
            raw_tname = str(c.get("topic_name") or "").strip()
            inferred = raw_tname or _infer_topic_from_lecture_title(c.get("title") or "")
            tkey = _norm_key(inferred)
            if not tkey:
                continue
            groups.setdefault((sub_id, tkey), []).append((c, inferred))

        for (sub_id, _tkey), entries in groups.items():
            primary, target_title = entries[0]
            # Prefer an explicit non-empty topic_name if any doc in the group has one
            for d, inf in entries:
                if str(d.get("topic_name") or "").strip():
                    target_title = str(d.get("topic_name")).strip()
                    break

            prim_cid = primary["class_id"]
            # Ensure primary folder carries clean Topic title & metadata
            prim_old_title = str(primary.get("title") or "").strip()
            if target_title and (_norm_key(prim_old_title) != _norm_key(target_title) or not primary.get("is_topic_folder")):
                if prim_old_title and _norm_key(prim_old_title) != _norm_key(target_title):
                    core_db.sky_rev_pages.update_many(
                        {"coaching_slug": slug, "user_id": uid, "class_id": prim_cid, "source_lecture_title": {"$in": [None, ""]}},
                        {"$set": {"source_lecture_title": prim_old_title}},
                    )
                core_db.sky_rev_classes.update_one(
                    {"_id": primary["_id"]},
                    {"$set": {"title": target_title, "topic_name": target_title, "is_topic_folder": True}},
                )

            if len(entries) < 2:
                continue

            dup_cids = []
            for d, _ in entries[1:]:
                dcid = d.get("class_id")
                if not dcid or dcid == prim_cid:
                    continue
                dup_cids.append(dcid)
                old_cls_title = str(d.get("title") or "").strip()
                if old_cls_title and _norm_key(old_cls_title) != _norm_key(target_title):
                    core_db.sky_rev_pages.update_many(
                        {"coaching_slug": slug, "user_id": uid, "class_id": dcid, "source_lecture_title": {"$in": [None, ""]}},
                        {"$set": {"source_lecture_title": old_cls_title}},
                    )

            if not dup_cids:
                continue

            core_db.sky_rev_pages.update_many(
                {"coaching_slug": slug, "user_id": uid, "class_id": {"$in": dup_cids}},
                {"$set": {"class_id": prim_cid, "subject_id": primary["subject_id"], "series_id": primary["series_id"], "source_topic_name": target_title}},
            )
            core_db.sky_rev_tests.update_many(
                {"coaching_slug": slug, "user_id": uid, "class_id": {"$in": dup_cids}},
                {"$set": {"class_id": prim_cid, "subject_id": primary["subject_id"], "series_id": primary["series_id"]}},
            )
            core_db.sky_rev_classes.delete_many(
                {"coaching_slug": slug, "user_id": uid, "class_id": {"$in": dup_cids}}
            )

            merged_pages = list(core_db.sky_rev_pages.find(
                {"coaching_slug": slug, "user_id": uid, "class_id": prim_cid},
                {"_id": 1},
            ).sort([("created_ts", 1), ("order_idx", 1)]))
            for idx, pg in enumerate(merged_pages, 1):
                core_db.sky_rev_pages.update_one({"_id": pg["_id"]}, {"$set": {"order_idx": idx}})
    except Exception:
        pass


def _get_drive_config(core_db, slug):
    doc = core_db.sky_drive_pool_cfg.find_one({"coaching_slug": slug}) or {}
    return {
        "coaching_slug": slug,
        "accounts": doc.get("accounts") or [],
        "guards": {
            "max_user_mb": float((doc.get("guards") or {}).get("max_user_mb", 100)),
            "daily_upload_limit": int((doc.get("guards") or {}).get("daily_upload_limit", 60)),
            "max_image_kb": int((doc.get("guards") or {}).get("max_image_kb", 900)),
            "auto_switch_gb": float((doc.get("guards") or {}).get("auto_switch_gb", 13.8)),
        },
        "updated_at": doc.get("updated_at") or "",
    }


def _get_shortener_config(core_db, slug):
    doc = core_db.sky_shortener_cfg.find_one({"coaching_slug": slug}) or {}
    return {
        "coaching_slug": slug,
        "enabled": bool(doc.get("enabled", False)),
        "pass_mode": str(doc.get("pass_mode") or "per_item").lower(),  # global | per_item
        "validity_hours": max(1, int(doc.get("validity_hours") or 24)),
        "min_bypass_sec": max(5, int(doc.get("min_bypass_sec") or 18)),
        "demo_free_count": max(0, int(doc.get("demo_free_count") or 1)),
        "strict_device_lock": bool(doc.get("strict_device_lock", True)),
        "guide_video_url": str(doc.get("guide_video_url") or "").strip(),
        "providers": doc.get("providers") or [],
        "updated_at": doc.get("updated_at") or "",
    }


# =========================================================================
# 1. GOOGLE DRIVE API v3 ENGINE (OAUTH2 + SERVICE ACCOUNT — PURE REQUESTS)
# =========================================================================
def _get_drive_access_token(acc):
    aid = str(acc.get("id") or "")
    cached = _DRIVE_TOKEN_CACHE.get(aid)
    if cached and cached["exp"] > time.time() + 90:
        return cached["token"], None

    auth_type = str(acc.get("auth_type") or "oauth").lower()

    if auth_type == "oauth":
        cid = str(acc.get("client_id") or "").strip()
        csec = str(acc.get("client_secret") or "").strip()
        rtok = str(acc.get("refresh_token") or "").strip()
        if not (cid and csec and rtok):
            return None, "OAuth client_id, client_secret aur refresh_token required hain"
        try:
            r = requests.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": cid,
                    "client_secret": csec,
                    "refresh_token": rtok,
                    "grant_type": "refresh_token",
                },
                timeout=12,
            )
            j = r.json() if r.content else {}
            tok = j.get("access_token")
            if r.ok and tok:
                _DRIVE_TOKEN_CACHE[aid] = {"token": tok, "exp": time.time() + int(j.get("expires_in", 3500))}
                return tok, None
            return None, j.get("error_description") or j.get("error") or f"OAuth HTTP {r.status_code}"
        except Exception as e:
            return None, str(e)

    # Service Account RS256 JWT Exchange
    sa_email = str(acc.get("client_email") or "").strip()
    priv_pem = str(acc.get("private_key") or "").replace("\\n", "\n").strip()
    if not (sa_email and priv_pem):
        return None, "Service Account JSON mein client_email aur private_key missing hain"
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        now = int(time.time())
        hdr = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        clm = _b64url(json.dumps({
            "iss": sa_email,
            "scope": "https://www.googleapis.com/auth/drive",
            "aud": "https://oauth2.googleapis.com/token",
            "iat": now,
            "exp": now + 3500,
        }, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{hdr}.{clm}".encode("ascii")
        pkey = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
        sig = pkey.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        assertion = f"{hdr}.{clm}.{_b64url(sig)}"

        r = requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
            timeout=12,
        )
        j = r.json() if r.content else {}
        tok = j.get("access_token")
        if r.ok and tok:
            _DRIVE_TOKEN_CACHE[aid] = {"token": tok, "exp": time.time() + int(j.get("expires_in", 3500))}
            return tok, None
        return None, j.get("error_description") or j.get("error") or f"SA HTTP {r.status_code}"
    except Exception as e:
        return None, str(e)


def _drive_get_quota(acc):
    tok, err = _get_drive_access_token(acc)
    if not tok:
        return None, err
    try:
        r = requests.get(
            "https://www.googleapis.com/drive/v3/about?fields=storageQuota,user",
            headers={"Authorization": f"Bearer {tok}"},
            timeout=10,
        )
        if not r.ok:
            return None, f"Drive Quota HTTP {r.status_code}"
        j = r.json()
        sq = j.get("storageQuota") or {}
        used_b = int(sq.get("usage") or 0)
        limit_b = int(sq.get("limit") or (15 * 1024 ** 3))
        return {
            "email": (j.get("user") or {}).get("emailAddress") or acc.get("client_email") or acc.get("label", ""),
            "used_gb": round(used_b / (1024 ** 3), 2),
            "limit_gb": round(limit_b / (1024 ** 3), 2),
            "free_gb": round(max(0, limit_b - used_b) / (1024 ** 3), 2),
        }, None
    except Exception as e:
        return None, str(e)


def _drive_ensure_folder(tok, drive_id, name, parent_id=""):
    safe_name = re.sub(r"['\"\\]", "", str(name or "Folder")).strip()[:80] or "Folder"
    ck = f"{drive_id}:{parent_id}:{safe_name}"
    if ck in _DRIVE_FOLDER_CACHE:
        return _DRIVE_FOLDER_CACHE[ck]

    q = f"mimeType='application/vnd.google-apps.folder' and name='{safe_name}' and trashed=false"
    if parent_id:
        q += f" and '{parent_id}' in parents"
    headers = {"Authorization": f"Bearer {tok}"}
    try:
        r = requests.get(
            "https://www.googleapis.com/drive/v3/files",
            params={"q": q, "fields": "files(id,name)", "pageSize": 1, "supportsAllDrives": "true", "includeItemsFromAllDrives": "true"},
            headers=headers,
            timeout=10,
        )
        if r.ok:
            files = (r.json() or {}).get("files") or []
            if files:
                _DRIVE_FOLDER_CACHE[ck] = files[0]["id"]
                return files[0]["id"]
        meta = {"name": safe_name, "mimeType": "application/vnd.google-apps.folder"}
        if parent_id:
            meta["parents"] = [parent_id]
        cr = requests.post(
            "https://www.googleapis.com/drive/v3/files?supportsAllDrives=true&fields=id",
            headers={**headers, "Content-Type": "application/json"},
            json=meta,
            timeout=10,
        )
        if cr.ok:
            fid = (cr.json() or {}).get("id")
            if fid:
                _DRIVE_FOLDER_CACHE[ck] = fid
                return fid
    except Exception:
        pass
    return parent_id


def _drive_upload_bytes(core_db, slug, folder_parts, filename, img_bytes, mime_type="image/jpeg"):
    cfg = _get_drive_config(core_db, slug)
    accounts = [a for a in cfg["accounts"] if a.get("enabled", True)]
    if not accounts:
        return None, "Admin Panel mein abhi koi Google Drive account connect nahi hai."

    auto_switch_gb = float(cfg["guards"].get("auto_switch_gb", 13.8))
    accounts.sort(key=lambda a: (int(a.get("priority", 10)), float(a.get("used_gb", 0))))

    last_err = "Drive upload failed"
    for acc in accounts:
        if float(acc.get("used_gb", 0)) >= auto_switch_gb and len(accounts) > 1:
            continue
        tok, err = _get_drive_access_token(acc)
        if not tok:
            last_err = err or "Auth error"
            continue

        parent_id = str(acc.get("root_folder_id") or "").strip()
        for part in folder_parts:
            if part:
                parent_id = _drive_ensure_folder(tok, acc["id"], part, parent_id)

        boundary = f"rwa_bnd_{uuid.uuid4().hex[:12]}"
        meta = {"name": filename}
        if parent_id:
            meta["parents"] = [parent_id]

        body = (
            f"--{boundary}\r\n"
            f"Content-Type: application/json; charset=UTF-8\r\n\r\n"
            f"{json.dumps(meta)}\r\n"
            f"--{boundary}\r\n"
            f"Content-Type: {mime_type}\r\n\r\n"
        ).encode("utf-8") + img_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

        try:
            up = requests.post(
                "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&supportsAllDrives=true&fields=id,size",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Content-Type": f"multipart/related; boundary={boundary}",
                },
                data=body,
                timeout=22,
            )
            if not up.ok:
                last_err = f"Drive Upload HTTP {up.status_code}: {up.text[:120]}"
                continue
            fid = (up.json() or {}).get("id")
            if not fid:
                last_err = "Drive file ID missing"
                continue

            # Public read permission for fast lh3 CDN rendering
            requests.post(
                f"https://www.googleapis.com/drive/v3/files/{fid}/permissions?supportsAllDrives=true",
                headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                json={"role": "reader", "type": "anyone"},
                timeout=10,
            )
            return {
                "drive_id": acc["id"],
                "file_id": fid,
                "url": f"https://lh3.googleusercontent.com/d/{fid}=w1200",
                "size_bytes": len(img_bytes),
            }, None
        except Exception as e:
            last_err = str(e)
            continue

    return None, last_err


def _drive_delete_file(core_db, slug, drive_id, file_id):
    if not file_id:
        return
    try:
        cfg = _get_drive_config(core_db, slug)
        acc = next((a for a in cfg["accounts"] if str(a.get("id")) == str(drive_id)), None)
        if not acc:
            return
        tok, _ = _get_drive_access_token(acc)
        if not tok:
            return
        requests.delete(
            f"https://www.googleapis.com/drive/v3/files/{file_id}?supportsAllDrives=true",
            headers={"Authorization": f"Bearer {tok}"},
            timeout=10,
        )
    except Exception:
        pass


def _decode_data_url_image(b64_str, max_kb=900):
    s = str(b64_str or "").strip()
    if not s:
        return None, None, "Image data missing"
    mime = "image/jpeg"
    if s.startswith("data:"):
        m = re.match(r"^data:([^;]+);base64,(.*)$", s, re.S)
        if not m:
            return None, None, "Invalid image data URL"
        mime, s = m.group(1).strip().lower(), m.group(2).strip()
    if mime not in ("image/jpeg", "image/jpg", "image/png", "image/webp"):
        mime = "image/jpeg"
    try:
        raw = base64.b64decode(s)
    except Exception:
        return None, None, "Corrupt base64 image"
    eff_max_kb = max(900, int(max_kb or 900))
    if len(raw) > eff_max_kb * 1024:
        return None, None, f"Image size {round(len(raw)/1024)}KB exceeds max {eff_max_kb}KB limit"
    ext = "png" if "png" in mime else ("webp" if "webp" in mime else "jpg")
    return raw, (mime, ext), None


def _check_user_drive_quota(core_db, slug, uid, incoming_bytes):
    cfg = _get_drive_config(core_db, slug)
    guards = cfg["guards"]
    today = _today_str()
    day_start = int(datetime.strptime(today, "%Y-%m-%d").replace(tzinfo=IST).timestamp())
    today_cnt = core_db.sky_rev_pages.count_documents({"coaching_slug": slug, "user_id": uid, "created_ts": {"$gte": day_start}})
    if today_cnt >= guards["daily_upload_limit"]:
        return False, f"Daily upload limit ({guards['daily_upload_limit']} images/day) poori ho gayi hai."

    agg = list(core_db.sky_rev_pages.aggregate([
        {"$match": {"coaching_slug": slug, "user_id": uid}},
        {"$group": {"_id": None, "tot": {"$sum": "$size_bytes"}}},
    ]))
    used_b = int(agg[0]["tot"]) if agg else 0
    max_b = int(guards["max_user_mb"] * 1024 * 1024)
    if (used_b + incoming_bytes) > max_b:
        return False, f"Aapki personal storage limit ({guards['max_user_mb']} MB) full ho gayi hai. Purane screenshots delete karein."
    return True, None


def _record_activity(core_db, slug, uid, event_type, title="", detail="", user_name="", phone="", device_id="", meta=None):
    if not uid:
        return
    try:
        core_db.sky_activity_logs.insert_one({
            "log_id": f"act_{uuid.uuid4().hex[:8]}",
            "coaching_slug": slug,
            "user_id": str(uid),
            "user_name": str(user_name or "Student")[:80],
            "phone": str(phone or "")[:30],
            "device_id": str(device_id or "")[:80],
            "event_type": str(event_type or "action")[:40],
            "title": str(title or "")[:180],
            "detail": str(detail or "")[:400],
            "meta": meta or {},
            "created_ts": _now_ts(),
            "created_at": _now_str(),
        })
        if random.randint(1, 25) == 1:
            cutoff = _now_ts() - (30 * 86400)
            core_db.sky_activity_logs.delete_many({"coaching_slug": slug, "created_ts": {"$lt": cutoff}})
    except Exception:
        pass


# =========================================================================
# 2. ADMIN GOOGLE DRIVE MULTI-POOL APIs
# =========================================================================
@bp_rwa_pro_vault.route("/api/v1/admin/sky/<slug>/drive-pool", methods=["GET", "POST", "DELETE"])
def admin_drive_pool(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    cfg = _get_drive_config(core_db, slug)

    if request.method == "GET":
        safe_accs = []
        for a in cfg["accounts"]:
            safe_accs.append({
                "id": a.get("id"),
                "label": a.get("label") or "Drive Account",
                "auth_type": a.get("auth_type") or "oauth",
                "email": a.get("email") or a.get("client_email") or "",
                "root_folder_id": a.get("root_folder_id") or "",
                "priority": int(a.get("priority", 10)),
                "enabled": bool(a.get("enabled", True)),
                "used_gb": float(a.get("used_gb", 0)),
                "limit_gb": float(a.get("limit_gb", 15)),
                "free_gb": float(a.get("free_gb", 15)),
                "added_at": a.get("added_at") or "",
            })
        return jsonify({"ok": True, "accounts": safe_accs, "guards": cfg["guards"]})

    if request.method == "DELETE":
        did = (request.args.get("id") or "").strip()
        new_accs = [a for a in cfg["accounts"] if str(a.get("id")) != did]
        core_db.sky_drive_pool_cfg.update_one(
            {"coaching_slug": slug},
            {"$set": {"accounts": new_accs, "updated_at": _now_str()}},
            upsert=True,
        )
        _DRIVE_TOKEN_CACHE.pop(did, None)
        return jsonify({"ok": True})

    body = request.get_json(silent=True) or {}
    if body.get("action") == "save_guards":
        guards = {
            "max_user_mb": max(10.0, float(body.get("max_user_mb") or 100)),
            "daily_upload_limit": max(5, int(body.get("daily_upload_limit") or 60)),
            "max_image_kb": max(100, int(body.get("max_image_kb") or 900)),
            "auto_switch_gb": max(1.0, float(body.get("auto_switch_gb") or 13.8)),
        }
        core_db.sky_drive_pool_cfg.update_one(
            {"coaching_slug": slug},
            {"$set": {"coaching_slug": slug, "guards": guards, "updated_at": _now_str()}},
            upsert=True,
        )
        return jsonify({"ok": True, "guards": guards})

    if body.get("action") == "toggle":
        did = str(body.get("id") or "").strip()
        accs = cfg["accounts"]
        for a in accs:
            if str(a.get("id")) == did:
                a["enabled"] = not bool(a.get("enabled", True))
        core_db.sky_drive_pool_cfg.update_one(
            {"coaching_slug": slug},
            {"$set": {"accounts": accs, "updated_at": _now_str()}},
            upsert=True,
        )
        return jsonify({"ok": True})

    raw_json = body.get("json_text")
    parsed_j = {}
    if isinstance(raw_json, str) and raw_json.strip():
        try:
            parsed_j = json.loads(raw_json.strip())
            if isinstance(parsed_j.get("installed"), dict):
                parsed_j = {**parsed_j["installed"], **parsed_j}
            elif isinstance(parsed_j.get("web"), dict):
                parsed_j = {**parsed_j["web"], **parsed_j}
        except Exception:
            return jsonify({"ok": False, "message": "Invalid JSON format — sahi Google API JSON paste karein."}), 400
    elif isinstance(raw_json, dict):
        parsed_j = raw_json

    auth_type = str(body.get("auth_type") or ("service_account" if parsed_j.get("type") == "service_account" else "oauth")).lower()
    entry = {
        "id": f"drv_{uuid.uuid4().hex[:6]}",
        "label": _safe_str(body.get("label") or f"Google Drive #{len(cfg['accounts']) + 1}", 60),
        "auth_type": auth_type,
        "client_id": str(body.get("client_id") or parsed_j.get("client_id") or "").strip(),
        "client_secret": str(body.get("client_secret") or parsed_j.get("client_secret") or "").strip(),
        "refresh_token": str(body.get("refresh_token") or parsed_j.get("refresh_token") or "").strip(),
        "client_email": str(body.get("client_email") or parsed_j.get("client_email") or "").strip(),
        "private_key": str(body.get("private_key") or parsed_j.get("private_key") or "").strip(),
        "root_folder_id": str(body.get("root_folder_id") or "").strip(),
        "priority": int(body.get("priority") or (len(cfg["accounts"]) + 1)),
        "enabled": True,
        "used_gb": 0.0,
        "limit_gb": 15.0,
        "free_gb": 15.0,
        "email": "",
        "added_at": _now_str(),
    }

    quota, qerr = _drive_get_quota(entry)
    if quota:
        entry.update(quota)
    else:
        return jsonify({"ok": False, "message": f"Drive Auth Failed: {qerr}"}), 400

    accs = list(cfg["accounts"])
    accs.append(entry)
    core_db.sky_drive_pool_cfg.update_one(
        {"coaching_slug": slug},
        {"$set": {"coaching_slug": slug, "accounts": accs, "guards": cfg["guards"], "updated_at": _now_str()}},
        upsert=True,
    )
    return jsonify({"ok": True, "account": {"id": entry["id"], "label": entry["label"], "email": entry["email"], "used_gb": entry["used_gb"], "free_gb": entry["free_gb"]}})


@bp_rwa_pro_vault.route("/api/v1/admin/sky/<slug>/drive-pool/test", methods=["POST"])
def admin_test_drive_pool(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    tiny_png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=")
    up, err = _drive_upload_bytes(core_db, slug, ["RWA_User_Vault", "_admin_test"], f"test_{_now_ts()}.png", tiny_png, "image/png")
    if not up:
        return jsonify({"ok": False, "message": f"❌ Test Upload Failed: {err}"}), 400
    _drive_delete_file(core_db, slug, up["drive_id"], up["file_id"])

    cfg = _get_drive_config(core_db, slug)
    for a in cfg["accounts"]:
        q, _ = _drive_get_quota(a)
        if q:
            a.update(q)
    core_db.sky_drive_pool_cfg.update_one({"coaching_slug": slug}, {"$set": {"accounts": cfg["accounts"], "updated_at": _now_str()}})
    return jsonify({"ok": True, "message": f"✅ Drive Upload & Public View Verified! (Drive: {up['drive_id']})", "test_url": up["url"]})


# =========================================================================
# 3. 3D SMART REVISION VAULT (AUTO-CREATE + SCREENSHOT PDF + MANUAL TESTS)
# =========================================================================
@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/vault/tree", methods=["GET", "POST", "DELETE"])
def sky_vault_tree(slug):
    core_db, _ = _get_dbs()

    if request.method == "GET":
        uid = (request.args.get("user_id") or "").strip()
        if not uid:
            return jsonify({"ok": False, "message": "user_id required"}), 400

        _auto_merge_duplicate_auto_classes(core_db, slug, uid)

        series_docs = [_clean(d) for d in core_db.sky_rev_series.find({"coaching_slug": slug, "user_id": uid}).sort("updated_ts", DESCENDING)]
        sub_docs = [_clean(d) for d in core_db.sky_rev_subjects.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", 1)]
        cls_docs = [_clean(d) for d in core_db.sky_rev_classes.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", 1)]

        page_stats = {}
        total_bytes = 0
        for p in core_db.sky_rev_pages.find({"coaching_slug": slug, "user_id": uid}, {"class_id": 1, "status": 1, "size_bytes": 1}):
            cid = str(p.get("class_id") or "")
            total_bytes += int(p.get("size_bytes") or 0)
            st = page_stats.setdefault(cid, {"total": 0, "complete": 0, "revision": 0, "rev2": 0, "not_complete": 0})
            st["total"] += 1
            k = str(p.get("status") or "not_complete")
            st[k] = st.get(k, 0) + 1

        test_counts = {}
        for t in core_db.sky_rev_tests.find({"coaching_slug": slug, "user_id": uid}, {"class_id": 1}):
            cid = str(t.get("class_id") or "")
            test_counts[cid] = test_counts.get(cid, 0) + 1

        cls_by_sub = {}
        for c in cls_docs:
            cid = c["class_id"]
            c["page_stats"] = page_stats.get(cid, {"total": 0, "complete": 0, "revision": 0, "rev2": 0, "not_complete": 0})
            c["tests_count"] = test_counts.get(cid, 0)
            cls_by_sub.setdefault(c["subject_id"], []).append(c)

        sub_by_ser = {}
        for s in sub_docs:
            s["classes"] = cls_by_sub.get(s["subject_id"], [])
            sub_by_ser.setdefault(s["series_id"], []).append(s)

        for ser in series_docs:
            ser["subjects"] = sub_by_ser.get(ser["series_id"], [])

        drv_cfg = _get_drive_config(core_db, slug)
        return jsonify({
            "ok": True,
            "series": series_docs,
            "storage": {
                "used_mb": round(total_bytes / (1024 * 1024), 2),
                "max_mb": drv_cfg["guards"]["max_user_mb"],
                "drive_ready": any(a.get("enabled", True) for a in drv_cfg["accounts"]),
            },
        })

    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        uid = _safe_str(body.get("user_id"), 60)
        level = _safe_str(body.get("level"), 20).lower()
        title = _safe_str(body.get("title"), 140)
        if not uid or not title:
            return jsonify({"ok": False, "message": "user_id & title required"}), 400

        now_t, now_s = _now_ts(), _now_str()
        if level == "series":
            doc = {
                "series_id": f"rser_{uuid.uuid4().hex[:8]}",
                "coaching_slug": slug, "user_id": uid, "title": title,
                "is_auto": False, "source_course_id": "",
                "created_ts": now_t, "updated_ts": now_t, "created_at": now_s,
            }
            core_db.sky_rev_series.insert_one(doc)
            return jsonify({"ok": True, "item": _clean(doc)})

        if level == "subject":
            sid = _safe_str(body.get("series_id"), 60)
            if not sid:
                return jsonify({"ok": False, "message": "series_id required"}), 400
            doc = {
                "subject_id": f"rsub_{uuid.uuid4().hex[:8]}",
                "series_id": sid, "coaching_slug": slug, "user_id": uid, "title": title,
                "source_subject_id": "", "created_ts": now_t, "created_at": now_s,
            }
            core_db.sky_rev_subjects.insert_one(doc)
            core_db.sky_rev_series.update_one({"series_id": sid, "user_id": uid}, {"$set": {"updated_ts": now_t}})
            return jsonify({"ok": True, "item": _clean(doc)})

        if level == "class":
            sid = _safe_str(body.get("series_id"), 60)
            sub_id = _safe_str(body.get("subject_id"), 60)
            if not sid or not sub_id:
                return jsonify({"ok": False, "message": "series_id & subject_id required"}), 400
            doc = {
                "class_id": f"rcls_{uuid.uuid4().hex[:8]}",
                "subject_id": sub_id, "series_id": sid, "coaching_slug": slug, "user_id": uid,
                "title": title, "topic_name": _safe_str(body.get("topic_name"), 120),
                "source_topic_id": "", "source_lecture_id": "",
                "created_ts": now_t, "created_at": now_s,
            }
            core_db.sky_rev_classes.insert_one(doc)
            core_db.sky_rev_series.update_one({"series_id": sid, "user_id": uid}, {"$set": {"updated_ts": now_t}})
            return jsonify({"ok": True, "item": _clean(doc)})

        return jsonify({"ok": False, "message": "Invalid level"}), 400

    uid = (request.args.get("user_id") or "").strip()
    level = (request.args.get("level") or "").strip().lower()
    item_id = (request.args.get("id") or "").strip()
    if not (uid and level and item_id):
        return jsonify({"ok": False, "message": "user_id, level, id required"}), 400

    page_q = {"coaching_slug": slug, "user_id": uid}
    if level == "series":
        page_q["series_id"] = item_id
    elif level == "subject":
        page_q["subject_id"] = item_id
    elif level == "class":
        page_q["class_id"] = item_id
    else:
        return jsonify({"ok": False, "message": "Invalid level"}), 400

    for p in core_db.sky_rev_pages.find(page_q, {"drive_id": 1, "drive_file_id": 1}):
        _drive_delete_file(core_db, slug, p.get("drive_id"), p.get("drive_file_id"))
    core_db.sky_rev_pages.delete_many(page_q)
    core_db.sky_rev_tests.delete_many(page_q)

    if level == "series":
        core_db.sky_rev_classes.delete_many(page_q)
        core_db.sky_rev_subjects.delete_many(page_q)
        core_db.sky_rev_series.delete_one({"coaching_slug": slug, "user_id": uid, "series_id": item_id})
    elif level == "subject":
        core_db.sky_rev_classes.delete_many(page_q)
        core_db.sky_rev_subjects.delete_one({"coaching_slug": slug, "user_id": uid, "subject_id": item_id})
    elif level == "class":
        core_db.sky_rev_classes.delete_one({"coaching_slug": slug, "user_id": uid, "class_id": item_id})

    return jsonify({"ok": True})


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/vault/screenshot", methods=["POST"])
def sky_vault_save_screenshot(slug):
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    uid = _safe_str(body.get("user_id"), 60)
    if not uid:
        return jsonify({"ok": False, "message": "Login required"}), 400

    drv_cfg = _get_drive_config(core_db, slug)
    img_bytes, mime_ext, dec_err = _decode_data_url_image(body.get("image_b64"), max_kb=drv_cfg["guards"]["max_image_kb"])
    if dec_err:
        return jsonify({"ok": False, "message": dec_err}), 400

    ok_q, q_err = _check_user_drive_quota(core_db, slug, uid, len(img_bytes))
    if not ok_q:
        return jsonify({"ok": False, "message": q_err}), 400

    now_t, now_s = _now_ts(), _now_str()
    class_id = _safe_str(body.get("class_id"), 60)
    series_id = _safe_str(body.get("series_id"), 60)
    subject_id = _safe_str(body.get("subject_id"), 60)
    ser_title = _safe_str(body.get("course_name") or "My Revision Series", 140)
    sub_title = _safe_str(body.get("subject_name") or "General Subject", 120)
    lec_title = _safe_str(body.get("lecture_title") or body.get("class_title") or "Saved Class", 140)
    raw_top_title = _safe_str(body.get("topic_name") or "", 140)
    # Topic-wise grouping: 1 Topic = 1 Folder/PDF across all classes of that topic
    folder_title = raw_top_title or _infer_topic_from_lecture_title(lec_title) or lec_title

    if not class_id:
        src_cid = _safe_str(body.get("course_id") or f"cname:{_norm_key(ser_title)}", 80)
        src_sid = _safe_str(body.get("source_subject_id") or f"sname:{_norm_key(sub_title)}", 80)
        raw_tid = _safe_str(body.get("topic_id"), 80)
        src_tid = raw_tid if _is_valid_ext_id(raw_tid) else f"ttitle:{_norm_key(folder_title)}"[:80]

        ser_doc = core_db.sky_rev_series.find_one({"coaching_slug": slug, "user_id": uid, "source_course_id": src_cid})
        if not ser_doc:
            ser_doc = _find_doc_by_norm_title(core_db.sky_rev_series, {"coaching_slug": slug, "user_id": uid}, ser_title)
        if not ser_doc:
            ser_doc = {
                "series_id": f"rser_{uuid.uuid4().hex[:8]}",
                "coaching_slug": slug, "user_id": uid, "title": ser_title,
                "is_auto": True, "source_course_id": src_cid,
                "created_ts": now_t, "updated_ts": now_t, "created_at": now_s,
            }
            core_db.sky_rev_series.insert_one(ser_doc)
        series_id = ser_doc["series_id"]

        sub_doc = core_db.sky_rev_subjects.find_one({"coaching_slug": slug, "user_id": uid, "series_id": series_id, "source_subject_id": src_sid})
        if not sub_doc:
            sub_doc = _find_doc_by_norm_title(core_db.sky_rev_subjects, {"coaching_slug": slug, "user_id": uid, "series_id": series_id}, sub_title)
        if not sub_doc:
            sub_doc = {
                "subject_id": f"rsub_{uuid.uuid4().hex[:8]}",
                "series_id": series_id, "coaching_slug": slug, "user_id": uid, "title": sub_title,
                "source_subject_id": src_sid, "created_ts": now_t, "created_at": now_s,
            }
            core_db.sky_rev_subjects.insert_one(sub_doc)
        subject_id = sub_doc["subject_id"]

        # Match existing Topic folder by source_topic_id OR normalized topic_name/title inside same subject
        cls_doc = core_db.sky_rev_classes.find_one({"coaching_slug": slug, "user_id": uid, "subject_id": subject_id, "source_topic_id": src_tid})
        if not cls_doc:
            cls_doc = _find_doc_by_norm_title(
                core_db.sky_rev_classes,
                {"coaching_slug": slug, "user_id": uid, "subject_id": subject_id},
                folder_title,
                extra_fields=("topic_name",),
            )
        if cls_doc:
            upd_cls = {"is_topic_folder": True, "topic_name": folder_title}
            if not cls_doc.get("source_topic_id"):
                upd_cls["source_topic_id"] = src_tid
            if _norm_key(cls_doc.get("title")) != _norm_key(folder_title) and cls_doc.get("source_lecture_id"):
                upd_cls["title"] = folder_title
            core_db.sky_rev_classes.update_one({"_id": cls_doc["_id"]}, {"$set": upd_cls})
        else:
            cls_doc = {
                "class_id": f"rcls_{uuid.uuid4().hex[:8]}",
                "subject_id": subject_id, "series_id": series_id, "coaching_slug": slug, "user_id": uid,
                "title": folder_title, "topic_name": folder_title,
                "source_topic_id": src_tid, "source_lecture_id": "",
                "is_topic_folder": True,
                "created_ts": now_t, "created_at": now_s,
            }
            core_db.sky_rev_classes.insert_one(cls_doc)
        class_id = cls_doc["class_id"]
        cls_title = folder_title
    else:
        cls_doc = core_db.sky_rev_classes.find_one({"coaching_slug": slug, "user_id": uid, "class_id": class_id})
        if not cls_doc:
            return jsonify({"ok": False, "message": "Topic folder not found"}), 404
        series_id = cls_doc["series_id"]
        subject_id = cls_doc["subject_id"]
        cls_title = cls_doc.get("title") or folder_title
        ser_doc = core_db.sky_rev_series.find_one({"series_id": series_id}) or {}
        sub_doc = core_db.sky_rev_subjects.find_one({"subject_id": subject_id}) or {}
        ser_title = ser_doc.get("title") or ser_title
        sub_title = sub_doc.get("title") or sub_title

    mime, ext = mime_ext
    fname = f"ss_{uid}_{now_t}_{uuid.uuid4().hex[:4]}.{ext}"
    up, up_err = _drive_upload_bytes(core_db, slug, ["RWA_User_Vault", uid, ser_title, sub_title, cls_title], fname, img_bytes, mime)
    if not up:
        return jsonify({"ok": False, "message": up_err or "Google Drive upload failed"}), 502

    cur_cnt = core_db.sky_rev_pages.count_documents({"coaching_slug": slug, "user_id": uid, "class_id": class_id})
    page_doc = {
        "page_id": f"rpg_{uuid.uuid4().hex[:8]}",
        "class_id": class_id,
        "subject_id": subject_id,
        "series_id": series_id,
        "coaching_slug": slug,
        "user_id": uid,
        "image_url": up["url"],
        "drive_file_id": up["file_id"],
        "drive_id": up["drive_id"],
        "size_bytes": up["size_bytes"],
        "status": "not_complete",
        "note": _safe_str(body.get("note"), 300),
        "video_ts_sec": max(0, int(body.get("video_ts_sec") or 0)),
        "source_course_id": _safe_str(body.get("course_id"), 60),
        "source_lecture_id": _safe_str(body.get("lecture_id"), 60),
        "source_lecture_title": lec_title if lec_title != "Saved Class" else "",
        "source_topic_name": cls_title,
        "order_idx": cur_cnt + 1,
        "created_ts": now_t,
        "updated_ts": now_t,
        "created_at": now_s,
    }
    core_db.sky_rev_pages.insert_one(page_doc)
    core_db.sky_rev_series.update_one({"series_id": series_id, "user_id": uid}, {"$set": {"updated_ts": now_t}})

    _record_activity(
        core_db, slug, uid, "screenshot_save",
        title=f"Saved SS: {cls_title}",
        detail=f"{ser_title} › {sub_title}",
        user_name=_safe_str(body.get("user_name"), 60),
        device_id=_safe_str(body.get("device_id"), 80),
    )

    return jsonify({
        "ok": True,
        "page": _clean(page_doc),
        "page_count": cur_cnt + 1,
        "hierarchy": {"series_id": series_id, "series_title": ser_title, "subject_id": subject_id, "subject_title": sub_title, "class_id": class_id, "class_title": cls_title},
    })


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/vault/pages", methods=["GET", "PATCH", "DELETE"])
def sky_vault_pages(slug):
    core_db, _ = _get_dbs()

    if request.method == "GET":
        uid = (request.args.get("user_id") or "").strip()
        class_id = (request.args.get("class_id") or "").strip()
        if not uid or not class_id:
            return jsonify({"ok": False, "message": "user_id & class_id required"}), 400
        rows = [_clean(d) for d in core_db.sky_rev_pages.find({"coaching_slug": slug, "user_id": uid, "class_id": class_id}).sort([("order_idx", 1), ("created_ts", 1)])]
        return jsonify({"ok": True, "pages": rows})

    if request.method == "PATCH":
        body = request.get_json(silent=True) or {}
        uid = _safe_str(body.get("user_id"), 60)
        page_id = _safe_str(body.get("page_id"), 60)
        if not uid or not page_id:
            return jsonify({"ok": False, "message": "user_id & page_id required"}), 400
        upd = {"updated_ts": _now_ts()}
        if "status" in body:
            st = str(body["status"]).strip().lower()
            if st in ("not_complete", "revision", "rev2", "complete"):
                upd["status"] = st
        if "note" in body:
            upd["note"] = _safe_str(body["note"], 300)
        if "order_idx" in body:
            upd["order_idx"] = int(body["order_idx"])
        core_db.sky_rev_pages.update_one({"coaching_slug": slug, "user_id": uid, "page_id": page_id}, {"$set": upd})
        return jsonify({"ok": True})

    uid = (request.args.get("user_id") or "").strip()
    page_id = (request.args.get("page_id") or "").strip()
    pdoc = core_db.sky_rev_pages.find_one({"coaching_slug": slug, "user_id": uid, "page_id": page_id})
    if pdoc:
        _drive_delete_file(core_db, slug, pdoc.get("drive_id"), pdoc.get("drive_file_id"))
        core_db.sky_rev_pages.delete_one({"_id": pdoc["_id"]})
    return jsonify({"ok": True})


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/vault/upload-image", methods=["POST"])
def sky_vault_upload_single_image(slug):
    """Used by Manual JSON Test Studio to attach question/option/explanation images directly to Drive."""
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    uid = _safe_str(body.get("user_id"), 60)
    if not uid:
        return jsonify({"ok": False, "message": "Login required"}), 400

    drv_cfg = _get_drive_config(core_db, slug)
    img_bytes, mime_ext, dec_err = _decode_data_url_image(body.get("image_b64"), max_kb=drv_cfg["guards"]["max_image_kb"])
    if dec_err:
        return jsonify({"ok": False, "message": dec_err}), 400

    ok_q, q_err = _check_user_drive_quota(core_db, slug, uid, len(img_bytes))
    if not ok_q:
        return jsonify({"ok": False, "message": q_err}), 400

    mime, ext = mime_ext
    fname = f"qimg_{uid}_{_now_ts()}_{uuid.uuid4().hex[:4]}.{ext}"
    up, up_err = _drive_upload_bytes(core_db, slug, ["RWA_User_Vault", uid, "Manual_Test_Images"], fname, img_bytes, mime)
    if not up:
        return jsonify({"ok": False, "message": up_err or "Drive upload failed"}), 502

    return jsonify({"ok": True, "url": up["url"], "file_id": up["file_id"], "drive_id": up["drive_id"]})


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/vault/tests", methods=["GET", "POST", "DELETE"])
def sky_vault_manual_tests(slug):
    core_db, _ = _get_dbs()

    if request.method == "GET":
        uid = (request.args.get("user_id") or "").strip()
        class_id = (request.args.get("class_id") or "").strip()
        q = {"coaching_slug": slug, "user_id": uid}
        if class_id:
            q["class_id"] = class_id
        rows = [_clean(d) for d in core_db.sky_rev_tests.find(q).sort("updated_ts", DESCENDING).limit(100)]
        return jsonify({"ok": True, "tests": rows})

    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        uid = _safe_str(body.get("user_id"), 60)
        class_id = _safe_str(body.get("class_id"), 60)
        title = _safe_str(body.get("title") or "Manual Practice Test", 140)
        questions = body.get("questions") or []
        if not uid or not class_id or not isinstance(questions, list) or not questions:
            return jsonify({"ok": False, "message": "user_id, class_id aur valid questions JSON required hain"}), 400

        cls_doc = core_db.sky_rev_classes.find_one({"coaching_slug": slug, "user_id": uid, "class_id": class_id})
        if not cls_doc:
            return jsonify({"ok": False, "message": "Class folder not found"}), 404

        tid = _safe_str(body.get("test_id"), 60) or f"rtst_{uuid.uuid4().hex[:8]}"
        doc = {
            "test_id": tid,
            "class_id": class_id,
            "subject_id": cls_doc["subject_id"],
            "series_id": cls_doc["series_id"],
            "coaching_slug": slug,
            "user_id": uid,
            "title": title,
            "duration_mins": max(2, int(body.get("duration_mins") or max(10, len(questions)))),
            "marks_pos": float(body.get("marks_pos") or 2.0),
            "marks_neg": float(body.get("marks_neg") or 0.5),
            "questions": questions[:200],
            "updated_ts": _now_ts(),
            "updated_at": _now_str(),
        }
        core_db.sky_rev_tests.update_one(
            {"coaching_slug": slug, "user_id": uid, "test_id": tid},
            {"$set": doc, "$setOnInsert": {"created_ts": _now_ts(), "created_at": _now_str()}},
            upsert=True,
        )
        return jsonify({"ok": True, "test": doc})

    uid = (request.args.get("user_id") or "").strip()
    tid = (request.args.get("test_id") or "").strip()
    core_db.sky_rev_tests.delete_one({"coaching_slug": slug, "user_id": uid, "test_id": tid})
    return jsonify({"ok": True})


# =========================================================================
# 4. LIVE ONLINE USERS RADAR + COMPLETE ACTIVITY LOGS + SCORECARD SYNC
# =========================================================================
@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/live/ping", methods=["POST"])
def sky_live_ping(slug):
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    uid = _safe_str(body.get("user_id"), 60)
    if not uid:
        return jsonify({"ok": True, "valid": True})

    did = _safe_str(body.get("device_id"), 80)
    name = _safe_str(body.get("user_name") or "Student", 80)
    phone = _safe_str(body.get("phone"), 30)
    view = _safe_str(body.get("current_view") or "home", 40)
    action = _safe_str(body.get("current_action") or "Browsing Portal", 140)
    item = _safe_str(body.get("current_item") or "", 140)
    ip = (request.headers.get("CF-Connecting-IP") or request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()

    now_t, now_s = _now_ts(), _now_str()
    existing = core_db.sky_live_presence.find_one({"coaching_slug": slug, "user_id": uid}) or {}
    if existing.get("force_logout_ts") and int(existing.get("force_logout_ts")) > int(body.get("session_started_ts") or 0):
        core_db.sky_live_presence.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": {"force_logout_ts": 0}})
        return jsonify({"ok": True, "valid": False, "reason": "force_logout", "message": "Admin ne aapka session logout kiya hai."})

    core_db.sky_live_presence.update_one(
        {"coaching_slug": slug, "user_id": uid},
        {"$set": {
            "coaching_slug": slug, "user_id": uid, "user_name": name, "phone": phone,
            "device_id": did, "current_view": view, "current_action": action, "current_item": item,
            "ip": ip, "last_ping_ts": now_t, "last_ping_at": now_s,
        }},
        upsert=True,
    )
    core_db.sky_user_activity.update_one(
        {"coaching_slug": slug, "user_id": uid},
        {"$set": {"last_active_ts": now_t, "last_active_at": now_s, "device_id": did}},
        upsert=True,
    )
    return jsonify({"ok": True, "valid": True, "server_ts": now_t})


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/activity/log", methods=["POST"])
def sky_activity_log(slug):
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    uid = _safe_str(body.get("user_id"), 60)
    if not uid:
        return jsonify({"ok": False, "message": "user_id required"}), 400

    etype = _safe_str(body.get("event_type") or "action", 40)
    title = _safe_str(body.get("title"), 180)
    detail = _safe_str(body.get("detail"), 400)
    name = _safe_str(body.get("user_name") or "Student", 80)
    phone = _safe_str(body.get("phone"), 30)
    did = _safe_str(body.get("device_id"), 80)
    meta = body.get("meta") if isinstance(body.get("meta"), dict) else {}

    _record_activity(core_db, slug, uid, etype, title, detail, name, phone, did, meta)

    if etype == "test_submit" and meta.get("test_id"):
        core_db.cbt_attempts.insert_one({
            "attempt_id": f"att_{uuid.uuid4().hex[:8]}",
            "coaching_slug": slug,
            "user_id": uid,
            "student_name": name,
            "exam_id": _safe_str(meta.get("test_title") or meta.get("test_id"), 140),
            "test_id": _safe_str(meta.get("test_id"), 60),
            "score": float(meta.get("score") or 0),
            "max_marks": float(meta.get("max_marks") or 0),
            "correct": int(meta.get("correct") or 0),
            "incorrect": int(meta.get("incorrect") or 0),
            "unattempted": int(meta.get("unattempted") or 0),
            "accuracy_pct": float(meta.get("accuracy") or 0),
            "submitted_at": _now_str(),
            "created_ts": _now_ts(),
        })
    return jsonify({"ok": True})


@bp_rwa_pro_vault.route("/api/v1/admin/sky/<slug>/live-radar", methods=["GET"])
def admin_live_radar(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    now_t = _now_ts()
    online_cutoff = now_t - 135

    online = [_clean(d) for d in core_db.sky_live_presence.find(
        {"coaching_slug": slug, "last_ping_ts": {"$gte": online_cutoff}}
    ).sort("last_ping_ts", DESCENDING).limit(200)]

    q = {"coaching_slug": slug}
    uid_f = (request.args.get("user_id") or "").strip()
    etype_f = (request.args.get("event_type") or "").strip()
    if uid_f:
        q["user_id"] = uid_f
    if etype_f and etype_f != "all":
        q["event_type"] = etype_f

    logs = [_clean(d) for d in core_db.sky_activity_logs.find(q).sort("created_ts", DESCENDING).limit(120)]
    return jsonify({"ok": True, "online_count": len(online), "online_users": online, "activity_logs": logs})


@bp_rwa_pro_vault.route("/api/v1/admin/sky/<slug>/live-force-logout", methods=["POST"])
def admin_live_force_logout(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    uid = _safe_str((request.get_json(silent=True) or {}).get("user_id"), 60)
    if not uid:
        return jsonify({"ok": False, "message": "user_id required"}), 400
    core_db.sky_live_presence.update_one(
        {"coaching_slug": slug, "user_id": uid},
        {"$set": {"force_logout_ts": _now_ts(), "last_ping_ts": 0}},
        upsert=True,
    )
    return jsonify({"ok": True})


# =========================================================================
# 5. 24H LINK SHORTENER MONETIZATION (AROLINKS + DEVICE LOCK + ANTI-BYPASS)
# =========================================================================
def _call_shortener_api(provider, target_url):
    tpl = str(provider.get("api_url_tpl") or "").strip()
    api_key = str(provider.get("api_key") or "").strip()
    if not tpl or not api_key:
        return None, "Shortener API URL / Key missing"
    enc_url = quote(target_url, safe="")
    req_url = tpl.replace("{api_key}", quote(api_key, safe="")).replace("{url}", enc_url)
    if "{url}" not in tpl:
        sep = "&" if "?" in req_url else "?"
        req_url = f"{req_url}{sep}url={enc_url}"
    try:
        r = requests.get(req_url, timeout=12, headers={"User-Agent": "Mozilla/5.0"})
        if not r.ok:
            return None, f"Shortener HTTP {r.status_code}"
        txt = (r.text or "").strip()
        if txt.startswith("http"):
            return txt.splitlines()[0].strip(), None
        j = r.json()
        short = j.get("shortenedUrl") or j.get("short_url") or j.get("shortUrl") or j.get("url") or (j.get("data") or {}).get("url")
        if short and str(short).startswith("http"):
            return str(short).strip(), None
        return None, j.get("message") or "Invalid shortener response"
    except Exception as e:
        return None, str(e)


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/shortener/status", methods=["GET"])
def sky_shortener_status(slug):
    core_db, _ = _get_dbs()
    uid = (request.args.get("user_id") or "").strip()
    did = (request.args.get("device_id") or "").strip()
    cfg = _get_shortener_config(core_db, slug)
    now_t = _now_ts()

    passes = []
    if uid:
        q = {"coaching_slug": slug, "user_id": uid, "expires_ts": {"$gt": now_t}}
        if cfg["strict_device_lock"] and did:
            q["device_id"] = did
        for p in core_db.sky_shortener_passes.find(q):
            pd = _clean(p)
            pd["remaining_sec"] = max(0, int(pd.get("expires_ts", 0)) - now_t)
            passes.append(pd)

    return jsonify({
        "ok": True,
        "config": {
            "enabled": cfg["enabled"],
            "pass_mode": cfg["pass_mode"],
            "validity_hours": cfg["validity_hours"],
            "min_bypass_sec": cfg["min_bypass_sec"],
            "demo_free_count": cfg["demo_free_count"],
            "strict_device_lock": cfg["strict_device_lock"],
            "guide_video_url": cfg["guide_video_url"],
        },
        "passes": passes,
    })


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/shortener/generate", methods=["POST"])
def sky_shortener_generate(slug):
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    uid = _safe_str(body.get("user_id"), 60)
    did = _safe_str(body.get("device_id"), 80)
    item_type = _safe_str(body.get("item_type") or "course", 30)
    item_id = _safe_str(body.get("item_id") or "global", 80)
    item_title = _safe_str(body.get("item_title") or "24h Access Pass", 140)
    return_url = _safe_str(body.get("return_url"), 400)

    if not uid or not did:
        return jsonify({"ok": False, "message": "Login & valid Device ID required"}), 400

    cfg = _get_shortener_config(core_db, slug)
    providers = [p for p in cfg["providers"] if p.get("enabled", True) and p.get("api_url_tpl") and p.get("api_key")]
    if not providers:
        return jsonify({"ok": False, "message": "Admin ne abhi koi Link Shortener API set nahi ki hai."}), 400

    pass_scope = "global" if cfg["pass_mode"] == "global" else f"{item_type}:{item_id}"
    tok = f"sk_{uuid.uuid4().hex[:14]}"
    vcode = "".join(random.choices(string.ascii_uppercase + string.digits, k=6))

    api_origin = _safe_str(body.get("api_origin"), 240).rstrip("/")
    if not api_origin.startswith("http"):
        api_origin = request.url_root.rstrip("/")
    verify_target = f"{api_origin}/api/v1/sky/{slug}/shortener/verify-page?t={tok}"

    providers.sort(key=lambda x: int(x.get("order", 10)))
    rot_idx = _now_ts() % len(providers)
    ordered = providers[rot_idx:] + providers[:rot_idx]

    short_url, used_prov, last_err = None, None, ""
    for prov in ordered:
        surl, err = _call_shortener_api(prov, verify_target)
        if surl:
            short_url, used_prov = surl, prov
            break
        last_err = err or "Failed"

    if not short_url:
        return jsonify({"ok": False, "message": f"Shortener link generate fail hua: {last_err}"}), 502

    now_t = _now_ts()
    core_db.sky_shortener_tokens.insert_one({
        "token": tok,
        "verify_code": vcode,
        "coaching_slug": slug,
        "user_id": uid,
        "device_id": did,
        "item_type": item_type,
        "item_id": item_id,
        "item_title": item_title,
        "pass_scope": pass_scope,
        "provider_id": used_prov.get("id", ""),
        "provider_name": used_prov.get("name", "Shortener"),
        "short_url": short_url,
        "return_url": return_url,
        "used": False,
        "created_ts": now_t,
        "expires_ts": now_t + 1800,
        "created_at": _now_str(),
    })

    return jsonify({
        "ok": True,
        "token": tok,
        "short_url": short_url,
        "provider_name": used_prov.get("name", "Shortener"),
        "min_wait_sec": cfg["min_bypass_sec"],
        "validity_hours": cfg["validity_hours"],
        "guide_video_url": cfg["guide_video_url"],
    })


def _grant_shortener_pass(core_db, slug, tdoc, cfg):
    now_t = _now_ts()
    exp_ts = now_t + (int(cfg["validity_hours"]) * 3600)
    exp_str = datetime.fromtimestamp(exp_ts, IST).strftime("%d-%m-%Y • %I:%M %p")
    pass_doc = {
        "coaching_slug": slug,
        "user_id": tdoc["user_id"],
        "device_id": tdoc["device_id"],
        "pass_scope": tdoc["pass_scope"],
        "item_type": tdoc["item_type"],
        "item_id": tdoc["item_id"],
        "item_title": tdoc["item_title"],
        "provider_name": tdoc.get("provider_name") or "Shortener",
        "granted_ts": now_t,
        "granted_at": _now_str(),
        "expires_ts": exp_ts,
        "expires_at": exp_str,
    }
    core_db.sky_shortener_passes.update_one(
        {"coaching_slug": slug, "user_id": tdoc["user_id"], "device_id": tdoc["device_id"], "pass_scope": tdoc["pass_scope"]},
        {"$set": pass_doc},
        upsert=True,
    )
    core_db.sky_shortener_tokens.update_one({"_id": tdoc["_id"]}, {"$set": {"used": True, "used_ts": now_t}})
    core_db.sky_profiles.update_one(
        {"coaching_slug": slug, "user_id": tdoc["user_id"]},
        {"$set": {
            "device_id": tdoc["device_id"],
            "last_shortener_pass_at": _now_str(),
            "last_shortener_expires_at": exp_str,
        }},
        upsert=True,
    )
    _record_activity(
        core_db, slug, tdoc["user_id"], "shortener_unlock",
        title=f"24h Key Unlocked: {tdoc['item_title']}",
        detail=f"Provider: {tdoc.get('provider_name')} | Device: {tdoc['device_id'][:14]} | Valid till {exp_str}",
        device_id=tdoc["device_id"],
    )
    return pass_doc


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/shortener/verify-page", methods=["GET"])
def sky_shortener_verify_page(slug):
    """In-App Landing Page after completing AroLinks / Shortener — enforces Anti-Bypass Timer + Device Lock."""
    core_db, _ = _get_dbs()
    tok = (request.args.get("t") or "").strip()
    cfg = _get_shortener_config(core_db, slug)
    tdoc = core_db.sky_shortener_tokens.find_one({"coaching_slug": slug, "token": tok})

    def _render_html(ok_flag, title, msg, code="", ret_url="", exp_str=""):
        col = "#10b981" if ok_flag else "#ef4444"
        ico = "✅" if ok_flag else "🚫"
        code_box = f"<div style='margin:14px 0;padding:12px;border-radius:14px;background:#0f172a;border:1.5px dashed #38bdf8;font-family:monospace;font-size:22px;font-weight:900;letter-spacing:4px;color:#38bdf8;'>{_html.escape(code)}</div>" if code else ""
        exp_html = f"<div style='font-size:12px;color:#a7f3d0;font-weight:700;margin-bottom:12px;'>⏳ Valid till: {_html.escape(exp_str)}</div>" if exp_str else ""
        ret_js = ""
        btn_html = ""
        if ok_flag:
            target = ret_url or ""
            if target:
                sep = "&" if "?" in target else "?"
                full_ret = f"{target}{sep}shortener_ok=1&t={quote(tok, safe='')}"
                btn_html = f"<a href='{_html.escape(full_ret)}' style='display:block;padding:13px;border-radius:14px;background:#2563eb;color:#fff;font-weight:900;text-decoration:none;margin-top:10px;'>🚀 Back to App & Unlock Now</a>"
                ret_js = f"setTimeout(function(){{ window.location.href = {json.dumps(full_ret)}; }}, 1400);"
            else:
                btn_html = "<button onclick='window.close()' style='width:100%;padding:13px;border-radius:14px;background:#2563eb;color:#fff;font-weight:900;border:0;margin-top:10px;cursor:pointer;'>🚀 Return to App</button>"
            ret_js = f"try{{ if(window.parent && window.parent !== window) window.parent.postMessage({{type:'RWA_SHORTENER_OK',token:{json.dumps(tok)},code:{json.dumps(code)}}}, '*'); }}catch(e){{}} {ret_js}"

        page = f"""<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
        <title>{_html.escape(title)}</title></head>
        <body style='margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#060d1f;color:#fff;font-family:Segoe UI,sans-serif;padding:18px;'>
        <div style='max-width:390px;width:100%;background:#111c34;border:2px solid {col};border-radius:24px;padding:24px;text-align:center;box-shadow:0 18px 40px rgba(0,0,0,0.5);'>
          <div style='font-size:48px;'>{ico}</div>
          <h2 style='margin:10px 0 6px;font-size:20px;font-weight:900;'>{_html.escape(title)}</h2>
          <p style='font-size:13px;color:#cbd5e1;line-height:1.5;font-weight:600;'>{_html.escape(msg)}</p>
          {code_box}{exp_html}{btn_html}
        </div><script>{ret_js}</script></body></html>"""
        return Response(page, status=200 if ok_flag else 403, mimetype="text/html")

    if not tdoc:
        return _render_html(False, "Invalid Link", "Yeh verification link invalid ya expire ho chuka hai. App se naya link generate karein.")
    if tdoc.get("used"):
        return _render_html(False, "Already Used", "Yeh 1-time link pehle hi use ho chuka hai. Share kiye hue link kaam nahi karte.")
    now_t = _now_ts()
    if now_t > int(tdoc.get("expires_ts") or 0):
        return _render_html(False, "Link Expired", "30 minute complete ho gaye. Kripya App se naya 24h key link banayein.")

    elapsed = now_t - int(tdoc.get("created_ts") or now_t)
    if elapsed < int(cfg["min_bypass_sec"]):
        core_db.sky_shortener_bypasses.insert_one({
            "coaching_slug": slug, "user_id": tdoc["user_id"], "device_id": tdoc["device_id"],
            "token": tok, "elapsed_sec": elapsed, "min_required": cfg["min_bypass_sec"],
            "ip": (request.headers.get("CF-Connecting-IP") or request.remote_addr or ""),
            "created_ts": now_t, "created_at": _now_str(),
        })
        return _render_html(
            False,
            "Bypass Detected!",
            f"Aapne link sirf {elapsed}s mein open kar liya (minimum {cfg['min_bypass_sec']}s zaroori hai). Bypass tools band karke app ke andar se dobara verify karein.",
        )

    pdoc = _grant_shortener_pass(core_db, slug, tdoc, cfg)
    return _render_html(
        True,
        f"{cfg['validity_hours']}h Key Activated!",
        f"{tdoc['item_title']} aapke isi device par {cfg['validity_hours']} ghante ke liye unlock ho gaya hai.",
        code=tdoc["verify_code"],
        ret_url=tdoc.get("return_url") or "",
        exp_str=pdoc["expires_at"],
    )


@bp_rwa_pro_vault.route("/api/v1/sky/<slug>/shortener/verify-code", methods=["POST"])
def sky_shortener_verify_code(slug):
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    uid = _safe_str(body.get("user_id"), 60)
    did = _safe_str(body.get("device_id"), 80)
    code = _safe_str(body.get("code"), 20).upper()
    if not (uid and did and code):
        return jsonify({"ok": False, "message": "User ID, Device ID & 6-Digit Key required"}), 400

    tdoc = core_db.sky_shortener_tokens.find_one({"coaching_slug": slug, "user_id": uid, "verify_code": code})
    if not tdoc:
        return jsonify({"ok": False, "message": "❌ Galat 6-Digit Key! Kripya dobara check karein."}), 404
    if str(tdoc.get("device_id") or "") != did:
        return jsonify({"ok": False, "message": "🚫 Yeh key doosre Device ID se locked hai!"}), 403
    if tdoc.get("used"):
        return jsonify({"ok": True, "already_active": True, "message": "✅ Aapka 24h Pass pehle se active hai!"})

    cfg = _get_shortener_config(core_db, slug)
    elapsed = _now_ts() - int(tdoc.get("created_ts") or _now_ts())
    if elapsed < int(cfg["min_bypass_sec"]):
        return jsonify({"ok": False, "message": f"🚫 Bypass detected ({elapsed}s). Sahi tareeke se link complete karein."}), 403

    pdoc = _grant_shortener_pass(core_db, slug, tdoc, cfg)
    return jsonify({"ok": True, "pass": pdoc, "message": f"✅ {cfg['validity_hours']}h Pass Unlocked!"})


@bp_rwa_pro_vault.route("/api/v1/admin/sky/<slug>/shortener-config", methods=["GET", "POST"])
def admin_shortener_config(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "GET":
        cfg = _get_shortener_config(core_db, slug)
        now_t = _now_ts()
        day_start = int(datetime.strptime(_today_str(), "%Y-%m-%d").replace(tzinfo=IST).timestamp())
        stats = {
            "active_passes": core_db.sky_shortener_passes.count_documents({"coaching_slug": slug, "expires_ts": {"$gt": now_t}}),
            "today_unlocks": core_db.sky_shortener_tokens.count_documents({"coaching_slug": slug, "used": True, "used_ts": {"$gte": day_start}}),
            "today_bypasses": core_db.sky_shortener_bypasses.count_documents({"coaching_slug": slug, "created_ts": {"$gte": day_start}}),
        }
        return jsonify({"ok": True, "config": cfg, "stats": stats})

    body = request.get_json(silent=True) or {}
    if body.get("action") == "test_provider":
        surl, err = _call_shortener_api(body.get("provider") or {}, "https://google.com")
        if surl:
            return jsonify({"ok": True, "short_url": surl, "message": f"✅ Shortener Working: {surl}"})
        return jsonify({"ok": False, "message": f"❌ Test Failed: {err}"}), 400

    cur = _get_shortener_config(core_db, slug)
    upd = {
        "coaching_slug": slug,
        "enabled": bool(body.get("enabled", cur["enabled"])),
        "pass_mode": str(body.get("pass_mode") or cur["pass_mode"]).lower(),
        "validity_hours": max(1, int(body.get("validity_hours") or cur["validity_hours"])),
        "min_bypass_sec": max(5, int(body.get("min_bypass_sec") or cur["min_bypass_sec"])),
        "demo_free_count": max(0, int(body.get("demo_free_count") if body.get("demo_free_count") is not None else cur["demo_free_count"])),
        "strict_device_lock": bool(body.get("strict_device_lock", cur["strict_device_lock"])),
        "guide_video_url": _safe_str(body.get("guide_video_url") if "guide_video_url" in body else cur["guide_video_url"], 300),
        "providers": body.get("providers") if isinstance(body.get("providers"), list) else cur["providers"],
        "updated_at": _now_str(),
    }
    core_db.sky_shortener_cfg.update_one({"coaching_slug": slug}, {"$set": upd}, upsert=True)
    return jsonify({"ok": True, "config": upd})
