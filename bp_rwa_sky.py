# =========================================================================
# RAJ PROJECT — FINAL UNIFIED RWA SKY BACKEND | bp_rwa_sky.py
# Features:
#  - Live RWA Paid Courses + Cloud Token Pool (ENCv1 Auto-Decrypt)
#  - Auto-Merge Every Logged-in User's Server Batches + Real Banners
#  - Real-Time Admin Sync Revision (sync_rev) for Instant App Updates
#  - Multi-MongoDB Course Vault + Test Backup Auto-Fallback
#  - Exact Dual UPI/QR, Coupons, Refer Coins, UTR & Activation Codes
#  - Full User Profile Dossier (JWT Token, Server Batches, Edits, Ban)
#  - Dedicated YouTube Offline Download Stream Engine (/api/v1/sky/yt-download)
# =========================================================================

import base64
import hashlib
import json
import os
import random
import re
import string
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import requests
from flask import Blueprint, Response, jsonify, request, stream_with_context
from pymongo import DESCENDING, MongoClient, UpdateOne

try:
    import certifi
except Exception:
    certifi = None

try:
    from cryptography.fernet import Fernet
except Exception:
    Fernet = None

bp_rwa_sky = Blueprint("bp_rwa_sky", __name__)

IST = timezone(timedelta(hours=5, minutes=30))
_DB_CACHE = {"core": None, "courses": None, "extra_clients": {}}

RWA_UPSTREAM_BASE = os.environ.get("RWA_UPSTREAM_API_URL", "https://rozgarapinew.teachx.in").strip().rstrip("/")
PROXY_ALL_RAW = os.environ.get("WORKER_RAW_PROXY_URL", "https://proplayer.allswbatch22.workers.dev/proxy?url=").strip()
RWA_DEDICATED_WORKER = os.environ.get("WORKER_PROXY_HEALTH_URL", "https://test.src22420.workers.dev/").strip()


# =========================================================================
# E2E AES-256-CBC TRANSPORT ENCRYPTION ENGINE (MATCHES rwa-security.js)
# =========================================================================
SKY_TRANSPORT_AES_SECRET = (os.environ.get("RWA_TRANSPORT_AES_KEY") or "RWA_E2E_AES256_TUNNEL_2026_KEY_22").strip()
SKY_AES_KEY_BYTES = hashlib.sha256(SKY_TRANSPORT_AES_SECRET.encode("utf-8")).digest()
_CANDIDATE_AES_KEYS = [SKY_AES_KEY_BYTES]
_DEFAULT_AES_KEY_BYTES = hashlib.sha256(b"RWA_E2E_AES256_TUNNEL_2026_KEY_22").digest()
if _DEFAULT_AES_KEY_BYTES not in _CANDIDATE_AES_KEYS:
    _CANDIDATE_AES_KEYS.append(_DEFAULT_AES_KEY_BYTES)

try:
    from cryptography.hazmat.primitives.ciphers import Cipher as _AesCipher, algorithms as _AesAlgos, modes as _AesModes
    from cryptography.hazmat.primitives import padding as _AesPadding
    _HAS_CRYPTOGRAPHY_AES = True
except Exception:
    _HAS_CRYPTOGRAPHY_AES = False

try:
    from Crypto.Cipher import AES as _PyCryptoAES
    from Crypto.Util.Padding import pad as _pycrypto_pad, unpad as _pycrypto_unpad
    _HAS_PYCRYPTO_AES = True
except Exception:
    _HAS_PYCRYPTO_AES = False


def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_aes_tables():
    sbox, inv_sbox = [0] * 256, [0] * 256
    for i in range(256):
        if i == 0:
            x = 0
        else:
            x, base, exp = 1, i, 254
            while exp:
                if exp & 1:
                    x = _gf_mul(x, base)
                base = _gf_mul(base, base)
                exp >>= 1
        s = x
        for sh in (1, 2, 3, 4):
            s ^= ((x << sh) | (x >> (8 - sh))) & 0xFF
        s ^= 0x63
        sbox[i] = s
        inv_sbox[s] = i
    rcon = [0, 1]
    for _ in range(10):
        rcon.append(_gf_mul(rcon[-1], 2))
    return sbox, inv_sbox, rcon


_PY_SBOX, _PY_INV_SBOX, _PY_RCON = _build_aes_tables()


def _py_aes256_expand_key(key32):
    w = [list(key32[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_PY_SBOX[t[1]] ^ _PY_RCON[i // 8], _PY_SBOX[t[2]], _PY_SBOX[t[3]], _PY_SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_PY_SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return w


def _py_aes256_decrypt_cbc(key32, iv16, ct_bytes):
    if len(ct_bytes) == 0 or len(ct_bytes) % 16 != 0:
        raise ValueError("Invalid ciphertext length")
    w = _py_aes256_expand_key(key32)
    out = bytearray()
    prev = iv16
    for off in range(0, len(ct_bytes), 16):
        blk = ct_bytes[off:off + 16]
        s = [blk[i] ^ w[56 + (i // 4)][i % 4] for i in range(16)]
        for rnd in range(13, 0, -1):
            s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
            s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
            s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]
            s = [_PY_INV_SBOX[b] for b in s]
            rk = w[rnd * 4:rnd * 4 + 4]
            for i in range(16):
                s[i] ^= rk[i // 4][i % 4]
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
                s[4 * c] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
                s[4 * c + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
                s[4 * c + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
                s[4 * c + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)
        s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]
        s = [_PY_INV_SBOX[b] for b in s]
        for i in range(16):
            out.append(s[i] ^ w[i // 4][i % 4] ^ prev[i])
        prev = blk
    pad_len = out[-1]
    if pad_len < 1 or pad_len > 16 or any(b != pad_len for b in out[-pad_len:]):
        raise ValueError("Invalid PKCS7 padding")
    return bytes(out[:-pad_len])


def _sky_aes_encrypt_obj(obj):
    raw_bytes = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    iv = os.urandom(16)
    if _HAS_CRYPTOGRAPHY_AES:
        padder = _AesPadding.PKCS7(128).padder()
        padded = padder.update(raw_bytes) + padder.finalize()
        cipher = _AesCipher(_AesAlgos.AES(SKY_AES_KEY_BYTES), _AesModes.CBC(iv))
        enc = cipher.encryptor()
        ct = enc.update(padded) + enc.finalize()
    elif _HAS_PYCRYPTO_AES:
        cipher = _PyCryptoAES.new(SKY_AES_KEY_BYTES, _PyCryptoAES.MODE_CBC, iv)
        ct = cipher.encrypt(_pycrypto_pad(raw_bytes, 16))
    else:
        return obj
    return {"enc": f"{base64.b64encode(iv).decode('ascii')}:{base64.b64encode(ct).decode('ascii')}", "v": 1}


def _sky_aes_decrypt_envelope(data):
    if not isinstance(data, dict) or not isinstance(data.get("enc"), str):
        return data
    parts = data["enc"].split(":", 1)
    if len(parts) != 2:
        return data
    try:
        iv = base64.b64decode(parts[0])
        ct = base64.b64decode(parts[1])
    except Exception:
        return data

    for key_bytes in _CANDIDATE_AES_KEYS:
        try:
            if _HAS_CRYPTOGRAPHY_AES:
                cipher = _AesCipher(_AesAlgos.AES(key_bytes), _AesModes.CBC(iv))
                dec = cipher.decryptor()
                padded = dec.update(ct) + dec.finalize()
                unpadder = _AesPadding.PKCS7(128).unpadder()
                plain = unpadder.update(padded) + unpadder.finalize()
            elif _HAS_PYCRYPTO_AES:
                cipher = _PyCryptoAES.new(key_bytes, _PyCryptoAES.MODE_CBC, iv)
                plain = _pycrypto_unpad(cipher.decrypt(ct), 16)
            else:
                plain = _py_aes256_decrypt_cbc(key_bytes, iv, ct)
            parsed = json.loads(plain.decode("utf-8"))
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            continue
    return data


@bp_rwa_sky.before_request
def _sky_decrypt_incoming_request():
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


# =========================================================================
# ANTI-304 / NO-DISK-CACHE + E2E AES-256-CBC RESPONSE ENCRYPTION GUARD
# =========================================================================
@bp_rwa_sky.after_request
def _sky_no_cache_headers(resp):
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"

    try:
        path = (request.path or "").lower()
        want_enc = (
            request.args.get("_e") == "1"
            or request.headers.get("X-RWA-Enc") == "1"
        )
        if (
            want_enc
            and not resp.direct_passthrough
            and resp.mimetype == "application/json"
            and path != "/api/v1/sky/health"
            and not path.endswith("/yt-download")
        ):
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


# =========================================================================
# CORE HELPERS (TIME, JWT EXPIRY, ENCv1 DECRYPT, MULTI-MONGODB & AUTH)
# =========================================================================
def _now_ist():
    return datetime.now(IST)


def _now_ts():
    return int(time.time())


def _now_str():
    return _now_ist().strftime("%d-%m-%Y • %I:%M %p")


def _today_str():
    return _now_ist().strftime("%Y-%m-%d")


def _clean(doc):
    if not isinstance(doc, dict):
        return doc
    d = dict(doc)
    d.pop("_id", None)
    return d


def _id_variants(val):
    s = str(val or "").strip()
    out = [s] if s else []
    if s.isdigit():
        out.append(int(s))
    return out


def _token_hash(tok):
    return hashlib.sha256(str(tok or "").strip().encode("utf-8")).hexdigest()


def _decrypt_legacy_field(value):
    """Decrypts old Rwa-app-main `ENCv1:` Fernet-encrypted JWT tokens seamlessly."""
    if not value:
        return ""
    s = str(value).strip()
    if not s.startswith("ENCv1:") or Fernet is None:
        return s
    raw = s[6:].encode("utf-8")
    candidate_keys = []
    env_k = (os.environ.get("DB_ENC_KEY") or "").strip()
    if env_k:
        candidate_keys.append(env_k)
    candidate_keys.append("RWA_MONGO_AT_REST_FERNET_2026_KEY_55")
    for k in candidate_keys:
        try:
            f_key = base64.urlsafe_b64encode(hashlib.sha256(k.encode("utf-8")).digest())
            return Fernet(f_key).decrypt(raw).decode("utf-8").strip()
        except Exception:
            continue
    return ""


def _is_jwt_expired(jwt_str, grace_sec=30):
    s = str(jwt_str or "").strip()
    if not s or "." not in s:
        return True
    try:
        parts = s.split(".")
        if len(parts) < 2:
            return True
        b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64).decode("utf-8"))
        exp = payload.get("exp")
        if exp is None:
            return False
        return time.time() > (int(exp) - grace_sec)
    except Exception:
        return True


def _extract_jwt_uid(jwt_str):
    s = str(jwt_str or "").strip()
    if not s or "." not in s:
        return ""
    try:
        parts = s.split(".")
        b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        p = json.loads(base64.urlsafe_b64decode(b64).decode("utf-8"))
        uid = p.get("id") or p.get("userid") or p.get("user_id")
        if uid:
            return str(uid)
        if p.get("session") and "." in str(p["session"]):
            return _extract_jwt_uid(str(p["session"]))
    except Exception:
        pass
    return ""


def _mongo_kwargs(timeout_ms=10000):
    kw = {"tls": True, "retryWrites": True, "serverSelectionTimeoutMS": timeout_ms}
    if certifi is not None:
        kw["tlsCAFile"] = certifi.where()
    else:
        kw["tlsAllowInvalidCertificates"] = True
    return kw


def _get_dbs():
    if _DB_CACHE["core"] is not None:
        return _DB_CACHE["core"], _DB_CACHE["courses"]

    try:
        import raj_db  # type: ignore
        core_db = getattr(raj_db, "get_core_db", lambda: None)()
        if core_db is not None:
            c_dbs = getattr(raj_db, "get_all_course_dbs", lambda: [core_db])() or [core_db]
            _DB_CACHE["core"] = core_db
            _DB_CACHE["courses"] = c_dbs
            return core_db, c_dbs
    except Exception:
        pass

    uri = (os.environ.get("MONGO_URI") or os.environ.get("MONGO_URI_1") or "").strip()
    if not uri:
        raise RuntimeError("MONGO_URI environment variable is missing")
    cli = MongoClient(uri, **_mongo_kwargs(10000))
    core_name = os.environ.get("CORE_DB_NAME", "raj_core_os_db")
    course_name = os.environ.get("COURSE_DB_NAME", "raj_course_vault_db")
    _DB_CACHE["core"] = cli[core_name]
    _DB_CACHE["courses"] = [cli[course_name]]
    return _DB_CACHE["core"], _DB_CACHE["courses"]


def _collect_env_extra_uris():
    uris = []
    prefixes = (
        "CONTENT_MONGO_URI",
        "VAULT_MONGO_URI",
        "COURSE_MONGO_URI",
        "EXTRA_VAULT_MONGO_URIS",
        "MONGO_URI_",
        "MONGODB_URI",
    )
    for k, v in os.environ.items():
        ku = k.upper()
        if any(ku.startswith(p) for p in prefixes):
            for part in str(v or "").replace("\n", ",").split(","):
                u = part.strip().strip('"').strip("'")
                if u.startswith("mongodb"):
                    uris.append(u)
    return uris


def _get_all_vault_dbs(core_db, base_course_dbs):
    dbs = list(base_course_dbs or [])
    if core_db is not None:
        dbs.append(core_db)

    extra_urls = _collect_env_extra_uris()
    try:
        cfg_doc = core_db.sky_mongo_urls.find_one({"_id": "mongo_pool"}) or {}
        for item in (cfg_doc.get("urls") or []):
            u = item.get("url") if isinstance(item, dict) else str(item)
            if u and u.strip().startswith("mongodb"):
                extra_urls.append(u.strip())
    except Exception:
        pass

    candidate_db_names = (
        os.environ.get("CONTENT_DB_NAME", "rwa_content_vault_db"),
        os.environ.get("DB_NAME", "rwa_sky_pro_db"),
        os.environ.get("COURSE_DB_NAME", "raj_course_vault_db"),
        "raj_course_vault_db",
        "course_vault_db",
        "rwa_course_vault_db",
        "rwa_vault_db",
        "rwa_database",
        "test",
    )

    seen_uris = set()
    seen_db_ids = set()
    final_dbs = []

    def _add_db_obj(db_obj):
        if db_obj is None:
            return
        sig = f"{id(db_obj.client)}:{db_obj.name}"
        if sig not in seen_db_ids:
            seen_db_ids.add(sig)
            final_dbs.append(db_obj)

    for d in dbs:
        _add_db_obj(d)
        for cname in candidate_db_names:
            try:
                sib = d.client[cname]
                if sib.name != d.name:
                    _add_db_obj(sib)
            except Exception:
                pass

    for u in extra_urls:
        if u in seen_uris:
            continue
        seen_uris.add(u)
        try:
            if u not in _DB_CACHE["extra_clients"]:
                _DB_CACHE["extra_clients"][u] = MongoClient(u, **_mongo_kwargs(6000))
            cli = _DB_CACHE["extra_clients"][u]
            try:
                _add_db_obj(cli.get_default_database())
            except Exception:
                pass
            for cname in candidate_db_names:
                try:
                    cand_db = cli[cname]
                    if cand_db.list_collection_names():
                        _add_db_obj(cand_db)
                except Exception:
                    continue
        except Exception:
            continue

    return final_dbs


def _collect_cloud_tokens(core_db, vault_dbs, slug, include_expired=False):
    """Collects active live JWT tokens from sky_cloud_tokens + scanner_tokens + legacy admin_tokens."""
    tokens = []
    seen = set()

    def _try_add(raw_tok, uid="", label="Cloud Server", source="pool"):
        tok = _decrypt_legacy_field(raw_tok)
        if not tok or len(tok) < 20 or tok in seen:
            return
        exp = _is_jwt_expired(tok)
        if exp and not include_expired:
            return
        seen.add(tok)
        res_uid = str(_extract_jwt_uid(tok) or uid or "").strip()
        tokens.append({
            "userId": res_uid,
            "id": res_uid,
            "token": tok,
            "label": "Cloud Server",
            "source": source,
            "is_expired": exp,
        })

    try:
        for d in core_db.sky_cloud_tokens.find({"coaching_slug": {"$in": [slug, "global"]}, "active": {"$ne": False}}).sort("ts", DESCENDING):
            _try_add(d.get("token"), d.get("userId") or d.get("user_id"), source=d.get("source", "sky_pool"))
    except Exception:
        pass

    for vdb in vault_dbs:
        try:
            cols = set(vdb.list_collection_names())
        except Exception:
            continue
        if "scanner_tokens" in cols:
            try:
                for d in vdb.scanner_tokens.find({"active": {"$ne": False}}):
                    _try_add(d.get("token"), d.get("user_id") or d.get("userId"), source="scanner_tokens")
            except Exception:
                pass
        if "admin_tokens" in cols:
            try:
                for d in vdb.admin_tokens.find({"active": {"$ne": False}}):
                    _try_add(d.get("token"), d.get("userId") or d.get("id") or d.get("user_id"), source="admin_tokens")
            except Exception:
                pass
    return tokens


def _auto_save_cloud_token(core_db, slug, user_id, jwt_token, owner_name="Student"):
    tok = str(jwt_token or "").strip()
    if len(tok) < 20 or _is_jwt_expired(tok):
        return
    th = _token_hash(tok)
    uid = str(_extract_jwt_uid(tok) or user_id or "").strip()
    try:
        core_db.sky_cloud_tokens.update_one(
            {"token_hash": th},
            {"$set": {
                "token_hash": th, "coaching_slug": slug, "userId": uid,
                "owner_name": owner_name, "label": "Cloud Server",
                "token": tok, "source": "auto_user_login", "active": True,
                "added_at": _now_str(), "ts": _now_ts(),
            }},
            upsert=True,
        )
    except Exception:
        pass


def _is_admin():
    master_keys = {
        k.strip()
        for k in (os.environ.get("ADMIN_MASTER_KEY") or "", os.environ.get("ADMIN_PANEL_KEY") or "")
        if k.strip()
    }
    h_key = (
        request.headers.get("X-Raj-Admin-Key")
        or request.headers.get("X-Admin-Key")
        or request.headers.get("X-Master-Key")
        or ""
    ).strip()
    auth = (request.headers.get("Authorization") or "").strip()
    bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else auth

    if master_keys and (h_key in master_keys or bearer in master_keys):
        return True
    token = bearer or h_key or (request.headers.get("X-Raj-Session") or "").strip() or (request.headers.get("X-Admin-Token") or "").strip()
    if token:
        try:
            core_db, _ = _get_dbs()
            if core_db.admin_sessions.find_one({"token": token, "active": {"$ne": False}}):
                return True
        except Exception:
            pass
    return False


def _admin_guard():
    if not _is_admin():
        return jsonify({"ok": False, "message": "Admin authentication required"}), 401
    return None


def _default_sky_config(slug):
    return {
        "coaching_slug": slug,
        "branding": {
            "app_name": "RWA Sky Portal",
            "logo_url": "",
            "exam_categories": ["RWA SSC EXAMS", "UP POLICE", "RAILWAY EXAMS", "RAJASTHAN EXAMS", "DEFENCE"],
            "apk_install_bar": {
                "enabled": True,
                "text": "Better speed & offline PDFs ke liye RWA Sky App install karein",
                "btn_label": "Install App",
                "apk_url": "",
            },
            "app_share": {
                "enabled": True,
                "share_title": "RWA Sky App",
                "share_url": "",
                "share_message": "🎓 RWA Sky App download karo! Free & Paid Batches, Mock Tests aur PDF Notes ek jagah: {url}",
                "include_ref_param": False,
            },
            "exam_countdown": {"enabled": True, "exam_name": "SSC GD 2027", "target_date": "2027-02-20"},
        },
        "payment_config": {
            "upi1": "", "upi2": "", "mode": "rotate", "currentTurn": 1, "qrLink": "",
            "merchant_name": "RWA Sky Portal",
            "instructions": "Click 'Pay Now with UPI App' or scan QR Code. Payment ke baad 12-Digit UTR / Reference Number niche enter karke Submit karein.",
        },
        "refer_coins": {
            "enabled": True, "coins_per_refer": 50, "new_user_signup_coins": 20,
            "coin_value_inr": 1.0, "max_coin_usage_pct": 100, "require_verified_login": True,
        },
        "backup_popup": {
            "enabled": True, "title": "Backup & Updates Join Karein!",
            "message": "Future updates, backup links aur free PDF notes ke liye hamara WhatsApp aur Telegram channel zaroor join karein.",
            "whatsapp_label": "Join WhatsApp", "whatsapp_url": "https://whatsapp.com/channel/",
            "telegram_label": "Join Telegram", "telegram_url": "https://t.me/",
            "continue_label": "Continue →",
        },
        "join_links": [
            {"id": "tg_main", "label": "Telegram Channel", "subtitle": "Daily PDFs & Backup Alerts", "url": "https://t.me/", "icon": "✈️", "color": "#0284c7", "order": 1, "enabled": True},
            {"id": "wa_main", "label": "WhatsApp Channel", "subtitle": "Instant Class & Updates", "url": "https://whatsapp.com/channel/", "icon": "💬", "color": "#16a34a", "order": 2, "enabled": True},
            {"id": "yt_main", "label": "YouTube Channel", "subtitle": "Free Marathon & Live Classes", "url": "https://youtube.com/", "icon": "▶️", "color": "#dc2626", "order": 3, "enabled": True},
            {"id": "web_main", "label": "Official Website", "subtitle": "All Batches & Notes Portal", "url": "https://", "icon": "🌐", "color": "#2563eb", "order": 4, "enabled": True},
        ],
        "security": {"max_devices_per_user": 2, "watermark_enabled": True, "public_guest_preview": True, "encrypt_api_data": True, "hp11_profile_url": "https://rwaweb-hp11.onrender.com", "course_vault_api_url": "https://rwa-vault-api.uploder122.workers.dev", "login_worker_url": "https://wild-surf-3c1b.miniappr22.workers.dev"},
        "auto_notifications": {"on_course_add": True, "on_course_update": True, "on_test_series_add": True, "on_test_add": True},
        "telegram_alerts": {"enabled": False, "bot_token": "", "admin_chat_id": "", "on_login": True, "on_order": True, "on_support": True, "on_request": True},
        "maintenance": {
            "global_enabled": False, "title": "🚧 App Under Maintenance",
            "message": "Hum system ko upgrade kar rahe hain. Kripya thodi der baad dobara open karein.",
            "eta": "", "user_maintenance_ids": [],
            "user_maintenance_message": "Aapka account temporary maintenance check par hai. Help Support se sampark karein.",
        },
        "version_control": {
            "latest_version_name": "9.1.0", "latest_version_code": 910, "min_version_code": 1,
            "force_update": False, "soft_update": False, "update_url": "",
            "release_notes": "Unified RWA Sky Portal + Dual UPI/QR Purchase + Auto Course Vault & Test Backup!",
        },
        "feature_toggles": {
            "paid_classes": True, "paid_test_series": True, "free_weekly_test": True,
            "pdf_notes": True, "create_test": True, "saved_questions": True, "join_us": True,
            "rank_calculator": True, "flashcards": True, "help_support": True,
            "course_requests": True, "reviews": True,
            "pro_study_vault": True, "target_exam_countdown": True,
            "background_changer": True, "offline_downloads": True,
            "pdf_landscape_mode": True, "friend_challenge": True,
            "weekly_xp_league": True, "share_app_btn": True,
        },
        "updated_at": _now_str(),
    }


def _get_sky_config(core_db, slug):
    doc = core_db.sky_master_config.find_one({"coaching_slug": slug})
    base = _default_sky_config(slug)
    if not doc:
        return base
    out = dict(base)
    for k in (
        "branding", "payment_config", "refer_coins", "backup_popup",
        "security", "auto_notifications", "telegram_alerts",
        "maintenance", "version_control", "feature_toggles",
    ):
        if isinstance(doc.get(k), dict):
            if k == "feature_toggles":
                out[k] = {fk: bool(doc[k].get(fk, fv)) for fk, fv in base[k].items()}
            else:
                out[k] = {**base[k], **doc[k]}
            if k == "branding":
                for subk in ("apk_install_bar", "app_share", "exam_countdown"):
                    if isinstance(doc[k].get(subk), dict):
                        out[k][subk] = {**base[k][subk], **doc[k][subk]}
    if isinstance(doc.get("join_links"), list):
        out["join_links"] = doc["join_links"]
    out["updated_at"] = doc.get("updated_at") or base["updated_at"]
    return out


def _send_admin_tg_alert(core_db, slug, alert_type, text):
    try:
        cfg = _get_sky_config(core_db, slug)
        tg = cfg.get("telegram_alerts") or {}
        if not tg.get("enabled") or not tg.get(f"on_{alert_type}", True):
            return
        bot_tok = str(tg.get("bot_token") or os.environ.get("BOT_TOKEN") or "").strip()
        chat_id = str(tg.get("admin_chat_id") or "").strip()
        if not bot_tok or not chat_id:
            sys_doc = core_db.system_settings.find_one({"_id": "master_config"}) or {}
            chat_id = chat_id or str((sys_doc.get("telegram_core") or {}).get("admin_alert_chat_id") or "").strip()
            if not bot_tok:
                b = core_db.tg_bots.find_one({"active": {"$ne": False}})
                if b:
                    bot_tok = str(b.get("token") or "").strip()
        if bot_tok and chat_id:
            requests.post(
                f"https://api.telegram.org/bot{bot_tok}/sendMessage",
                json={"chat_id": chat_id, "text": text[:3900], "parse_mode": "HTML"},
                timeout=6,
            )
    except Exception:
        pass


def _create_auto_notification(core_db, slug, title, message, action_type, action_id, image_url="", target_type="all", target_user_ids=None, target_course_ids=None):
    doc = {
        "notif_id": f"ntf_{uuid.uuid4().hex[:8]}", "coaching_slug": slug,
        "title": str(title)[:180], "message": str(message)[:2000], "image_url": str(image_url or ""),
        "action_type": str(action_type or "none"), "action_id": str(action_id or ""),
        "action_label": "Open Now →" if action_type in ("course", "test_series", "test", "tab", "url") else "",
        "target_type": str(target_type or "all"),
        "target_user_ids": list(target_user_ids or []), "target_course_ids": list(target_course_ids or []),
        "is_auto": True, "active": True, "created_ts": _now_ts(), "created_at": _now_str(),
    }
    core_db.sky_notifications.insert_one(doc)
    return _clean(doc)


def _fetch_rwa_upstream(coaching, ep_key, fallback_paths, user_token="", user_id="", extra_params=None):
    """
    Exact Old Sky Portal Upstream Fetcher:
    Returns (json_data, auth_rejected_bool).
    """
    api_cfg = (coaching or {}).get("api_config") or {}
    eps = (coaching or {}).get("endpoints") or {}
    ep = eps.get(ep_key) or {}
    base_url = str(api_cfg.get("api_base_url") or RWA_UPSTREAM_BASE).strip().rstrip("/")

    paths = []
    if ep.get("path"):
        paths.append(str(ep["path"]).strip())
    for fp in (fallback_paths or []):
        if fp not in paths:
            paths.append(fp)

    uid_str = str(_extract_jwt_uid(user_token) or user_id or "4756316").strip()
    ctx = {"token": user_token, "uid": uid_str, **(extra_params or {})}

    base_url_enc = quote(base_url + "/", safe="")
    cookie_str = f"base_url={base_url_enc}; Authorization={user_token}; User-ID={uid_str}"

    headers = {
        "Client-Service": "Appx",
        "Auth-Key": "appxapi",
        "source": "website",
        "Device-Type": "",
        "is-safari": "0",
        "Origin": "https://rojgarwithankit.co.in",
        "Referer": "https://rojgarwithankit.co.in/",
        "Cookie": cookie_str,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36",
    }
    for h in (api_cfg.get("default_headers") or []):
        if isinstance(h, dict) and h.get("enabled", True) and h.get("key"):
            val = str(h.get("value") or "")
            for k, v in ctx.items():
                val = val.replace("{" + str(k) + "}", str(v or ""))
            headers[str(h["key"]).strip()] = val
    if user_token:
        ak = str(api_cfg.get("auth_header_key") or "Authorization").strip()
        ap = str(api_cfg.get("auth_header_prefix") or "")
        headers[ak] = f"{ap}{user_token}" if (ap and not user_token.lower().startswith(ap.strip().lower())) else user_token
    headers[str(api_cfg.get("uid_header_key") or "User-ID").strip()] = uid_str

    auth_rejected = False

    def _inspect_json(j):
        nonlocal auth_rejected
        if isinstance(j, dict):
            st = str(j.get("status") or "")
            msg = str(j.get("message") or j.get("msg") or "").lower()
            if st in ("401", "403") or "invalid token" in msg or "unauthorized" in msg or "token expired" in msg:
                auth_rejected = True
                return None
            if j.get("data") or j.get("test_titles"):
                return j
        elif isinstance(j, list) and len(j) > 0:
            return j
        return None

    for raw_p in paths:
        p = raw_p
        for k, v in ctx.items():
            p = p.replace("{" + str(k) + "}", str(v or ""))
        url = p if p.startswith("http") else f"{base_url}/{p.lstrip('/')}"
        if "rozgarapinew.teachx.in" in url:
            continue

        try:
            r = requests.get(url, headers=headers, timeout=9)
            if r.status_code == 401:
                auth_rejected = True
                return None, True
            if r.ok:
                ok_j = _inspect_json(r.json())
                if ok_j is not None:
                    return ok_j, False
                if auth_rejected:
                    return None, True
                continue
        except Exception:
            pass

        try:
            p_url = f"{PROXY_ALL_RAW}{quote(url, safe='')}"
            r = requests.get(p_url, headers=headers, timeout=10)
            if r.status_code == 401:
                auth_rejected = True
                return None, True
            if r.ok:
                ok_j = _inspect_json(r.json())
                if ok_j is not None:
                    return ok_j, False
                if auth_rejected:
                    return None, True
        except Exception:
            pass

        try:
            wbase = RWA_DEDICATED_WORKER
            sep = "&" if "?" in wbase else "?"
            wurl = (
                f"{wbase}{sep}url={quote(url, safe='')}"
                f"&cookie={quote(cookie_str, safe='')}"
                f"&token={quote(user_token, safe='')}"
                f"&uid={quote(uid_str, safe='')}"
                f"&base_url={base_url_enc}"
            )
            r = requests.get(wurl, timeout=10)
            if r.ok:
                ok_j = _inspect_json(r.json())
                if ok_j is not None:
                    return ok_j, False
                if auth_rejected:
                    return None, True
        except Exception:
            continue

    return None, auth_rejected


def _ensure_user_wallet(core_db, slug, user_id, name="", phone="", referred_by=""):
    w = core_db.sky_wallets.find_one({"coaching_slug": slug, "user_id": user_id})
    if w:
        return _clean(w)
    cfg = _get_sky_config(core_db, slug)
    rc = cfg.get("refer_coins") or {}
    my_code = f"RWA{uuid.uuid4().hex[:6].upper()}"
    signup_coins = int(rc.get("new_user_signup_coins") or 0) if rc.get("enabled", True) else 0
    wdoc = {
        "coaching_slug": slug, "user_id": user_id, "user_name": name or "Student", "phone": phone or "",
        "refer_code": my_code, "referred_by_code": "", "coins": signup_coins,
        "total_earned": signup_coins, "total_spent": 0, "referrals_count": 0,
        "created_ts": _now_ts(), "created_at": _now_str(),
    }
    core_db.sky_wallets.insert_one(wdoc)
    if signup_coins > 0:
        core_db.sky_coin_txns.insert_one({
            "txn_id": f"ctx_{uuid.uuid4().hex[:8]}", "coaching_slug": slug, "user_id": user_id,
            "type": "credit", "amount": signup_coins, "reason": "Welcome Signup Coins",
            "created_ts": _now_ts(), "created_at": _now_str(),
        })

    ref_code = str(referred_by or "").strip().upper()
    if ref_code and rc.get("enabled", True) and ref_code != my_code:
        referrer = core_db.sky_wallets.find_one({"coaching_slug": slug, "refer_code": ref_code})
        if referrer and referrer.get("user_id") != user_id:
            reward = max(0, int(rc.get("coins_per_refer") or 50))
            if reward > 0:
                core_db.sky_wallets.update_one(
                    {"coaching_slug": slug, "user_id": referrer["user_id"]},
                    {"$inc": {"coins": reward, "total_earned": reward, "referrals_count": 1}},
                )
                core_db.sky_wallets.update_one({"coaching_slug": slug, "user_id": user_id}, {"$set": {"referred_by_code": ref_code}})
                core_db.sky_coin_txns.insert_one({
                    "txn_id": f"ctx_{uuid.uuid4().hex[:8]}", "coaching_slug": slug, "user_id": referrer["user_id"],
                    "type": "credit", "amount": reward, "reason": f"Referral Reward ({name or user_id} joined)",
                    "created_ts": _now_ts(), "created_at": _now_str(),
                })
                _create_auto_notification(
                    core_db, slug, f"🪙 +{reward} Referral Coins Credited!",
                    f"Aapke dost {name or user_id} ne join kiya. {reward} Coins aapke wallet mein jud gaye hain!",
                    "tab", "refer", target_type="users", target_user_ids=[referrer["user_id"]],
                )
    return _clean(wdoc)


def _get_user_access_map(core_db, slug, uid):
    if not uid:
        return {}
    now = _now_ts()
    out = {}
    for e in core_db.sky_enrollments.find({"coaching_slug": slug, "user_id": uid, "active": {"$ne": False}}):
        exp = int(e.get("expires_ts") or 0)
        if exp == 0 or exp >= now:
            iid = str(e.get("item_id") or "")
            if iid:
                out[iid] = {
                    "item_type": e.get("item_type"),
                    "item_title": e.get("item_title") or iid,
                    "expires_ts": exp,
                    "expires_at": e.get("expires_at") or "Lifetime",
                    "days_left": max(0, int((exp - now) / 86400)) if exp > 0 else 9999,
                }
    return out


def _grant_enrollment(core_db, slug, uid, item_type, item_id, item_title, validity_days):
    now = _now_ts()
    exp_ts = (now + validity_days * 86400) if validity_days > 0 else 0
    exp_str = datetime.fromtimestamp(exp_ts, IST).strftime("%d-%m-%Y") if exp_ts > 0 else "Lifetime"
    if item_type == "combo":
        cb = core_db.sky_combos.find_one({"coaching_slug": slug, "combo_id": item_id}) or {}
        for cid in (cb.get("course_ids") or []):
            _grant_enrollment(core_db, slug, uid, "course", str(cid), item_title, validity_days)
        for sid in (cb.get("test_series_ids") or []):
            _grant_enrollment(core_db, slug, uid, "test_series", str(sid), item_title, validity_days)
    core_db.sky_enrollments.update_one(
        {"coaching_slug": slug, "user_id": uid, "item_type": item_type, "item_id": str(item_id)},
        {"$set": {
            "coaching_slug": slug, "user_id": uid, "item_type": item_type, "item_id": str(item_id),
            "item_title": item_title, "active": True, "validity_days": validity_days,
            "expires_ts": exp_ts, "expires_at": exp_str, "updated_ts": now, "updated_at": _now_str(),
        }},
        upsert=True,
    )
    if item_type == "course":
        core_db.sky_user_progress.update_one(
            {"coaching_slug": slug, "user_id": uid},
            {"$set": {
                "coaching_slug": slug, "user_id": uid,
                f"course_meta.{str(item_id)}.course_name": item_title,
                "updated_at": _now_str(),
            }},
            upsert=True,
        )


def _check_user_ban(core_db, slug, uid, phone=""):
    q_ids = [x for x in (uid, phone) if x]
    if not q_ids:
        return None
    u = core_db.sky_user_moderation.find_one({"coaching_slug": slug, "user_id": {"$in": q_ids}, "is_banned": True})
    if not u:
        return None
    ban_until = int(u.get("ban_until_ts") or 0)
    if ban_until > 0 and ban_until <= _now_ts():
        core_db.sky_user_moderation.update_one({"_id": u["_id"]}, {"$set": {"is_banned": False, "ban_until_ts": 0}})
        return None
    return {
        "banned": True, "permanent": ban_until == 0,
        "until_str": u.get("ban_until_str") or "Permanently Banned",
        "reason": u.get("reason") or "Account suspended by Admin.",
    }


def _compute_sync_revision(core_db, slug, cfg, uid, notif_count, ban_info):
    """Builds a lightweight revision fingerprint so the app auto-syncs immediately on any Admin update."""
    try:
        rules_cnt = core_db.sky_access_rules.count_documents({"coaching_slug": slug})
        latest_rule = core_db.sky_access_rules.find_one({"coaching_slug": slug}, {"updated_ts": 1}, sort=[("updated_ts", DESCENDING)]) or {}

        bnr_q = {"coaching_slug": {"$in": [slug, "global"]}, "enabled": {"$ne": False}}
        bnr_cnt = core_db.sky_banners.count_documents(bnr_q)
        latest_bnr = core_db.sky_banners.find_one(bnr_q, {"created_ts": 1}, sort=[("created_ts", DESCENDING)]) or {}

        cmb_cnt = core_db.sky_combos.count_documents({"coaching_slug": slug, "active": {"$ne": False}})
        latest_cmb = core_db.sky_combos.find_one({"coaching_slug": slug}, {"created_ts": 1}, sort=[("created_ts", DESCENDING)]) or {}

        hub_cnt = core_db.sky_hub_items.count_documents({"coaching_slug": {"$in": [slug, "global"]}, "enabled": {"$ne": False}})
        latest_hub = core_db.sky_hub_items.find_one({"coaching_slug": {"$in": [slug, "global"]}}, {"created_ts": 1}, sort=[("created_ts", DESCENDING)]) or {}

        latest_ntf = core_db.sky_notifications.find_one({"coaching_slug": {"$in": [slug, "global"]}, "active": {"$ne": False}}, {"created_ts": 1}, sort=[("created_ts", DESCENDING)]) or {}

        mc_cnt = core_db.sky_merged_courses.count_documents({"coaching_slug": slug})
        latest_mc = core_db.sky_merged_courses.find_one({"coaching_slug": slug}, {"updated_ts": 1}, sort=[("updated_ts", DESCENDING)]) or {}

        enr_cnt, enr_ts = 0, ""
        if uid:
            enr_q = {"coaching_slug": slug, "user_id": uid, "active": {"$ne": False}}
            enr_cnt = core_db.sky_enrollments.count_documents(enr_q)
            latest_enr = core_db.sky_enrollments.find_one(enr_q, {"updated_ts": 1, "updated_at": 1}, sort=[("updated_ts", DESCENDING)]) or {}
            enr_ts = str(latest_enr.get("updated_ts") or latest_enr.get("updated_at") or "")

        ban_sig = "1" if ban_info else "0"
        return (
            f"{cfg.get('updated_at', '')}|"
            f"r:{rules_cnt}:{latest_rule.get('updated_ts', 0)}|"
            f"b:{bnr_cnt}:{latest_bnr.get('created_ts', 0)}|"
            f"c:{cmb_cnt}:{latest_cmb.get('created_ts', 0)}|"
            f"h:{hub_cnt}:{latest_hub.get('created_ts', 0)}|"
            f"n:{notif_count}:{latest_ntf.get('created_ts', 0)}|"
            f"m:{mc_cnt}:{latest_mc.get('updated_ts', 0)}|"
            f"e:{enr_cnt}:{enr_ts}|ban:{ban_sig}"
        )
    except Exception:
        return f"{cfg.get('updated_at', '')}|{notif_count}"


# =========================================================================
# 0. LIVE HEALTH CHECK & CLOUD TOKEN POOL
# =========================================================================
@bp_rwa_sky.route("/api/v1/sky/health", methods=["GET"])
def sky_health():
    try:
        core_db, base_c = _get_dbs()
        vdbs = _get_all_vault_dbs(core_db, base_c)
        toks = _collect_cloud_tokens(core_db, vdbs, "rwa", include_expired=False)
        return jsonify({
            "ok": True, "engine": "bp_rwa_sky", "status": "live",
            "primary_proxy": PROXY_ALL_RAW,
            "connected_vault_dbs": [d.name for d in vdbs],
            "active_cloud_tokens": len(toks), "time": _now_str(),
        })
    except Exception as e:
        return jsonify({"ok": True, "engine": "bp_rwa_sky", "status": "live", "db_warn": str(e), "time": _now_str()})


@bp_rwa_sky.route("/api/v1/sky/<slug>/cloud-tokens", methods=["GET"])
def sky_public_cloud_tokens(slug):
    try:
        core_db, base_c = _get_dbs()
        vdbs = _get_all_vault_dbs(core_db, base_c)
        toks = _collect_cloud_tokens(core_db, vdbs, slug, include_expired=False)
        return jsonify({
            "ok": True,
            "count": len(toks),
            "tokens": [{"userId": t["userId"], "id": t["id"], "label": "Cloud Server", "token": t["token"]} for t in toks],
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e), "tokens": []}), 500


# =========================================================================
# 1. BOOTSTRAP (WITH LIVE sync_rev) + SESSION REGISTER
# =========================================================================
@bp_rwa_sky.route("/api/v1/sky/<slug>/bootstrap", methods=["GET"])
def sky_bootstrap(slug):
    try:
        core_db, _ = _get_dbs()
        uid = (request.args.get("user_id") or "").strip()
        phone = (request.args.get("phone") or "").strip()
        device_id = (request.args.get("device_id") or "").strip()
        try:
            cur_ver = int(request.args.get("version_code") or 910)
        except Exception:
            cur_ver = 910

        cfg = _get_sky_config(core_db, slug)
        maint = cfg["maintenance"]
        ver = cfg["version_control"]
        sec = cfg["security"]

        ban_info = _check_user_ban(core_db, slug, uid, phone)

        device_kicked = False
        if uid:
            core_db.sky_user_activity.update_one(
                {"coaching_slug": slug, "user_id": uid},
                {"$set": {"last_active_ts": _now_ts(), "last_active_at": _now_str(), "phone": phone}},
                upsert=True,
            )
            if device_id:
                max_dev = max(1, int(sec.get("max_devices_per_user") or 2))
                act = core_db.sky_user_sessions.find_one({"coaching_slug": slug, "user_id": uid})
                if act:
                    devs = [d for d in (act.get("devices") or []) if d.get("device_id")]
                    if devs and all(d["device_id"] != device_id for d in devs) and len(devs) >= max_dev:
                        device_kicked = True

        u_maint_ids = {str(x).strip() for x in (maint.get("user_maintenance_ids") or []) if str(x).strip()}
        is_u_maint = bool((uid and uid in u_maint_ids) or (phone and phone in u_maint_ids))
        maint_active = bool(maint.get("global_enabled")) or is_u_maint
        maint_msg = maint.get("user_maintenance_message") if (is_u_maint and not maint.get("global_enabled")) else maint.get("message")

        latest_c = int(ver.get("latest_version_code") or 910)
        min_c = int(ver.get("min_version_code") or 1)
        upd_url = str(ver.get("update_url") or "").strip()
        has_url = upd_url.startswith("http")
        is_outdated = has_url and (cur_ver < latest_c)

        need_force = is_outdated and (bool(ver.get("force_update")) or (cur_ver < min_c))
        need_soft = is_outdated and (not need_force)

        join_links = sorted([x for x in (cfg.get("join_links") or []) if x.get("enabled", True)], key=lambda x: int(x.get("order", 99)))
        notif_count = core_db.sky_notifications.count_documents({"coaching_slug": {"$in": [slug, "global"]}, "active": {"$ne": False}})
        sync_rev = _compute_sync_revision(core_db, slug, cfg, uid, notif_count, ban_info)

        return jsonify({
            "ok": True,
            "coaching_slug": slug,
            "branding": cfg["branding"],
            "feature_toggles": cfg["feature_toggles"],
            "backup_popup": cfg["backup_popup"],
            "join_links": join_links,
            "payment_config": cfg["payment_config"],
            "refer_coins": cfg["refer_coins"],
            "security": sec,
            "ban_info": ban_info,
            "device_kicked": device_kicked,
            "maintenance": {
                "active": maint_active,
                "scope": "user" if is_u_maint else "global",
                "title": maint.get("title") or "🚧 Maintenance Mode",
                "message": maint_msg or "System upgrade chal raha hai.",
                "eta": maint.get("eta") or "",
            },
            "version": {
                "latest_version_name": ver.get("latest_version_name", "9.1.0"),
                "latest_version_code": latest_c,
                "min_version_code": min_c,
                "force_update": need_force,
                "soft_update": need_soft,
                "update_url": upd_url,
                "release_notes": ver.get("release_notes", ""),
            },
            "notif_count": notif_count,
            "sync_rev": sync_rev,
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500

@bp_rwa_sky.route("/api/v1/sky/<slug>/session-register", methods=["POST"])
def sky_session_register(slug):
    try:
        core_db, _ = _get_dbs()
        body = request.get_json(silent=True) or {}
        uid = str(body.get("user_id") or "").strip()
        if not uid:
            return jsonify({"ok": False, "message": "user_id required"}), 400
        name = str(body.get("name") or "Student").strip()
        phone = str(body.get("phone") or "").strip()
        device_id = str(body.get("device_id") or f"dev_{uuid.uuid4().hex[:8]}").strip()
        device_info = str(body.get("device_info") or "Web/Android")[:100]
        ref_code = str(body.get("referred_by") or "").strip()
        jwt_tok = str(body.get("jwt_token") or body.get("token") or "").strip()

        ban_info = _check_user_ban(core_db, slug, uid, phone)
        if ban_info:
            return jsonify({"ok": False, "banned": True, "message": f"Account banned ({ban_info['until_str']})"}), 403

        cfg = _get_sky_config(core_db, slug)
        max_dev = max(1, int((cfg.get("security") or {}).get("max_devices_per_user") or 2))

        sess = core_db.sky_user_sessions.find_one({"coaching_slug": slug, "user_id": uid}) or {}
        devs = [d for d in (sess.get("devices") or []) if d.get("device_id") != device_id]
        devs.append({"device_id": device_id, "info": device_info, "login_at": _now_str(), "ts": _now_ts()})
        devs = devs[-max_dev:]

        core_db.sky_user_sessions.update_one(
            {"coaching_slug": slug, "user_id": uid},
            {"$set": {"coaching_slug": slug, "user_id": uid, "name": name, "phone": phone, "devices": devs, "updated_at": _now_str()}},
            upsert=True,
        )
        core_db.sky_user_activity.update_one(
            {"coaching_slug": slug, "user_id": uid},
            {"$set": {"coaching_slug": slug, "user_id": uid, "name": name, "phone": phone, "last_active_ts": _now_ts(), "last_active_at": _now_str()}},
            upsert=True,
        )
        rwa_ck = str(body.get("rwa_cookies") or "").strip()
        prof_lock = {"coaching_slug": slug, "user_id": uid, "device_id": device_id, "updated_at": _now_str()}
        if rwa_ck:
            prof_lock["has_refresh_cookie"] = ("rwa_app_refresh=" in rwa_ck)
            prof_lock["cookie_synced_at"] = _now_str()
        core_db.sky_profiles.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": prof_lock}, upsert=True)
        if jwt_tok:
            _save_user_token_and_sync(core_db, slug, uid, phone, name, jwt_tok)

        wallet = _ensure_user_wallet(core_db, slug, uid, name, phone, ref_code)
        _send_admin_tg_alert(
            core_db, slug, "login",
            f"╭─── <b>👤 STUDENT LOGIN</b> ───╮\n"
            f"│ 🏫 Portal: <code>{slug}</code>\n"
            f"│ 👤 Name: <b>{name}</b>\n"
            f"│ 📱 Phone/ID: <code>{phone or uid}</code>\n"
            f"│ 💻 Device: {device_info}\n"
            f"│ 🕒 Time: {_now_str()}\n"
            f"╰────────────────────────╯",
        )
        return jsonify({"ok": True, "device_id": device_id, "active_devices": len(devs), "wallet": wallet})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


# =========================================================================
# 2. PAID COURSES (AUTO COURSE VAULT + USER'S LIVE RWA + AUTO-MERGED USERS)
# =========================================================================
def _read_vault_courses_from_db(vdb, slug):
    found = []
    try:
        cols = set(vdb.list_collection_names())
    except Exception:
        return found

    for col_name in ("courses", "vault_courses", "batches"):
        if col_name not in cols:
            continue
        q = {} if slug in ("rwa", "all", "global") else {
            "$or": [
                {"coaching_slug": slug},
                {"coaching_slug": {"$in": [None, "", "rwa", "global"]}},
                {"coaching_slug": {"$exists": False}},
            ]
        }
        for c in vdb[col_name].find(q):
            if str(c.get("publish_status") or "").upper() == "DRAFT":
                continue
            cid = str(c.get("course_id") or c.get("batch_id") or c.get("id") or "").strip()
            if not cid:
                continue
            vid_count = 0
            cid_vals = _id_variants(cid)
            for lcol in ("lectures", "vault_lectures", "videos", "classes"):
                if lcol in cols:
                    try:
                        vid_count = vdb[lcol].count_documents({"$or": [{"course_id": {"$in": cid_vals}}, {"batch_id": {"$in": cid_vals}}]})
                        if vid_count > 0:
                            break
                    except Exception:
                        pass
            found.append({
                "course_id": cid,
                "course_name": c.get("course_name") or c.get("title") or c.get("name") or f"Batch #{cid}",
                "category": c.get("category") or c.get("exam_name") or "Course Vault",
                "exam_logo": _extract_best_banner(c),
                "price_inr": float(c.get("price_inr") or c.get("price") or 0),
                "is_paid": bool(c.get("is_paid", True)),
                "total_videos": int(vid_count or c.get("total_videos") or 0),
                "test_series_id": str(c.get("test_series_id") or ""),
                "source": "vault_archiver",
                "created_ts": int(c.get("created_ts") or c.get("ts") or 0),
            })
    return found


@bp_rwa_sky.route("/api/v1/sky/<slug>/paid-courses", methods=["GET"])
def sky_paid_courses(slug):
    try:
        core_db, base_course_dbs = _get_dbs()
        vault_dbs = _get_all_vault_dbs(core_db, base_course_dbs)
        user_token = (request.headers.get("X-User-Token") or request.args.get("token") or "").strip()
        uid = (request.args.get("user_id") or "").strip()

        did = (request.args.get("device_id") or "").strip()
        rules_map = {str(r["item_id"]): _clean(r) for r in core_db.sky_access_rules.find({"coaching_slug": slug, "item_type": "course"})}
        enrolled_map = _get_user_access_map(core_db, slug, uid)
        if uid:
            now_t = _now_ts()
            pq = {"coaching_slug": slug, "user_id": uid, "expires_ts": {"$gt": now_t}}
            if did:
                pq["device_id"] = did
            for sp in core_db.sky_shortener_passes.find(pq):
                sc = str(sp.get("pass_scope") or "")
                sp_info = {"item_type": "shortener", "expires_ts": int(sp.get("expires_ts") or 0), "expires_at": sp.get("expires_at") or "24h Pass", "days_left": 1, "is_shortener_pass": True}
                if sc == "global":
                    enrolled_map["__shortener_global__"] = sp_info
                elif sc.startswith("course:"):
                    enrolled_map[sc.split(":", 1)[1]] = sp_info
        cloud_tokens = _collect_cloud_tokens(core_db, vault_dbs, slug, include_expired=False)

        vault_map = {}
        for vdb in vault_dbs:
            for item in _read_vault_courses_from_db(vdb, slug):
                cid = item["course_id"]
                if cid in vault_map and vault_map[cid]["total_videos"] >= item["total_videos"]:
                    continue
                rule = rules_map.get(cid) or {}
                mode = str(rule.get("access_mode") or "free").lower()
                enr = enrolled_map.get(cid) or (enrolled_map.get("__shortener_global__") if mode == "shortener" else None)
                vault_map[cid] = {
                    **item,
                    "price_inr": float(rule.get("price_inr") if rule.get("price_inr") is not None else item["price_inr"]),
                    "mrp_inr": float(rule.get("mrp_inr") or 0),
                    "validity_days": int(rule.get("validity_days") or 365),
                    "access_mode": mode,
                    "demo_count": int(rule.get("demo_count") or 5),
                    "flash_sale_ends_ts": int(rule.get("flash_sale_ends_ts") or 0),
                    "flash_sale_label": str(rule.get("flash_sale_label") or ""),
                    "is_enrolled": bool(enr) or mode == "free",
                    "enrollment": enr,
                }

        coaching = core_db.coachings.find_one({"slug": slug}) or {}
        live_synced = 0
        user_token_status = "missing"
        if user_token:
            if _is_jwt_expired(user_token):
                user_token_status = "expired"
            else:
                t_uid = _extract_jwt_uid(user_token) or uid or "4756316"
                raw, rejected = _fetch_rwa_upstream(
                    coaching, "my_courses",
                    ["/get/mycourseweb?userid={uid}", "/get/mycourse?userid={uid}"],
                    user_token, t_uid,
                )
                user_token_status = "expired" if rejected else "valid"
                items = []
                if isinstance(raw, dict):
                    d = raw.get("data")
                    items = d if isinstance(d, list) else (d.get("courses") or d.get("my_courses") or d.get("list") or [] if isinstance(d, dict) else [])
                elif isinstance(raw, list):
                    items = raw
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    cid = str(it.get("id") or it.get("course_id") or it.get("batch_id") or "").strip()
                    if not cid:
                        continue
                    _upsert_merged_course(core_db, slug, it, owner_uid=uid or t_uid, source="live_server")
                    live_synced += 1
                    title = it.get("course_name") or it.get("title") or it.get("name") or f"Batch #{cid}"
                    logo = _extract_best_banner(it)
                    if cid in vault_map:
                        vault_map[cid]["source"] = "vault_and_live"
                        vault_map[cid]["is_enrolled"] = True
                        vault_map[cid]["user_owned_live"] = True
                        if not vault_map[cid]["exam_logo"] and logo:
                            vault_map[cid]["exam_logo"] = logo
                    else:
                        vault_map[cid] = {
                            "course_id": cid, "course_name": title,
                            "category": it.get("exam_name") or it.get("category") or "My RWA Paid Batch",
                            "exam_logo": logo, "price_inr": float(it.get("price") or 0), "mrp_inr": 0,
                            "validity_days": 365, "access_mode": "free", "demo_count": 5,
                            "flash_sale_ends_ts": 0, "flash_sale_label": "",
                            "is_enrolled": True, "user_owned_live": True,
                            "enrollment": {"expires_at": "RWA Account Active", "days_left": 365},
                            "total_videos": int(it.get("total_videos") or it.get("video_count") or 0),
                            "test_series_id": str(it.get("test_series_id") or ""),
                            "source": "live_server", "created_ts": _now_ts(),
                        }

        _merge_saved_courses_into_map(core_db, slug, vault_map, rules_map, enrolled_map)
        combos = [_clean(cb) for cb in core_db.sky_combos.find({"coaching_slug": slug, "active": {"$ne": False}}).sort("created_ts", DESCENDING)]
        courses = sorted(vault_map.values(), key=lambda x: (1 if x.get("user_owned_live") else 0, int(x.get("created_ts") or 0)), reverse=True)
        return jsonify({
            "ok": True,
            "total": len(courses),
            "live_synced": live_synced,
            "user_token_status": user_token_status,
            "cloud_tokens": [{"userId": t["userId"], "id": t["id"], "label": "Cloud Server", "token": t["token"]} for t in cloud_tokens],
            "access_rules": rules_map,
            "enrollments": enrolled_map,
            "courses": courses,
            "combos": combos,
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/vault-course/<course_id>/tree", methods=["GET"])
def sky_vault_course_tree(slug, course_id):
    try:
        core_db, base_course_dbs = _get_dbs()
        vault_dbs = _get_all_vault_dbs(core_db, base_course_dbs)
        cid_vals = _id_variants(course_id)
        subjects, topics, lectures = [], [], []
        seen_sub, seen_top, seen_lec = set(), set(), set()

        for vdb in vault_dbs:
            try:
                cols = set(vdb.list_collection_names())
            except Exception:
                continue
            q = {"$or": [{"course_id": {"$in": cid_vals}}, {"batch_id": {"$in": cid_vals}}]}
            for scol in ("subjects", "vault_subjects"):
                if scol in cols:
                    for s in vdb[scol].find(q):
                        sid = str(s.get("subject_id") or s.get("subjectid") or s.get("id") or "")
                        if sid and sid not in seen_sub:
                            seen_sub.add(sid)
                            subjects.append({
                                "subject_id": sid,
                                "subject_name": s.get("subject_name") or s.get("name") or f"Subject {sid}",
                                "subject_logo": _normalize_media_url(s.get("drive_logo_url") or s.get("subject_logo") or ""),
                            })
            for tcol in ("topics", "vault_topics"):
                if tcol in cols:
                    for t in vdb[tcol].find(q):
                        tid = str(t.get("topic_id") or t.get("topicid") or t.get("id") or "")
                        if tid and tid not in seen_top:
                            seen_top.add(tid)
                            topics.append({
                                "topic_id": tid,
                                "subject_id": str(t.get("subject_id") or t.get("subjectid") or ""),
                                "topic_name": t.get("topic_name") or t.get("name") or f"Topic {tid}",
                            })
            for lcol in ("lectures", "vault_lectures", "videos", "classes"):
                if lcol in cols:
                    for l in vdb[lcol].find(q).limit(2500):
                        lid = str(l.get("lecture_id") or l.get("video_id") or l.get("id") or "")
                        if lid and lid not in seen_lec:
                            seen_lec.add(lid)
                            yt = str(l.get("yt_video_id") or l.get("youtube_id") or "").strip()
                            src = str(l.get("source_video_url") or l.get("video_url") or l.get("file_link") or "").strip()
                            p1 = str(l.get("drive_pdf1_id") or l.get("source_pdf1_url") or l.get("pdf_link") or "").strip()
                            p2 = str(l.get("drive_pdf2_id") or l.get("source_pdf2_url") or l.get("pdf_link2") or "").strip()
                            lectures.append({
                                "lecture_id": lid,
                                "subject_id": str(l.get("subject_id") or l.get("subjectid") or ""),
                                "subject_name": l.get("subject_name") or "",
                                "topic_id": str(l.get("topic_id") or l.get("topicid") or ""),
                                "topic_name": l.get("topic_name") or "",
                                "seq_index": int(l.get("seq_index") or 0),
                                "seq_code": str(l.get("seq_code") or "").zfill(3) if l.get("seq_code") else str(len(lectures) + 1).zfill(3),
                                "title": l.get("title") or l.get("Title") or f"Class #{lid}",
                                "date_and_time": l.get("date_and_time") or l.get("created_at") or "",
                                "thumbnail": _normalize_media_url(l.get("drive_thumb_url") or l.get("source_thumb") or l.get("thumbnail") or ""),
                                "stream_type": "youtube" if yt else "hls",
                                "stream_source": yt if yt else src,
                                "pdf1_url": (f"https://drive.google.com/file/d/{p1}/preview" if (p1 and not p1.startswith("http")) else p1),
                                "pdf2_url": (f"https://drive.google.com/file/d/{p2}/preview" if (p2 and not p2.startswith("http")) else p2),
                            })

        lectures.sort(key=lambda x: (x["seq_index"], x["lecture_id"]))
        return jsonify({"ok": True, "subjects": subjects, "topics": topics, "lectures": lectures})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


# =========================================================================
# 3. PAID & FREE TEST SERIES (LIVE RWA SERVER + MONGODB BACKUP AUTO-MERGE!)
# =========================================================================
@bp_rwa_sky.route("/api/v1/sky/<slug>/paid-tests", methods=["GET"])
def sky_paid_tests(slug):
    try:
        core_db, base_course_dbs = _get_dbs()
        vault_dbs = _get_all_vault_dbs(core_db, base_course_dbs)
        user_token = (request.headers.get("X-User-Token") or request.args.get("token") or "").strip()
        uid = (request.args.get("user_id") or "").strip()
        mode_q = (request.args.get("mode") or "all").strip().lower()
        coaching = core_db.coachings.find_one({"slug": slug}) or {}

        active_tok = user_token if (user_token and not _is_jwt_expired(user_token)) else ""
        active_uid = _extract_jwt_uid(active_tok) or uid
        if not active_tok:
            pool = _collect_cloud_tokens(core_db, vault_dbs, slug, include_expired=False)
            if pool:
                active_tok = pool[0]["token"]
                active_uid = pool[0]["userId"] or active_uid

        did = (request.args.get("device_id") or "").strip()
        rules_map = {str(r["item_id"]): _clean(r) for r in core_db.sky_access_rules.find({"coaching_slug": slug, "item_type": "test_series"})}
        enrolled_map = _get_user_access_map(core_db, slug, uid)
        if uid:
            now_t = _now_ts()
            pq = {"coaching_slug": slug, "user_id": uid, "expires_ts": {"$gt": now_t}}
            if did:
                pq["device_id"] = did
            for sp in core_db.sky_shortener_passes.find(pq):
                sc = str(sp.get("pass_scope") or "")
                sp_info = {"item_type": "shortener", "expires_ts": int(sp.get("expires_ts") or 0), "expires_at": sp.get("expires_at") or "24h Pass", "days_left": 1, "is_shortener_pass": True}
                if sc == "global":
                    enrolled_map["__shortener_global__"] = sp_info
                elif sc.startswith("test_series:"):
                    enrolled_map[sc.split(":", 1)[1]] = sp_info

        series_map = {}
        live_ok = False

        ep_prefix = "/get/quiz_test_series?start=" if mode_q == "free" else "/get/test_series?start="
        ep_suffix = "&exam_id=" if mode_q == "free" else "&search=&client_api_url=&exam_id="
        for start_off in (0, 10, 20):
            raw, _ = _fetch_rwa_upstream(coaching, "", [f"{ep_prefix}{start_off}{ep_suffix}"], active_tok, active_uid)
            if not raw:
                break
            items = raw.get("data") if isinstance(raw, dict) else raw
            if isinstance(items, dict):
                items = items.get("test_series") or items.get("list") or items.get("items") or []
            if not isinstance(items, list) or not items:
                break
            live_ok = True
            for it in items:
                if not isinstance(it, dict):
                    continue
                sid = str(it.get("id") or it.get("series_id") or it.get("test_series_id") or "").strip()
                if not sid:
                    continue
                doc = {
                    "series_id": sid, "coaching_slug": slug,
                    "title": it.get("title") or it.get("name") or f"Test Series #{sid}",
                    "category": it.get("category") or it.get("exam_name") or ("Free Weekly Test" if mode_q == "free" else "Paid Test Series"),
                    "banner": _extract_best_banner(it),
                    "total_tests": int(it.get("paidtest") or it.get("total_tests") or it.get("test_count") or 0),
                    "price_inr": 0.0 if mode_q == "free" else float(it.get("offer_price") or it.get("price") or 0),
                    "source": "live_server",
                    "is_enrolled": True if mode_q == "free" else False,
                    "updated_ts": _now_ts(), "updated_at": _now_str(),
                }
                series_map[sid] = doc
                core_db.sky_test_series_backup.update_one(
                    {"coaching_slug": slug, "series_id": sid},
                    {"$set": doc, "$setOnInsert": {"created_ts": _now_ts(), "created_at": _now_str()}},
                    upsert=True,
                )

        if mode_q != "free":
            for bdoc in core_db.sky_test_series_backup.find({"coaching_slug": slug}):
                sid = str(bdoc.get("series_id") or "")
                if sid and sid not in series_map:
                    clean = _clean(bdoc)
                    clean["banner"] = _normalize_media_url(clean.get("banner") or "")
                    clean["source"] = "mongodb_backup"
                    clean["restored_from_backup"] = True
                    series_map[sid] = clean

            for vdb in vault_dbs:
                try:
                    cols = set(vdb.list_collection_names())
                except Exception:
                    continue
                for scol in ("vault_series", "test_series", "vault_test_series"):
                    if scol not in cols:
                        continue
                    for sd in vdb[scol].find({}).limit(400):
                        sid = str(sd.get("series_id") or sd.get("id") or sd.get("examName") or "").strip()
                        if sid and sid not in series_map:
                            series_map[sid] = {
                                "series_id": sid, "coaching_slug": slug,
                                "title": sd.get("title") or sd.get("name") or sd.get("examName") or f"Series #{sid}",
                                "category": sd.get("category") or "MongoDB Vault Backup",
                                "banner": _extract_best_banner(sd),
                                "total_tests": int(sd.get("saved_tests_count") or sd.get("paidtest") or sd.get("total_tests") or 0),
                                "price_inr": float(sd.get("offer_price") or sd.get("price") or sd.get("basePrice") or 0),
                                "source": "mongodb_backup", "restored_from_backup": True,
                                "updated_ts": int(sd.get("ts") or sd.get("updated_ts") or 0),
                            }

        for sid, sdoc in series_map.items():
            rule = rules_map.get(sid) or {}
            mode = str(rule.get("access_mode") or "free").lower()
            enr = enrolled_map.get(sid) or enrolled_map.get(sdoc.get("title", "")) or (enrolled_map.get("__shortener_global__") if mode == "shortener" else None)
            sdoc["access_mode"] = mode
            sdoc["demo_count"] = int(rule.get("demo_count") or 5)
            sdoc["price_inr"] = float(rule.get("price_inr") if rule.get("price_inr") is not None else sdoc.get("price_inr", 0))
            sdoc["validity_days"] = int(rule.get("validity_days") or 365)
            sdoc["flash_sale_ends_ts"] = int(rule.get("flash_sale_ends_ts") or 0)
            sdoc["is_enrolled"] = bool(enr) or mode == "free" or (mode_q == "free")
            sdoc["enrollment"] = enr

        cbt_exams = []
        seen_eids = set()
        for idx, ex in enumerate(core_db.cbt_exams.find({"coaching_slug": {"$in": [slug, "global"]}, "publish_status": {"$ne": "DRAFT"}}).sort("created_ts", DESCENDING)):
            eid = str(ex.get("exam_id") or "")
            if not eid or eid in seen_eids:
                continue
            seen_eids.add(eid)
            sid = str(ex.get("series_id") or ex.get("category") or "general_cbt")
            rule = rules_map.get(eid) or rules_map.get(sid) or {}
            mode = str(rule.get("access_mode") or ("paid" if ex.get("is_paid") else "free")).lower()
            enr = enrolled_map.get(eid) or enrolled_map.get(sid) or enrolled_map.get(ex.get("title", ""))
            demo_n = int(rule.get("demo_count") or 5)
            unlocked = bool(enr) or mode == "free" or (mode == "demo" and idx < demo_n)
            cbt_exams.append({
                "exam_id": eid, "series_id": sid, "title": ex.get("title"),
                "category": ex.get("category") or "TCS CBT Test",
                "duration_mins": ex.get("duration_mins", 60),
                "marks_pos": ex.get("marks_pos", 2.0), "marks_neg": ex.get("marks_neg", 0.25),
                "sections_count": len(ex.get("sections") or []) or 1,
                "access_mode": mode, "demo_count": demo_n,
                "price_inr": float(rule.get("price_inr") if rule.get("price_inr") is not None else (ex.get("price_inr") or 0)),
                "is_unlocked": unlocked, "is_demo_free": (mode == "demo" and idx < demo_n and not bool(enr)),
                "source": "raj_cbt_vault", "created_ts": int(ex.get("created_ts") or 0),
            })

        return jsonify({
            "ok": True, "live_server_online": live_ok,
            "test_series": sorted(series_map.values(), key=lambda x: int(x.get("updated_ts") or x.get("created_ts") or 0), reverse=True),
            "cbt_exams": cbt_exams,
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/vault-test-folders/<series_id>", methods=["GET"])
def sky_vault_test_folders(slug, series_id):
    try:
        core_db, base_course_dbs = _get_dbs()
        vault_dbs = _get_all_vault_dbs(core_db, base_course_dbs)
        user_token = (request.headers.get("X-User-Token") or request.args.get("token") or "").strip()
        uid = (request.args.get("user_id") or "").strip()
        coaching = core_db.coachings.find_one({"slug": slug}) or {}

        active_tok = user_token if (user_token and not _is_jwt_expired(user_token)) else ""
        active_uid = _extract_jwt_uid(active_tok) or uid
        if not active_tok:
            pool = _collect_cloud_tokens(core_db, vault_dbs, slug, include_expired=False)
            if pool:
                active_tok, active_uid = pool[0]["token"], pool[0]["userId"]

        folders, seen = [], set()
        raw, _ = _fetch_rwa_upstream(coaching, "", [f"/get/testseries_subjects?testseries_id={series_id}"], active_tok, active_uid)
        if isinstance(raw, dict) and isinstance(raw.get("data"), list):
            for f in raw["data"]:
                sub_id = str(f.get("subjectid") or f.get("subject_id") or "-1").strip()
                if sub_id and sub_id not in seen:
                    seen.add(sub_id)
                    folders.append({
                        "series_id": str(series_id), "subject_id": sub_id,
                        "subject_name": f.get("subject_name") or f.get("name") or f"Folder #{sub_id}",
                        "subject_logo": _normalize_media_url(f.get("subject_logo") or ""),
                        "source": "live_server",
                    })

        sid_vals = _id_variants(series_id)
        for vdb in vault_dbs:
            try:
                if "vault_folders" not in vdb.list_collection_names():
                    continue
                for f in vdb.vault_folders.find({"series_id": {"$in": sid_vals}}):
                    sub_id = str(f.get("subject_id") or f.get("subjectid") or "-1").strip()
                    if sub_id and sub_id not in seen:
                        seen.add(sub_id)
                        c = _clean(f)
                        c["source"] = "mongodb_backup"
                        folders.append(c)
            except Exception:
                continue
        return jsonify({"ok": True, "folders": folders})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/vault-test-titles/<series_id>", methods=["GET"])
def sky_vault_test_titles(slug, series_id):
    try:
        core_db, base_course_dbs = _get_dbs()
        vault_dbs = _get_all_vault_dbs(core_db, base_course_dbs)
        user_token = (request.headers.get("X-User-Token") or request.args.get("token") or "").strip()
        uid = (request.args.get("user_id") or "4756316").strip()
        sub_id = (request.args.get("subject_id") or "-1").strip()
        coaching = core_db.coachings.find_one({"slug": slug}) or {}

        active_tok = user_token if (user_token and not _is_jwt_expired(user_token)) else ""
        active_uid = _extract_jwt_uid(active_tok) or uid
        if not active_tok:
            pool = _collect_cloud_tokens(core_db, vault_dbs, slug, include_expired=False)
            if pool:
                active_tok, active_uid = pool[0]["token"], pool[0]["userId"]

        tests, seen = [], set()
        raw, _ = _fetch_rwa_upstream(
            coaching, "",
            [
                f"/get/test_titlev2?testseriesid={series_id}&subject_id={sub_id}&chapter_id=-1&userid={active_uid}&search=&start=-1",
                f"/get/test_titlev2?testseriesid={series_id}&subject_id={sub_id}&userid={active_uid}&search=&start=-1",
            ],
            active_tok, active_uid,
        )
        live_arr = (raw.get("data") or raw.get("test_titles") or []) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        for t in (live_arr or []):
            if not isinstance(t, dict):
                continue
            tid = str(t.get("id") or t.get("test_id") or "").strip()
            if tid and tid not in seen:
                seen.add(tid)
                tests.append({**t, "test_id": tid, "id": tid, "series_id": str(series_id), "subject_id": sub_id, "source": "live_server"})

        sid_vals = _id_variants(series_id)
        q = {"series_id": {"$in": sid_vals}}
        if sub_id and sub_id != "-1":
            q["subject_id"] = {"$in": _id_variants(sub_id)}
        for vdb in vault_dbs:
            try:
                if "vault_test_titles" not in vdb.list_collection_names():
                    continue
                for t in vdb.vault_test_titles.find(q):
                    tid = str(t.get("test_id") or t.get("id") or "").strip()
                    if tid and tid not in seen:
                        seen.add(tid)
                        c = _clean(t)
                        c["source"] = "mongodb_backup"
                        tests.append(c)
            except Exception:
                continue
        return jsonify({"ok": True, "tests": tests})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/vault-test-data/<test_id>", methods=["GET"])
def sky_vault_test_data(slug, test_id):
    try:
        core_db, base_course_dbs = _get_dbs()
        vault_dbs = _get_all_vault_dbs(core_db, base_course_dbs)
        tid_vals = _id_variants(test_id)
        for vdb in vault_dbs:
            try:
                if "vault_test_data" not in vdb.list_collection_names():
                    continue
                doc = vdb.vault_test_data.find_one({"test_id": {"$in": tid_vals}})
                if doc:
                    return jsonify({"ok": True, "source": "mongodb_backup", "test_data": _clean(doc)})
            except Exception:
                continue
        return jsonify({"ok": False, "message": "Test backup not found in Vault"}), 404
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


# =========================================================================
# 4. PURCHASE ENGINE (DUAL UPI, QR, COUPON, REFER COINS, UTR & CODES)
# =========================================================================
@bp_rwa_sky.route("/api/v1/sky/<slug>/upi-next", methods=["POST"])
def sky_upi_next(slug):
    try:
        core_db, _ = _get_dbs()
        body = request.get_json(silent=True) or {}
        rotate_turn = bool(body.get("rotate", True))
        cfg = _get_sky_config(core_db, slug)
        pc = cfg["payment_config"]
        upi1, upi2 = str(pc.get("upi1") or "").strip(), str(pc.get("upi2") or "").strip()
        mode = str(pc.get("mode") or "rotate").lower()
        turn = int(pc.get("currentTurn") or 1)

        if mode == "upi1" or not upi2:
            final_upi, label = upi1, "UPI_1"
        elif mode == "upi2" or not upi1:
            final_upi, label = upi2, "UPI_2"
        else:
            final_upi = upi1 if turn == 1 else upi2
            label = "UPI_1" if turn == 1 else "UPI_2"
            if rotate_turn:
                core_db.sky_master_config.update_one(
                    {"coaching_slug": slug},
                    {"$set": {"payment_config.currentTurn": 2 if turn == 1 else 1}},
                    upsert=True,
                )
        return jsonify({
            "ok": True, "upi_id": final_upi, "upi_label": label,
            "qr_link": str(pc.get("qrLink") or "").strip(),
            "merchant_name": pc.get("merchant_name") or "RWA Sky Portal",
            "instructions": pc.get("instructions") or "",
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/coupon/apply", methods=["POST"])
def sky_apply_coupon(slug):
    try:
        core_db, _ = _get_dbs()
        body = request.get_json(silent=True) or {}
        code = str(body.get("code") or "").strip().upper()
        base_price = max(0.0, float(body.get("base_price") or 0))
        item_id = str(body.get("item_id") or "").strip()
        item_title = str(body.get("item_title") or "").strip()
        if not code:
            return jsonify({"ok": False, "message": "Enter coupon code"}), 400

        cp = core_db.sky_coupons.find_one({"coaching_slug": {"$in": [slug, "global"]}, "code": code, "status": "Active"}) or core_db.coupons.find_one({"code": code, "active": {"$ne": False}})
        if not cp:
            return jsonify({"ok": False, "message": "❌ Coupon code is invalid or expired."}), 404

        target_item = str(cp.get("item_id") or cp.get("examName") or "").strip()
        if target_item and target_item not in ("ALL", item_id, item_title):
            return jsonify({"ok": False, "message": "❌ This coupon is not valid for this Course / Test Series."}), 400

        raw_dis = str(cp.get("discount") or cp.get("discount_pct") or cp.get("discount_flat") or "0").strip()
        discount_val = round((base_price * float(raw_dis.replace("%", "").strip() or 0)) / 100.0, 2) if "%" in raw_dis else round(float(raw_dis or 0), 2)
        discount_val = min(base_price, max(0.0, discount_val))
        return jsonify({"ok": True, "code": code, "discount_val": discount_val, "final_after_coupon": max(0.0, round(base_price - discount_val, 2)), "message": f"✅ Discount ₹{discount_val} added (active for 5 mins)!"})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/utr/submit", methods=["POST"])
def sky_submit_utr(slug):
    try:
        core_db, _ = _get_dbs()
        body = request.get_json(silent=True) or {}
        uid = str(body.get("user_id") or "").strip()
        user_name = str(body.get("user_name") or "Student").strip()
        phone = str(body.get("phone") or uid).strip()
        item_id = str(body.get("item_id") or "").strip()
        item_type = str(body.get("item_type") or "course").strip()
        item_title = str(body.get("item_title") or f"Series #{item_id}").strip()
        base_price = max(0.0, float(body.get("base_price") or 0))
        coupon_code = str(body.get("coupon_code") or "").strip().upper()
        coupon_discount = max(0.0, float(body.get("coupon_discount") or 0))
        use_coins = max(0, int(body.get("use_coins") or 0))
        utr = str(body.get("utr") or "").strip()
        upi_used = str(body.get("upi_used") or "UPI_1").strip()
        if not uid or not item_id:
            return jsonify({"ok": False, "message": "Login karke dobara try karein."}), 400

        cfg = _get_sky_config(core_db, slug)
        rc = cfg.get("refer_coins") or {}
        wallet = _ensure_user_wallet(core_db, slug, uid, user_name, phone)

        after_coupon = max(0.0, base_price - min(base_price, coupon_discount))
        coin_val = max(0.01, float(rc.get("coin_value_inr") or 1.0))
        max_pct = max(0, min(100, int(rc.get("max_coin_usage_pct") or 100)))
        coins_used = min(use_coins, int(wallet.get("coins") or 0), int((after_coupon * (max_pct / 100.0)) / coin_val)) if rc.get("enabled", True) else 0
        coins_discount = round(coins_used * coin_val, 2)
        final_amount = max(0.0, round(after_coupon - coins_discount, 2))

        if final_amount > 0:
            if len(utr) < 12:
                return jsonify({"ok": False, "message": "Please enter correct 12-Digit Reference/UTR Number!"}), 400
            if core_db.sky_pending_payments.find_one({"utr": utr}):
                return jsonify({"ok": False, "message": "❌ This UTR has already been submitted!"}), 409
        else:
            utr = f"COINS_{uuid.uuid4().hex[:10].upper()}"
            upi_used = "COINS_100PCT"

        if coins_used > 0:
            core_db.sky_wallets.update_one({"coaching_slug": slug, "user_id": uid}, {"$inc": {"coins": -coins_used, "total_spent": coins_used}})
            core_db.sky_coin_txns.insert_one({
                "txn_id": f"ctx_{uuid.uuid4().hex[:8]}", "coaching_slug": slug, "user_id": uid,
                "type": "debit", "amount": coins_used, "reason": f"Redeemed for {item_title}",
                "created_ts": _now_ts(), "created_at": _now_str(),
            })

        rule = core_db.sky_access_rules.find_one({"coaching_slug": slug, "item_type": item_type, "item_id": item_id}) or {}
        validity_days = int(rule.get("validity_days") or 365)
        auto_unlocked = final_amount == 0

        pay_doc = {
            "utr": utr, "coaching_slug": slug, "user_id": uid, "userNum": phone, "userName": user_name,
            "item_id": item_id, "item_type": item_type, "examName": item_title,
            "base_price": base_price, "coupon_code": coupon_code, "coupon_discount": coupon_discount,
            "coins_used": coins_used, "coins_discount": coins_discount, "amount": final_amount,
            "upiUsed": upi_used, "validity_days": validity_days,
            "status": "Used" if auto_unlocked else "Pending",
            "timestamp": _now_ist().isoformat(), "created_ts": _now_ts(), "created_at": _now_str(),
        }
        core_db.sky_pending_payments.insert_one(pay_doc)

        if auto_unlocked:
            _grant_enrollment(core_db, slug, uid, item_type, item_id, item_title, validity_days)
            _create_auto_notification(core_db, slug, f"🎉 {item_title} Unlocked!", f"Coins/Coupon se aapka {item_title} turant unlock ho gaya hai!", "course" if item_type == "course" else "test_series", item_id, target_type="users", target_user_ids=[uid])
        else:
            _send_admin_tg_alert(core_db, slug, "order", f"╭─── <b>💳 NEW UTR PAYMENT</b> ───╮\n│ 🧾 UTR: <code>{utr}</code>\n│ 👤 {user_name} ({phone})\n│ 📚 {item_title}\n│ 💰 ₹{final_amount} (Coins: {coins_used})\n│ 🏦 {upi_used}\n╰────────────────────────╯")

        return jsonify({"ok": True, "auto_unlocked": auto_unlocked, "payment": _clean(pay_doc), "message": "✅ Unlocked instantly!" if auto_unlocked else "✅ Request Submitted! Admin will verify UTR and unlock shortly."})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/code/redeem", methods=["POST"])
def sky_redeem_activation_code(slug):
    try:
        core_db, _ = _get_dbs()
        body = request.get_json(silent=True) or {}
        uid, code = str(body.get("user_id") or "").strip(), str(body.get("code") or "").strip().upper()
        if not uid or not code:
            return jsonify({"ok": False, "message": "User ID & Activation Code required"}), 400
        cd = core_db.sky_activation_codes.find_one({"coaching_slug": {"$in": [slug, "global"]}, "code": code, "status": "Unused"})
        if not cd:
            return jsonify({"ok": False, "message": "❌ Invalid or already used Activation Code."}), 404
        core_db.sky_activation_codes.update_one({"_id": cd["_id"]}, {"$set": {"status": "Used", "used_by": uid, "used_at": _now_str(), "used_ts": _now_ts()}})
        _grant_enrollment(core_db, slug, uid, str(cd.get("item_type") or "course"), str(cd.get("item_id") or cd.get("examName") or ""), str(cd.get("examName") or "Premium Series"), int(cd.get("validity_days") or 365))
        return jsonify({"ok": True, "message": f"✅ {cd.get('examName')} unlocked via Activation Code!"})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


# =========================================================================
# 5. WALLET, LECTURE STATUS, PROGRESS, SUPPORT, REQUESTS, REVIEWS & HUB
# =========================================================================
@bp_rwa_sky.route("/api/v1/sky/<slug>/wallet", methods=["GET"])
def sky_wallet(slug):
    try:
        core_db, _ = _get_dbs()
        uid = (request.args.get("user_id") or "").strip()
        if not uid:
            return jsonify({"ok": False, "message": "user_id required"}), 400
        wallet = _ensure_user_wallet(core_db, slug, uid)
        txns = [_clean(t) for t in core_db.sky_coin_txns.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", DESCENDING).limit(50)]
        payments = [_clean(o) for o in core_db.sky_pending_payments.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", DESCENDING).limit(30)]
        return jsonify({"ok": True, "wallet": wallet, "transactions": txns, "payments": payments})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/lecture-status", methods=["GET", "POST"])
def sky_lecture_status(slug):
    try:
        core_db, _ = _get_dbs()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            uid, lid = str(body.get("user_id") or "").strip(), str(body.get("lecture_id") or "").strip()
            cid = str(body.get("course_id") or "general").strip()
            cname = str(body.get("course_name") or "").strip()
            total_v = max(0, int(body.get("total_videos") or 0))
            status = str(body.get("status") or "not_complete").lower()
            if status not in ("not_complete", "completed", "revision"):
                status = "not_complete"
            if not uid or not lid:
                return jsonify({"ok": False, "message": "user_id & lecture_id required"}), 400
            sub_id = str(body.get("subject_id") or "").strip()
            sub_name = str(body.get("subject_name") or "").strip()
            doc = {
                "coaching_slug": slug, "user_id": uid, "lecture_id": lid, "course_id": cid,
                "course_name": cname, "subject_id": sub_id, "subject_name": sub_name,
                "title": str(body.get("title") or ""),
                "status": status, "updated_ts": _now_ts(), "updated_at": _now_str(),
            }
            core_db.sky_lecture_status.update_one({"coaching_slug": slug, "user_id": uid, "lecture_id": lid}, {"$set": doc}, upsert=True)
            prog_set = {"coaching_slug": slug, "user_id": uid, "updated_at": _now_str()}
            if cid and cid != "general":
                if cname:
                    prog_set[f"course_meta.{cid}.course_name"] = cname
                if total_v > 0:
                    prog_set[f"course_meta.{cid}.total_videos"] = total_v
            if status == "completed":
                core_db.sky_user_progress.update_one({"coaching_slug": slug, "user_id": uid}, {"$addToSet": {f"watched_by_course.{cid}": lid, "all_watched_lectures": lid}, "$set": prog_set}, upsert=True)
            elif status == "not_complete":
                core_db.sky_user_progress.update_one({"coaching_slug": slug, "user_id": uid}, {"$pull": {f"watched_by_course.{cid}": lid, "all_watched_lectures": lid}, "$set": prog_set})
            else:
                core_db.sky_user_progress.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": prog_set}, upsert=True)
            return jsonify({"ok": True, "item": doc})

        q = {"coaching_slug": slug, "user_id": (request.args.get("user_id") or "").strip()}
        if request.args.get("status"):
            q["status"] = request.args.get("status").strip().lower()
        rows = [_clean(d) for d in core_db.sky_lecture_status.find(q).sort("updated_ts", DESCENDING).limit(3000)]
        return jsonify({"ok": True, "statuses": {r["lecture_id"]: r["status"] for r in rows}, "items": rows})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500

@bp_rwa_sky.route("/api/v1/sky/<slug>/progress", methods=["GET", "POST"])
def sky_user_progress(slug):
    try:
        core_db, base_course_dbs = _get_dbs()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            uid = str(body.get("user_id") or "").strip()
            if not uid:
                return jsonify({"ok": False, "message": "user_id required"}), 400
            kind = str(body.get("kind") or "video").lower()
            day_key = _today_str()
            inc_ops, add_set = {}, {}
            set_ops = {"updated_at": _now_str(), "last_login_at": _now_str(), "coaching_slug": slug, "user_id": uid}
            if kind == "video":
                cid, lid = str(body.get("course_id") or "general").strip(), str(body.get("lecture_id") or "").strip()
                cname = str(body.get("course_name") or "").strip()
                total_v = max(0, int(body.get("total_videos") or 0))
                delta = max(0, min(3600, int(body.get("delta_sec") or 15)))
                inc_ops["total_watch_sec"] = delta
                inc_ops[f"daily_engagement.{day_key}"] = delta
                if cid and cid != "general":
                    if cname:
                        set_ops[f"course_meta.{cid}.course_name"] = cname
                    if total_v > 0:
                        set_ops[f"course_meta.{cid}.total_videos"] = total_v
                if body.get("is_demo"):
                    set_ops["watched_demo"] = True
                if lid:
                    add_set[f"watched_by_course.{cid}"] = lid
                    add_set["all_watched_lectures"] = lid
                    sub_id = str(body.get("subject_id") or "").strip()
                    sub_name = str(body.get("subject_name") or "").strip()
                    if sub_id or sub_name:
                        set_ops[f"lecture_subject_map.{lid}"] = {"subject_id": sub_id, "subject_name": sub_name}
            elif kind == "course_open":
                cid = str(body.get("course_id") or "").strip()
                cname = str(body.get("course_name") or "").strip()
                total_v = max(0, int(body.get("total_videos") or 0))
                if cid and cid != "general":
                    if cname:
                        set_ops[f"course_meta.{cid}.course_name"] = cname
                    if total_v > 0:
                        set_ops[f"course_meta.{cid}.total_videos"] = total_v
            elif kind == "test":
                inc_ops["tests_attempted"] = 1
                inc_ops[f"daily_engagement.{day_key}"] = 60
            elif kind == "quiz":
                inc_ops["quizzes_done"] = 1
                inc_ops[f"daily_engagement.{day_key}"] = 30
            upd = {"$set": set_ops}
            if inc_ops:
                upd["$inc"] = inc_ops
            if add_set:
                upd["$addToSet"] = add_set
            core_db.sky_user_progress.update_one({"coaching_slug": slug, "user_id": uid}, upd, upsert=True)
            return jsonify({"ok": True})

        uid = (request.args.get("user_id") or "").strip()
        if not uid:
            return jsonify({"ok": False, "message": "user_id required"}), 400

        vault_dbs = _get_all_vault_dbs(core_db, base_course_dbs)
        pdoc = core_db.sky_user_progress.find_one({"coaching_slug": slug, "user_id": uid}) or {}
        watched_by_course = pdoc.get("watched_by_course") or {}
        all_watched = pdoc.get("all_watched_lectures") or []
        course_meta_map = pdoc.get("course_meta") or {}

        now_ts = _now_ts()
        active_enr_courses = {}
        for e in core_db.sky_enrollments.find({"coaching_slug": slug, "user_id": uid, "active": {"$ne": False}}):
            exp = int(e.get("expires_ts") or 0)
            if exp != 0 and exp < now_ts:
                continue
            if str(e.get("item_type") or "course").lower() == "course":
                ecid = str(e.get("item_id") or "").strip()
                if ecid:
                    active_enr_courses[ecid] = e

        shortener_cids = set()
        for sp in core_db.sky_shortener_passes.find({"coaching_slug": slug, "user_id": uid, "expires_ts": {"$gt": now_ts}}):
            sc = str(sp.get("pass_scope") or "")
            if sc.startswith("course:"):
                scid = sc.split(":", 1)[1].strip()
                if scid:
                    shortener_cids.add(scid)

        all_lec_rows = list(core_db.sky_lecture_status.find({"coaching_slug": slug, "user_id": uid}).sort("updated_ts", DESCENDING))
        completed_by_course, rev_by_c, rev_lids_by_c, rev_items, lec_course_names, lec_sub_fallback = {}, {}, {}, [], {}, {}
        for r in all_lec_rows:
            rcid = str(r.get("course_id") or "").strip()
            rlid = str(r.get("lecture_id") or "").strip()
            rst = str(r.get("status") or "").lower()
            if rcid and r.get("course_name"):
                lec_course_names[rcid] = str(r.get("course_name"))
            if rlid and (r.get("subject_id") or r.get("subject_name")):
                lec_sub_fallback[rlid] = {
                    "subject_id": str(r.get("subject_id") or r.get("subject_name") or "general").strip(),
                    "subject_name": str(r.get("subject_name") or r.get("subject_id") or "General").strip(),
                }
            if rst == "completed" and rcid and rlid:
                completed_by_course.setdefault(rcid, set()).add(rlid)
            elif rst == "revision":
                rev_items.append(_clean(r))
                if rcid:
                    rev_by_c[rcid] = rev_by_c.get(rcid, 0) + 1
                    if rlid:
                        rev_lids_by_c.setdefault(rcid, set()).add(rlid)

        prog_lec_sub_map = pdoc.get("lecture_subject_map") or {}
        for plid, pinfo in prog_lec_sub_map.items():
            if plid not in lec_sub_fallback and isinstance(pinfo, dict):
                lec_sub_fallback[str(plid)] = {
                    "subject_id": str(pinfo.get("subject_id") or pinfo.get("subject_name") or "general").strip(),
                    "subject_name": str(pinfo.get("subject_name") or pinfo.get("subject_id") or "General").strip(),
                }

        merged_done = {}
        for cid, lids in watched_by_course.items():
            c_str = str(cid or "").strip()
            if c_str:
                merged_done.setdefault(c_str, set()).update(str(x) for x in (lids or []) if x)
        for cid, lid_set in completed_by_course.items():
            merged_done.setdefault(cid, set()).update(lid_set)

        all_watched_set = {str(x) for x in all_watched if x}
        for lid_set in merged_done.values():
            all_watched_set.update(lid_set)

        course_seen = {}
        for vdb in vault_dbs:
            for item in _read_vault_courses_from_db(vdb, slug):
                cid = item["course_id"]
                if cid not in course_seen or item["total_videos"] > course_seen[cid]["total_videos"]:
                    course_seen[cid] = item

        merged_srv_map, user_srv_cids = {}, set()
        for mc in core_db.sky_merged_courses.find({"coaching_slug": slug}):
            mcid = str(mc.get("course_id") or "").strip()
            if not mcid:
                continue
            merged_srv_map[mcid] = mc
            if uid in [str(o) for o in (mc.get("owner_uids") or [])]:
                user_srv_cids.add(mcid)

        rules_name_map = {
            str(r.get("item_id")): str(r.get("item_title") or "")
            for r in core_db.sky_access_rules.find({"coaching_slug": slug, "item_type": "course"})
            if r.get("item_id")
        }

        relevant_cids = (
            set(active_enr_courses.keys())
            | user_srv_cids
            | shortener_cids
            | set(merged_done.keys())
            | set(rev_by_c.keys())
        )
        relevant_cids -= {"", "general", "undefined", "null", "0", "dummy", "sample", "test"}

        def _build_course_subject_breakdown(cid_str, done_set, rev_set):
            cid_vals = _id_variants(cid_str)
            q_c = {"$or": [{"course_id": {"$in": cid_vals}}, {"batch_id": {"$in": cid_vals}}]}
            sub_names = {}
            sub_lids = {}
            seen_lids = set()

            for vdb in vault_dbs:
                try:
                    cols = set(vdb.list_collection_names())
                except Exception:
                    continue
                for scol in ("subjects", "vault_subjects"):
                    if scol in cols:
                        try:
                            for s in vdb[scol].find(q_c, {"subject_id": 1, "subjectid": 1, "id": 1, "subject_name": 1, "name": 1}):
                                sid = str(s.get("subject_id") or s.get("subjectid") or s.get("id") or "").strip()
                                sname = str(s.get("subject_name") or s.get("name") or "").strip()
                                if sid and sid not in sub_names:
                                    sub_names[sid] = sname or f"Subject {sid}"
                                    sub_lids.setdefault(sid, set())
                        except Exception:
                            pass
                for lcol in ("lectures", "vault_lectures", "videos", "classes"):
                    if lcol in cols:
                        try:
                            for l in vdb[lcol].find(q_c, {"lecture_id": 1, "video_id": 1, "id": 1, "subject_id": 1, "subjectid": 1, "subject_name": 1}).limit(3000):
                                lid = str(l.get("lecture_id") or l.get("video_id") or l.get("id") or "").strip()
                                if not lid or lid in seen_lids:
                                    continue
                                seen_lids.add(lid)
                                sid = str(l.get("subject_id") or l.get("subjectid") or "").strip()
                                sname = str(l.get("subject_name") or "").strip()
                                if not sid:
                                    sid = sname or "general"
                                if sid not in sub_names:
                                    sub_names[sid] = sname or f"Subject {sid}"
                                elif sname and sub_names[sid].startswith("Subject "):
                                    sub_names[sid] = sname
                                sub_lids.setdefault(sid, set()).add(lid)
                        except Exception:
                            pass

            # Fallback: include subjects from user's tracked lectures if vault has no entries for this course
            if not sub_names:
                for lid in (done_set | rev_set):
                    fb = lec_sub_fallback.get(lid)
                    if fb:
                        sid = fb["subject_id"]
                        sub_names[sid] = fb["subject_name"]
                        sub_lids.setdefault(sid, set()).add(lid)

            subjects_out = []
            for sid, sname in sub_names.items():
                lset = sub_lids.get(sid) or set()
                tot_s = len(lset)
                done_s = len(lset & done_set)
                rev_s = len(lset & rev_set)
                rem_s = max(0, tot_s - done_s)
                pct_s = min(100, int(round((done_s / tot_s) * 100))) if tot_s > 0 else 0
                if tot_s > 0 and done_s >= tot_s:
                    st_s = "completed"
                elif done_s > 0 or rev_s > 0:
                    st_s = "in_progress"
                else:
                    st_s = "not_started"
                subjects_out.append({
                    "subject_id": sid,
                    "subject_name": sname,
                    "total_videos": tot_s,
                    "completed_videos": done_s,
                    "revision_videos": rev_s,
                    "remaining_videos": rem_s,
                    "completion_pct": pct_s,
                    "status": st_s,
                })

            subjects_out.sort(key=lambda x: (x["completion_pct"], x["completed_videos"], x["total_videos"]), reverse=True)
            return subjects_out, len(seen_lids)

        enrolled_courses, tot_v_all, tot_d_all = [], 0, 0
        for cid in relevant_cids:
            vc = course_seen.get(cid) or {}
            mc = merged_srv_map.get(cid) or {}
            cm = course_meta_map.get(cid) if isinstance(course_meta_map.get(cid), dict) else {}
            enr = active_enr_courses.get(cid) or {}
            cname = (
                (cm.get("course_name") if cm.get("course_name") and not _is_generic_item_title(cm.get("course_name")) else "")
                or (enr.get("item_title") if enr.get("item_title") and not _is_generic_item_title(enr.get("item_title")) else "")
                or (lec_course_names.get(cid) if lec_course_names.get(cid) and not _is_generic_item_title(lec_course_names.get(cid)) else "")
                or vc.get("course_name")
                or mc.get("course_name")
                or rules_name_map.get(cid)
                or f"Batch #{cid}"
            )
            if re.search(r"\b(dummy|sample\s*course)\b", str(cname or ""), re.I):
                continue
            done_set_c = merged_done.get(cid) or set()
            rev_set_c = rev_lids_by_c.get(cid) or set()
            subj_list, vault_lec_cnt = _build_course_subject_breakdown(cid, done_set_c, rev_set_c)

            total_v = max(int(vc.get("total_videos") or 0), int(mc.get("total_videos") or 0), int(cm.get("total_videos") or 0), vault_lec_cnt)
            done_v = len(done_set_c)
            if total_v > 0:
                tot_v_all += total_v
                tot_d_all += min(done_v, total_v)
            elif done_v > 0:
                tot_v_all += done_v
                tot_d_all += done_v
            pct = min(100, int(round((done_v / total_v) * 100))) if total_v > 0 else (100 if done_v > 0 else 0)
            s_comp = sum(1 for s in subj_list if s["status"] == "completed")
            s_prog = sum(1 for s in subj_list if s["status"] == "in_progress")
            s_not = sum(1 for s in subj_list if s["status"] == "not_started")
            enrolled_courses.append({
                "course_id": cid, "course_name": cname,
                "completed_videos": done_v, "revision_videos": rev_by_c.get(cid, 0),
                "total_videos": total_v, "remaining_videos": max(0, total_v - done_v) if total_v > 0 else 0,
                "completion_pct": pct,
                "is_enrolled": cid in active_enr_courses or cid in user_srv_cids or cid in shortener_cids,
                "subjects": subj_list,
                "subjects_total": len(subj_list),
                "subjects_completed": s_comp,
                "subjects_in_progress": s_prog,
                "subjects_not_started": s_not,
            })
        enrolled_courses.sort(key=lambda x: (x["completed_videos"], x["completion_pct"], 1 if x.get("is_enrolled") else 0), reverse=True)
        overall_pct = int(round((tot_d_all / tot_v_all) * 100)) if tot_v_all > 0 else 0

        attempts = list(core_db.cbt_attempts.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", DESCENDING).limit(60))
        all_exams = list(core_db.cbt_exams.find({"coaching_slug": {"$in": [slug, "global"]}, "publish_status": {"$ne": "DRAFT"}}))
        series_totals, ex_map = {}, {}
        for ex in all_exams:
            sn = ex.get("category") or "General Mock Tests"
            series_totals[sn] = series_totals.get(sn, 0) + 1
            ex_map[ex.get("exam_id")] = {"series": sn, "title": ex.get("title") or ex.get("exam_id")}

        done_by_s, scorecards, wrong_ids = {}, [], []
        for att in attempts:
            eid = att.get("exam_id")
            info = ex_map.get(eid) or {"series": "General Mock Tests", "title": eid}
            done_by_s.setdefault(info["series"], set()).add(eid)
            for wq in (att.get("wrong_q_ids") or []):
                if wq not in wrong_ids:
                    wrong_ids.append(wq)
            scorecards.append({
                "exam_id": eid, "exam_title": info["title"],
                "score": att.get("score", 0), "max_marks": att.get("max_marks", 0),
                "correct": att.get("correct", 0), "incorrect": att.get("incorrect", 0),
                "accuracy_pct": att.get("accuracy_pct", 0), "submitted_at": att.get("submitted_at") or "",
            })

        enrolled_test_series = [
            {"series_name": sn, "attempted_tests": len(done_by_s.get(sn) or set()), "total_tests": tot_t,
             "remaining_tests": max(0, tot_t - len(done_by_s.get(sn) or set())),
             "completion_pct": min(100, int(round((len(done_by_s.get(sn) or set()) / tot_t) * 100))) if tot_t > 0 else 0}
            for sn, tot_t in series_totals.items()
        ]

        daily_raw = pdoc.get("daily_engagement") or {}
        engagement_30d, streak_days, broken = [], 0, False
        for i in range(0, 30):
            ds = (_now_ist() - timedelta(days=i)).strftime("%Y-%m-%d")
            mins = round(int(daily_raw.get(ds) or 0) / 60, 1)
            engagement_30d.insert(0, {"date": ds, "minutes": mins})
            if not broken:
                if mins > 0:
                    streak_days += 1
                elif i > 0:
                    broken = True

        return jsonify({
            "ok": True,
            "summary": {
                "videos_watched": len(all_watched_set), "revision_count": len(rev_items),
                "total_watch_sec": int(pdoc.get("total_watch_sec") or 0),
                "tests_attempted": max(int(pdoc.get("tests_attempted") or 0), len(attempts)),
                "quizzes_done": int(pdoc.get("quizzes_done") or 0),
                "overall_course_pct": overall_pct, "streak_days": streak_days,
                "mistakes_count": len(wrong_ids), "last_login_at": pdoc.get("last_login_at") or _now_str(),
            },
            "enrolled_courses": enrolled_courses, "revision_classes": rev_items[:40],
            "watched_by_course": {k: list(v) for k, v in merged_done.items()},
            "revision_by_course": {k: list(v) for k, v in rev_lids_by_c.items()},
            "enrolled_test_series": enrolled_test_series, "recent_scorecards": scorecards[:20],
            "engagement_30d": engagement_30d,
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/support", methods=["GET", "POST"])
def sky_support(slug):
    try:
        core_db, _ = _get_dbs()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            uid, msg = str(body.get("user_id") or "").strip(), str(body.get("message") or "").strip()
            if not uid or not msg:
                return jsonify({"ok": False, "message": "user_id & message required"}), 400
            tid = f"tkt_{uuid.uuid4().hex[:8]}"
            doc = {
                "ticket_id": tid, "coaching_slug": slug, "user_id": uid,
                "user_name": str(body.get("user_name") or "Student"),
                "category": str(body.get("category") or "General Help"),
                "subject": str(body.get("subject") or "Support Ticket")[:140],
                "message": msg[:2000], "meta_ref": str(body.get("meta_ref") or ""),
                "status": "open", "replies": [],
                "created_ts": _now_ts(), "created_at": _now_str(), "updated_at": _now_str(),
            }
            core_db.sky_support_tickets.insert_one(doc)
            _send_admin_tg_alert(core_db, slug, "support", f"🆘 <b>Support Ticket {tid}</b>\n👤 {doc['user_name']} ({uid})\n📌 {doc['subject']}\n💬 {msg[:300]}")
            return jsonify({"ok": True, "ticket": _clean(doc)})
        q = {"coaching_slug": slug}
        if request.args.get("user_id"):
            q["user_id"] = request.args.get("user_id").strip()
        return jsonify({"ok": True, "tickets": [_clean(d) for d in core_db.sky_support_tickets.find(q).sort("created_ts", DESCENDING).limit(60)]})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/requests", methods=["GET", "POST"])
def sky_requests(slug):
    try:
        core_db, _ = _get_dbs()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            uid, title = str(body.get("user_id") or "").strip(), str(body.get("title") or "").strip()
            if not uid or not title:
                return jsonify({"ok": False, "message": "user_id & title required"}), 400
            rid = f"req_{uuid.uuid4().hex[:8]}"
            doc = {
                "req_id": rid, "coaching_slug": slug, "user_id": uid,
                "user_name": str(body.get("user_name") or "Student"),
                "req_type": str(body.get("req_type") or "course"),
                "title": title[:160], "details": str(body.get("details") or "")[:1500],
                "status": "pending", "dev_reply": "", "replied_at": "",
                "created_ts": _now_ts(), "created_at": _now_str(),
            }
            core_db.sky_course_requests.insert_one(doc)
            _send_admin_tg_alert(core_db, slug, "request", f"📩 <b>Course/Test Request {rid}</b>\n👤 {doc['user_name']} ({uid})\n🎯 {title}\n📝 {doc['details'][:300]}")
            return jsonify({"ok": True, "request": _clean(doc)})
        q = {"coaching_slug": slug}
        if request.args.get("user_id"):
            q["user_id"] = request.args.get("user_id").strip()
        return jsonify({"ok": True, "requests": [_clean(d) for d in core_db.sky_course_requests.find(q).sort("created_ts", DESCENDING).limit(60)]})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/reviews", methods=["GET", "POST"])
def sky_reviews(slug):
    try:
        core_db, _ = _get_dbs()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            msg = str(body.get("message") or "").strip()
            if not msg:
                return jsonify({"ok": False, "message": "Message required"}), 400
            doc = {
                "review_id": f"rev_{uuid.uuid4().hex[:8]}", "coaching_slug": slug,
                "kind": str(body.get("kind") or "review").lower(),
                "user_id": str(body.get("user_id") or "guest"),
                "user_name": str(body.get("user_name") or "Student"),
                "rating": max(1, min(5, int(body.get("rating") or 5))),
                "message": msg[:1500], "admin_reply": "", "status": "approved",
                "created_ts": _now_ts(), "created_at": _now_str(),
            }
            core_db.sky_reviews.insert_one(doc)
            return jsonify({"ok": True, "review": _clean(doc)})
        return jsonify({"ok": True, "reviews": [_clean(d) for d in core_db.sky_reviews.find({"coaching_slug": slug, "status": {"$ne": "hidden"}}).sort("created_ts", DESCENDING).limit(60)]})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/bookmarks", methods=["GET", "POST", "DELETE"])
def sky_bookmarks(slug):
    try:
        core_db, _ = _get_dbs()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            uid = str(body.get("user_id") or "").strip()
            qid = str(body.get("q_id") or f"bq_{uuid.uuid4().hex[:8]}").strip()
            if not uid:
                return jsonify({"ok": False, "message": "user_id required"}), 400
            doc = {
                "coaching_slug": slug, "user_id": uid, "q_id": qid,
                "bucket": str(body.get("bucket") or "bookmark"),
                "exam_title": str(body.get("exam_title") or "Mock Test"),
                "subject": str(body.get("subject") or "General"),
                "question_en": str(body.get("question_en") or ""), "question_hi": str(body.get("question_hi") or ""),
                "options_en": body.get("options_en") or [], "options_hi": body.get("options_hi") or [],
                "correct_index": int(body.get("correct_index") or 0),
                "solution": str(body.get("solution") or ""), "solution_en": str(body.get("solution_en") or body.get("solution") or ""), "solution_hi": str(body.get("solution_hi") or body.get("solution") or ""), "saved_ts": _now_ts(), "saved_at": _now_str(),
            }
            core_db.sky_bookmarked_questions.update_one({"coaching_slug": slug, "user_id": uid, "q_id": qid, "bucket": doc["bucket"]}, {"$set": doc}, upsert=True)
            return jsonify({"ok": True, "bookmark": doc})
        if request.method == "DELETE":
            core_db.sky_bookmarked_questions.delete_one({"coaching_slug": slug, "user_id": (request.args.get("user_id") or "").strip(), "q_id": (request.args.get("q_id") or "").strip(), "bucket": (request.args.get("bucket") or "bookmark").strip()})
            return jsonify({"ok": True})
        q = {"coaching_slug": slug, "user_id": (request.args.get("user_id") or "").strip()}
        if request.args.get("bucket"):
            q["bucket"] = request.args.get("bucket").strip()
        return jsonify({"ok": True, "bookmarks": [_clean(d) for d in core_db.sky_bookmarked_questions.find(q).sort("saved_ts", DESCENDING).limit(250)]})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/banners", methods=["GET"])
def sky_auto_banners(slug):
    try:
        core_db, base_course_dbs = _get_dbs()
        vault_dbs = _get_all_vault_dbs(core_db, base_course_dbs)
        items = []
        for b in core_db.sky_banners.find({"coaching_slug": {"$in": [slug, "global"]}, "enabled": {"$ne": False}}):
            items.append({
                "banner_id": b.get("banner_id"), "kind": "admin_banner", "badge": b.get("badge") or "FEATURED",
                "title": b.get("title") or "", "subtitle": b.get("subtitle") or "", "image_url": _normalize_media_url(b.get("image_url") or ""),
                "action_type": b.get("action_type") or "url", "action_value": b.get("action_value") or "",
                "flash_sale_ends_ts": int(b.get("flash_sale_ends_ts") or 0), "created_ts": int(b.get("created_ts") or 0),
            })
        seen_c, seen_s = set(), set()
        for vdb in vault_dbs:
            for c in _read_vault_courses_from_db(vdb, slug)[:6]:
                if c["course_id"] not in seen_c:
                    seen_c.add(c["course_id"])
                    items.append({
                        "banner_id": f"course_{c['course_id']}", "kind": "new_course", "badge": "NEW BATCH",
                        "title": c["course_name"], "subtitle": f"{c['category']} • Tap to Open", "image_url": c["exam_logo"],
                        "action_type": "course", "action_value": c["course_id"], "flash_sale_ends_ts": 0, "created_ts": c["created_ts"],
                    })
            try:
                if "vault_series" in vdb.list_collection_names():
                    for sd in vdb.vault_series.find({}).sort("ts", DESCENDING).limit(4):
                        sid = str(sd.get("series_id") or sd.get("id") or "")
                        if sid and sid not in seen_s:
                            seen_s.add(sid)
                            items.append({
                                "banner_id": f"series_{sid}", "kind": "new_test_series", "badge": "TEST SERIES",
                                "title": sd.get("title") or f"Test Series #{sid}", "subtitle": "Official Mock Series • Tap to Open",
                                "image_url": _extract_best_banner(sd),
                                "action_type": "test_series", "action_value": sid, "flash_sale_ends_ts": 0, "created_ts": int(sd.get("ts") or 0),
                            })
            except Exception:
                pass
        for ex in core_db.cbt_exams.find({"coaching_slug": {"$in": [slug, "global"]}, "publish_status": {"$ne": "DRAFT"}}).sort("created_ts", DESCENDING).limit(5):
            items.append({
                "banner_id": f"exam_{ex.get('exam_id')}", "kind": "new_test", "badge": "NEW MOCK TEST",
                "title": ex.get("title") or "New Mock Test", "subtitle": f"{ex.get('category') or 'TCS CBT'} • {ex.get('duration_mins', 60)} Mins",
                "image_url": ex.get("banner_url") or "", "action_type": "test", "action_value": str(ex.get("exam_id") or ""),
                "flash_sale_ends_ts": 0, "created_ts": int(ex.get("created_ts") or 0),
            })
        items.sort(key=lambda x: int(x.get("created_ts") or 0), reverse=True)
        return jsonify({"ok": True, "banners": items[:12]})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/notifications", methods=["GET"])
def sky_notifications(slug):
    try:
        core_db, _ = _get_dbs()
        uid, phone = (request.args.get("user_id") or "").strip(), (request.args.get("phone") or "").strip()
        enrolled_set = set(_get_user_access_map(core_db, slug, uid).keys())
        for x in (request.args.get("course_ids") or "").split(","):
            if x.strip():
                enrolled_set.add(x.strip())
        is_paid = bool(enrolled_set)
        pdoc = core_db.sky_user_progress.find_one({"coaching_slug": slug, "user_id": uid}) or {} if uid else {}
        watched_demo_no_buy = bool(pdoc.get("watched_demo")) and not is_paid
        act = core_db.sky_user_activity.find_one({"coaching_slug": slug, "user_id": uid}) or {} if uid else {}
        is_inactive_5d = (_now_ts() - int(act.get("last_active_ts") or _now_ts())) >= (5 * 86400)

        rows = list(core_db.sky_notifications.find({"coaching_slug": {"$in": [slug, "global"]}, "active": {"$ne": False}}).sort("created_ts", DESCENDING).limit(100))
        matched = []
        for n in rows:
            tt = str(n.get("target_type") or "all").lower()
            if tt == "all":
                ok = True
            elif tt == "users":
                tu = {str(x).strip() for x in (n.get("target_user_ids") or []) if str(x).strip()}
                ok = bool((uid and uid in tu) or (phone and phone in tu))
            elif tt == "courses":
                tc = {str(x).strip() for x in (n.get("target_course_ids") or []) if str(x).strip()}
                ok = bool(enrolled_set.intersection(tc))
            elif tt == "paid_users":
                ok = is_paid
            elif tt == "free_users":
                ok = not is_paid
            elif tt == "demo_watchers":
                ok = watched_demo_no_buy
            elif tt == "inactive_5d":
                ok = is_inactive_5d
            else:
                ok = True
            if ok:
                matched.append(_clean(n))
        return jsonify({"ok": True, "notifications": matched[:60]})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/hub/<hub_type>", methods=["GET"])
def sky_hub_public(slug, hub_type):
    try:
        core_db, _ = _get_dbs()
        rows = [_clean(d) for d in core_db.sky_hub_items.find({"coaching_slug": {"$in": [slug, "global"]}, "hub_type": hub_type, "enabled": {"$ne": False}}).sort("created_ts", DESCENDING).limit(100)]
        return jsonify({"ok": True, "items": rows})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/toppers", methods=["GET"])
def sky_weekly_toppers(slug):
    try:
        core_db, _ = _get_dbs()
        week_ago = _now_ts() - (7 * 86400)
        pipe = [
            {"$match": {"coaching_slug": slug, "created_ts": {"$gte": week_ago}}},
            {"$group": {"_id": "$user_id", "name": {"$last": "$student_name"}, "total_score": {"$sum": "$score"}, "tests": {"$sum": 1}, "avg_acc": {"$avg": "$accuracy_pct"}}},
            {"$sort": {"total_score": -1}}, {"$limit": 5},
        ]
        toppers = [{"rank": i, "user_id": r["_id"], "name": r.get("name") or "Topper", "score": round(float(r.get("total_score") or 0), 1), "tests": int(r.get("tests") or 0), "accuracy_pct": round(float(r.get("avg_acc") or 0), 1)} for i, r in enumerate(core_db.cbt_attempts.aggregate(pipe), 1)]
        return jsonify({"ok": True, "toppers": toppers})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/create-test-questions", methods=["GET"])
def sky_create_test_questions(slug):
    try:
        core_db, _ = _get_dbs()
        subject = (request.args.get("subject") or "").strip()
        count = max(5, min(50, int(request.args.get("count") or 10)))
        q = {"coaching_slug": {"$in": [slug, "global"]}}
        if subject and subject.lower() != "all":
            q["subject"] = {"$regex": subject, "$options": "i"}
        docs = [_clean(d) for d in core_db.cbt_questions.find(q).limit(count * 2)]
        subjects = sorted({str(d.get("subject") or "General") for d in core_db.cbt_questions.find({"coaching_slug": {"$in": [slug, "global"]}}, {"subject": 1})})
        return jsonify({"ok": True, "subjects": subjects, "questions": docs[:count]})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/sky/<slug>/profile", methods=["GET", "POST"])
def sky_profile(slug):
    try:
        core_db, _ = _get_dbs()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            uid = str(body.get("user_id") or "").strip()
            if not uid:
                return jsonify({"ok": False, "message": "user_id required"}), 400
            fields = ["name", "phone", "email", "state", "city", "category", "gender", "target_exam", "avatar_url", "device_id"]
            upd = {k: str(body[k]).strip() for k in fields if k in body}
            if "rwa_cookies" in body and str(body.get("rwa_cookies") or "").strip():
                upd["has_refresh_cookie"] = ("rwa_app_refresh=" in str(body.get("rwa_cookies")))
                upd["cookie_synced_at"] = _now_str()
            upd.update({"coaching_slug": slug, "user_id": uid, "updated_at": _now_str()})
            core_db.sky_profiles.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": upd}, upsert=True)
            return jsonify({"ok": True, "profile": upd})
        doc = core_db.sky_profiles.find_one({"coaching_slug": slug, "user_id": (request.args.get("user_id") or "").strip()})
        return jsonify({"ok": True, "profile": _clean(doc) if doc else {}})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


# =========================================================================
# 6. UNIFIED ADMIN APIs
# =========================================================================
@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/cloud-tokens", methods=["GET", "POST", "DELETE"])
def admin_sky_cloud_tokens(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, base_c = _get_dbs()
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        tok = str(body.get("token") or "").strip()
        uid = str(body.get("user_id") or _extract_jwt_uid(tok) or "").strip()
        if not tok:
            return jsonify({"ok": False, "message": "token required"}), 400
        _save_user_token_and_sync(core_db, slug, uid, uid, str(body.get("label") or "Admin Pool"), tok)
        return jsonify({"ok": True})
    if request.method == "DELETE":
        tok = (request.args.get("token") or "").strip()
        if tok:
            core_db.sky_cloud_tokens.delete_many({"token_hash": _token_hash(tok)})
        return jsonify({"ok": True})
    vdbs = _get_all_vault_dbs(core_db, base_c)
    return jsonify({"ok": True, "tokens": _collect_cloud_tokens(core_db, vdbs, slug, include_expired=True)})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/config", methods=["GET", "POST"])
def admin_sky_config(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "GET":
        return jsonify({"ok": True, "config": _get_sky_config(core_db, slug)})
    body = request.get_json(silent=True) or {}
    cur = _get_sky_config(core_db, slug)
    for k in ("branding", "payment_config", "refer_coins", "backup_popup", "security", "auto_notifications", "telegram_alerts", "maintenance", "version_control", "feature_toggles"):
        if isinstance(body.get(k), dict):
            cur[k] = {**cur[k], **body[k]}
    if isinstance(body.get("join_links"), list):
        cur["join_links"] = body["join_links"]
    cur["updated_at"] = f"{_now_str()} ({_now_ts()})"
    core_db.sky_master_config.update_one({"coaching_slug": slug}, {"$set": cur}, upsert=True)
    return jsonify({"ok": True, "config": cur})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/utr", methods=["GET", "POST"])
def admin_sky_utr(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "GET":
        sf = (request.args.get("status") or "Pending").strip()
        q = {"coaching_slug": slug}
        if sf != "ALL":
            q["status"] = sf
        return jsonify({"ok": True, "payments": [_clean(d) for d in core_db.sky_pending_payments.find(q).sort("created_ts", DESCENDING).limit(100)]})
    body = request.get_json(silent=True) or {}
    utr, action = str(body.get("utr") or "").strip(), str(body.get("action") or "approve").lower()
    pdoc = core_db.sky_pending_payments.find_one({"utr": utr})
    if not pdoc:
        return jsonify({"ok": False, "message": "UTR record not found"}), 404
    if action == "approve":
        core_db.sky_pending_payments.update_one({"utr": utr}, {"$set": {"status": "Used", "updated_at": _now_str()}})
        _grant_enrollment(core_db, slug, pdoc["user_id"], pdoc.get("item_type", "course"), pdoc["item_id"], pdoc.get("examName", "Batch"), int(pdoc.get("validity_days") or 365))
        _create_auto_notification(core_db, slug, f"✅ Payment Approved: {pdoc.get('examName')}", f"UTR {utr} verify ho gaya hai! Tap karke apna course/test start karein.", "course" if pdoc.get("item_type") == "course" else "test_series", pdoc["item_id"], target_type="users", target_user_ids=[pdoc["user_id"]])
    elif action == "reject":
        core_db.sky_pending_payments.update_one({"utr": utr}, {"$set": {"status": "Rejected", "updated_at": _now_str()}})
        cu = int(pdoc.get("coins_used") or 0)
        if cu > 0:
            core_db.sky_wallets.update_one({"coaching_slug": slug, "user_id": pdoc["user_id"]}, {"$inc": {"coins": cu}})
            core_db.sky_coin_txns.insert_one({"txn_id": f"ctx_{uuid.uuid4().hex[:8]}", "coaching_slug": slug, "user_id": pdoc["user_id"], "type": "credit", "amount": cu, "reason": f"Refund for rejected UTR {utr}", "created_ts": _now_ts(), "created_at": _now_str()})
    return jsonify({"ok": True})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/codes", methods=["GET", "POST", "DELETE"])
def admin_sky_codes(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        part = lambda: "".join(random.choices(string.ascii_uppercase + string.digits, k=4))
        code = str(body.get("code") or f"{part()}-{part()}-{part()}-{part()}").strip().upper()
        doc = {
            "coaching_slug": slug, "code": code, "item_type": str(body.get("item_type") or "course"),
            "item_id": str(body.get("item_id") or ""), "examName": str(body.get("examName") or "Premium Series"),
            "finalPricePaid": float(body.get("finalPricePaid") or 0), "validity_days": int(body.get("validity_days") or 365),
            "status": "Unused", "created_ts": _now_ts(), "created_at": _now_str(),
        }
        core_db.sky_activation_codes.update_one({"code": code}, {"$set": doc}, upsert=True)
        return jsonify({"ok": True, "code_doc": doc})
    if request.method == "DELETE":
        core_db.sky_activation_codes.delete_one({"code": (request.args.get("code") or "").strip().upper()})
        return jsonify({"ok": True})
    return jsonify({"ok": True, "codes": [_clean(d) for d in core_db.sky_activation_codes.find({"coaching_slug": slug}).sort("created_ts", DESCENDING).limit(100)]})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/coupons", methods=["GET", "POST", "DELETE"])
def admin_sky_coupons(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        code, dis = str(body.get("code") or "").strip().upper(), str(body.get("discount") or "").strip()
        if not code or not dis:
            return jsonify({"ok": False, "message": "code & discount required"}), 400
        doc = {"coaching_slug": slug, "code": code, "discount": dis, "item_id": str(body.get("item_id") or "ALL"), "examName": str(body.get("examName") or "ALL"), "status": "Active", "created_ts": _now_ts(), "created_at": _now_str()}
        core_db.sky_coupons.update_one({"coaching_slug": slug, "code": code}, {"$set": doc}, upsert=True)
        return jsonify({"ok": True, "coupon": doc})
    if request.method == "DELETE":
        core_db.sky_coupons.delete_one({"coaching_slug": slug, "code": (request.args.get("code") or "").strip().upper()})
        return jsonify({"ok": True})
    return jsonify({"ok": True, "coupons": [_clean(d) for d in core_db.sky_coupons.find({"coaching_slug": slug}).sort("created_ts", DESCENDING)]})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/revenue", methods=["GET", "POST"])
def admin_sky_revenue(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "POST":
        amt = float((request.get_json(silent=True) or {}).get("deduct_amount") or 0)
        if amt <= 0:
            return jsonify({"ok": False, "message": "Valid deduct amount required"}), 400
        core_db.sky_revenue_cfg.update_one({"coaching_slug": slug}, {"$inc": {"manual_deduction": amt}, "$set": {"updated_at": _now_str()}}, upsert=True)
        return jsonify({"ok": True})
    utr_rev = sum(float(d.get("amount") or 0) for d in core_db.sky_pending_payments.find({"coaching_slug": slug, "status": "Used"}))
    code_rev = sum(float(d.get("finalPricePaid") or 0) for d in core_db.sky_activation_codes.find({"coaching_slug": slug, "status": "Used"}))
    unused_codes = core_db.sky_activation_codes.count_documents({"coaching_slug": slug, "status": "Unused"})
    pending_utrs = core_db.sky_pending_payments.count_documents({"coaching_slug": slug, "status": "Pending"})
    users_count = core_db.sky_user_activity.count_documents({"coaching_slug": slug})
    deducted = float((core_db.sky_revenue_cfg.find_one({"coaching_slug": slug}) or {}).get("manual_deduction") or 0)
    return jsonify({"ok": True, "users_count": users_count, "unused_codes": unused_codes, "pending_utrs": pending_utrs, "total_revenue": max(0.0, round((utr_rev + code_rev) - deducted, 2)), "manual_deduction": deducted})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/mongo-urls", methods=["GET", "POST", "DELETE"])
def admin_sky_mongo_urls(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        url = str(body.get("url") or "").strip()
        if not url.startswith("mongodb"):
            return jsonify({"ok": False, "message": "Valid mongodb+srv:// or mongodb:// URL required"}), 400
        entry = {"id": f"mdb_{uuid.uuid4().hex[:6]}", "label": str(body.get("label") or "Course/Test Vault DB").strip(), "url": url, "added_at": _now_str()}
        core_db.sky_mongo_urls.update_one({"_id": "mongo_pool"}, {"$push": {"urls": entry}}, upsert=True)
        return jsonify({"ok": True, "entry": entry})
    if request.method == "DELETE":
        core_db.sky_mongo_urls.update_one({"_id": "mongo_pool"}, {"$pull": {"urls": {"id": (request.args.get("id") or "").strip()}}})
        return jsonify({"ok": True})
    return jsonify({"ok": True, "urls": (core_db.sky_mongo_urls.find_one({"_id": "mongo_pool"}) or {}).get("urls") or []})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/users", methods=["GET", "POST"])
def admin_sky_users(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "GET":
        q_txt = (request.args.get("q") or "").strip().lower()
        users = []
        for u in core_db.sky_user_activity.find({"coaching_slug": slug}).sort("last_active_ts", DESCENDING).limit(200):
            uid, name, phone = str(u.get("user_id") or ""), str(u.get("name") or "Student"), str(u.get("phone") or u.get("user_id") or "")
            if q_txt and q_txt not in f"{uid} {name} {phone}".lower():
                continue
            mod = core_db.sky_user_moderation.find_one({"coaching_slug": slug, "user_id": uid}) or {}
            w = core_db.sky_wallets.find_one({"coaching_slug": slug, "user_id": uid}) or {}
            enr = [_clean(e) for e in core_db.sky_enrollments.find({"coaching_slug": slug, "user_id": uid, "active": {"$ne": False}})]
            users.append({"user_id": uid, "name": name, "phone": phone, "last_active_at": u.get("last_active_at") or "", "is_banned": bool(mod.get("is_banned")), "ban_until_str": mod.get("ban_until_str") or "", "coins": int(w.get("coins") or 0), "unlocked": enr})
        return jsonify({"ok": True, "users": users})

    body = request.get_json(silent=True) or {}
    action, uid = str(body.get("action") or "").lower(), str(body.get("user_id") or "").strip()
    if not uid:
        return jsonify({"ok": False, "message": "user_id required"}), 400
    if action == "ban":
        hrs = body.get("hours")
        b_ts, b_str = (0, "Permanently Banned") if (str(hrs) == "perm" or not hrs) else (_now_ts() + int(hrs) * 3600, datetime.fromtimestamp(_now_ts() + int(hrs) * 3600, IST).strftime("%d-%m-%Y %I:%M %p"))
        core_db.sky_user_moderation.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": {"is_banned": True, "ban_until_ts": b_ts, "ban_until_str": b_str, "updated_at": _now_str()}}, upsert=True)
    elif action == "unban":
        core_db.sky_user_moderation.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": {"is_banned": False, "ban_until_ts": 0, "ban_until_str": ""}}, upsert=True)
    elif action == "unlock":
        _grant_enrollment(core_db, slug, uid, str(body.get("item_type") or "course"), str(body.get("item_id") or ""), str(body.get("item_title") or "Batch"), int(body.get("validity_days") or 365))
    elif action == "lock":
        iid = str(body.get("item_id") or "")
        core_db.sky_enrollments.update_one({"coaching_slug": slug, "user_id": uid, "item_id": iid}, {"$set": {"active": False, "updated_ts": _now_ts(), "updated_at": _now_str()}})
        core_db.sky_pending_payments.update_many({"coaching_slug": slug, "user_id": uid, "item_id": iid, "status": "Used", "created_ts": {"$gte": _now_ts() - 86400}}, {"$set": {"status": "Revoked"}})
    elif action == "adjust_coins":
        delta = int(body.get("delta_coins") or 0)
        _ensure_user_wallet(core_db, slug, uid)
        core_db.sky_wallets.update_one({"coaching_slug": slug, "user_id": uid}, {"$inc": {"coins": delta}})
        core_db.sky_coin_txns.insert_one({"txn_id": f"ctx_{uuid.uuid4().hex[:8]}", "coaching_slug": slug, "user_id": uid, "type": "credit" if delta > 0 else "debit", "amount": abs(delta), "reason": str(body.get("reason") or "Admin Adjustment"), "created_ts": _now_ts(), "created_at": _now_str()})
    return jsonify({"ok": True})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/access-rules", methods=["GET", "POST"])
def admin_sky_access_rules(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "GET":
        return jsonify({"ok": True, "rules": [_clean(r) for r in core_db.sky_access_rules.find({"coaching_slug": slug})]})
    body = request.get_json(silent=True) or {}
    item_id, item_type, item_title = str(body.get("item_id") or "").strip(), str(body.get("item_type") or "course").strip(), str(body.get("item_title") or "Batch").strip()
    if not item_id:
        return jsonify({"ok": False, "message": "item_id required"}), 400
    raw_scope = str(body.get("demo_scope") or "all_subjects").strip().lower()
    if raw_scope not in ("all_subjects", "per_subject", "specific_subjects"):
        raw_scope = "all_subjects"
    raw_sids = body.get("demo_subject_ids") or []
    if isinstance(raw_sids, str):
        raw_sids = [x.strip() for x in raw_sids.split(",") if x.strip()]
    else:
        raw_sids = [str(x).strip() for x in raw_sids if str(x).strip()]
    raw_scounts = body.get("demo_subject_counts") or {}
    clean_scounts = {}
    if isinstance(raw_scounts, dict):
        for sk, sv in raw_scounts.items():
            try:
                clean_scounts[str(sk).strip()] = max(0, int(sv))
            except Exception:
                pass

    doc = {
        "coaching_slug": slug, "item_type": item_type, "item_id": item_id, "item_title": item_title,
        "access_mode": str(body.get("access_mode") or "paid").lower(),
        "demo_count": max(1, int(body.get("demo_count") or 5)),
        "demo_scope": raw_scope,
        "demo_subject_ids": raw_sids,
        "demo_subject_counts": clean_scounts,
        "price_inr": max(0.0, float(body.get("price_inr") or 0)), "mrp_inr": max(0.0, float(body.get("mrp_inr") or 0)),
        "validity_days": max(0, int(body.get("validity_days") or 365)),
        "flash_sale_ends_ts": int(body.get("flash_sale_ends_ts") or 0), "flash_sale_label": str(body.get("flash_sale_label") or ""),
        "hidden": bool(body.get("hidden", False)),
        "updated_ts": _now_ts(), "updated_at": _now_str(),
    }
    core_db.sky_access_rules.update_one({"coaching_slug": slug, "item_type": item_type, "item_id": item_id}, {"$set": doc}, upsert=True)
    if body.get("send_auto_notify", True):
        tag = "FREE" if doc["access_mode"] == "free" else (f"{doc['demo_count']} DEMO FREE" if doc["access_mode"] == "demo" else f"₹{int(doc['price_inr'])}")
        _create_auto_notification(core_db, slug, f"🔥 Live Update: {item_title} ({tag})", f"{item_title} ab portal par update ho gaya hai! Tap karke seedha open karein.", item_type, item_id, str(body.get("image_url") or ""))
    return jsonify({"ok": True, "rule": doc})




@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/access-rules/bulk", methods=["POST"])
def admin_sky_bulk_access_rules(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    items = body.get("items") or []
    if not isinstance(items, list) or not items:
        return jsonify({"ok": False, "message": "items list required"}), 400
    mode = str(body.get("access_mode") or "free").lower()
    demo_count = max(1, int(body.get("demo_count") or 5))
    demo_scope = str(body.get("demo_scope") or "all_subjects").strip().lower()
    if demo_scope not in ("all_subjects", "per_subject", "specific_subjects"):
        demo_scope = "all_subjects"
    price_inr = max(0.0, float(body.get("price_inr") or 0))
    mrp_inr = max(0.0, float(body.get("mrp_inr") or 0))
    validity_days = max(0, int(body.get("validity_days") or 365))
    hidden = body.get("hidden", None)
    now_t, now_s = _now_ts(), _now_str()

    ops = []
    for it in items:
        if not isinstance(it, dict):
            continue
        iid = str(it.get("item_id") or "").strip()
        itype = str(it.get("item_type") or "course").strip()
        ititle = str(it.get("item_title") or f"Batch #{iid}").strip()
        if not iid:
            continue
        set_d = {
            "coaching_slug": slug, "item_type": itype, "item_id": iid, "item_title": ititle,
            "access_mode": mode, "demo_count": demo_count, "demo_scope": demo_scope,
            "price_inr": price_inr, "mrp_inr": mrp_inr,
            "validity_days": validity_days, "updated_ts": now_t, "updated_at": now_s,
        }
        if hidden is not None:
            set_d["hidden"] = bool(hidden)
        ops.append(UpdateOne(
            {"coaching_slug": slug, "item_type": itype, "item_id": iid},
            {"$set": set_d},
            upsert=True,
        ))
    if ops:
        core_db.sky_access_rules.bulk_write(ops, ordered=False)
    return jsonify({"ok": True, "updated": len(ops)})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/combos", methods=["GET", "POST", "DELETE"])
def admin_sky_combos(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        cid = str(body.get("combo_id") or f"cmb_{uuid.uuid4().hex[:8]}")
        doc = {
            "combo_id": cid, "coaching_slug": slug,
            "title": str(body.get("title") or "Super Combo Pack"), "subtitle": str(body.get("subtitle") or "Course + Test Series"),
            "course_ids": [x.strip() for x in str(body.get("course_ids") or "").split(",") if x.strip()] if isinstance(body.get("course_ids"), str) else (body.get("course_ids") or []),
            "test_series_ids": [x.strip() for x in str(body.get("test_series_ids") or "").split(",") if x.strip()] if isinstance(body.get("test_series_ids"), str) else (body.get("test_series_ids") or []),
            "price_inr": float(body.get("price_inr") or 0), "mrp_inr": float(body.get("mrp_inr") or 0),
            "validity_days": int(body.get("validity_days") or 365), "flash_sale_ends_ts": int(body.get("flash_sale_ends_ts") or 0),
            "active": True, "created_ts": _now_ts(), "created_at": _now_str(),
        }
        core_db.sky_combos.update_one({"combo_id": cid}, {"$set": doc}, upsert=True)
        return jsonify({"ok": True, "combo": doc})
    if request.method == "DELETE":
        core_db.sky_combos.delete_one({"combo_id": (request.args.get("combo_id") or "").strip()})
        return jsonify({"ok": True})
    return jsonify({"ok": True, "combos": [_clean(c) for c in core_db.sky_combos.find({"coaching_slug": slug}).sort("created_ts", DESCENDING)]})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/notifications", methods=["GET", "POST", "DELETE"])
def admin_sky_notifications(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        tu, tc = body.get("target_user_ids") or [], body.get("target_course_ids") or []
        if isinstance(tu, str):
            tu = [x.strip() for x in tu.split(",") if x.strip()]
        if isinstance(tc, str):
            tc = [x.strip() for x in tc.split(",") if x.strip()]
        doc = {
            "notif_id": f"ntf_{uuid.uuid4().hex[:8]}", "coaching_slug": slug,
            "title": str(body.get("title") or "Notice"), "message": str(body.get("message") or ""),
            "image_url": str(body.get("image_url") or ""),
            "action_type": str(body.get("action_type") or "none"), "action_id": str(body.get("action_id") or ""),
            "action_label": str(body.get("action_label") or ("Open Now →" if body.get("action_type") not in (None, "", "none") else "")),
            "target_type": str(body.get("target_type") or "all"), "target_user_ids": tu, "target_course_ids": tc,
            "is_auto": False, "active": True, "created_ts": _now_ts(), "created_at": _now_str(),
        }
        core_db.sky_notifications.insert_one(doc)
        return jsonify({"ok": True, "notification": _clean(doc)})
    if request.method == "DELETE":
        core_db.sky_notifications.delete_one({"notif_id": (request.args.get("notif_id") or "").strip()})
        return jsonify({"ok": True})
    return jsonify({"ok": True, "notifications": [_clean(d) for d in core_db.sky_notifications.find({"coaching_slug": {"$in": [slug, "global"]}}).sort("created_ts", DESCENDING).limit(80)]})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/banners", methods=["GET", "POST", "DELETE"])
def admin_sky_banners(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        bid = str(body.get("banner_id") or f"bnr_{uuid.uuid4().hex[:8]}")
        doc = {
            "banner_id": bid, "coaching_slug": slug, "badge": str(body.get("badge") or "NEW UPDATE"),
            "title": str(body.get("title") or ""), "subtitle": str(body.get("subtitle") or ""),
            "image_url": str(body.get("image_url") or ""), "action_type": str(body.get("action_type") or "url"),
            "action_value": str(body.get("action_value") or ""), "flash_sale_ends_ts": int(body.get("flash_sale_ends_ts") or 0),
            "enabled": bool(body.get("enabled", True)), "created_ts": _now_ts(), "created_at": _now_str(),
        }
        core_db.sky_banners.update_one({"banner_id": bid}, {"$set": doc}, upsert=True)
        return jsonify({"ok": True, "banner": doc})
    if request.method == "DELETE":
        core_db.sky_banners.delete_one({"banner_id": (request.args.get("banner_id") or "").strip()})
        return jsonify({"ok": True})
    return jsonify({"ok": True, "banners": [_clean(d) for d in core_db.sky_banners.find({"coaching_slug": {"$in": [slug, "global"]}}).sort("created_ts", DESCENDING)]})


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/hub", methods=["GET", "POST", "DELETE"])
def admin_sky_hub(slug):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        hid, ht = str(body.get("item_id") or f"hub_{uuid.uuid4().hex[:8]}"), str(body.get("hub_type") or "pdf_notes")
        doc = {
            "item_id": hid, "coaching_slug": slug, "hub_type": ht, "title": str(body.get("title") or ""),
            "subtitle": str(body.get("subtitle") or ""), "category": str(body.get("category") or "General"),
            "content": str(body.get("content") or ""), "url": str(body.get("url") or ""),
            "quiz_json": body.get("quiz_json") or [], "enabled": True, "created_ts": _now_ts(), "created_at": _now_str(),
        }
        core_db.sky_hub_items.update_one({"item_id": hid}, {"$set": doc}, upsert=True)
        if body.get("send_auto_notify"):
            _create_auto_notification(core_db, slug, f"📢 New {ht.replace('_', ' ').title()}: {doc['title']}", doc["subtitle"] or "Tap karke dekhein!", "tab", ht)
        return jsonify({"ok": True, "item": doc})
    if request.method == "DELETE":
        core_db.sky_hub_items.delete_one({"item_id": (request.args.get("item_id") or "").strip()})
        return jsonify({"ok": True})
    q = {"coaching_slug": {"$in": [slug, "global"]}}
    if request.args.get("hub_type"):
        q["hub_type"] = request.args.get("hub_type").strip()
    return jsonify({"ok": True, "items": [_clean(d) for d in core_db.sky_hub_items.find(q).sort("created_ts", DESCENDING).limit(120)]})


@bp_rwa_sky.route("/api/v1/admin/sky/support/<ticket_id>/reply", methods=["POST"])
def admin_sky_support_reply(ticket_id):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    reply_msg = str(body.get("reply") or "").strip()
    if not reply_msg:
        return jsonify({"ok": False, "message": "Reply required"}), 400
    tkt = core_db.sky_support_tickets.find_one({"ticket_id": ticket_id})
    core_db.sky_support_tickets.update_one({"ticket_id": ticket_id}, {"$push": {"replies": {"sender": "Admin", "message": reply_msg, "at": _now_str()}}, "$set": {"status": str(body.get("status") or "resolved"), "updated_at": _now_str()}})
    if tkt:
        _create_auto_notification(core_db, tkt.get("coaching_slug", "rwa"), f"💬 Support Reply ({ticket_id})", reply_msg, "tab", "support", target_type="users", target_user_ids=[tkt.get("user_id")])
    return jsonify({"ok": True})


@bp_rwa_sky.route("/api/v1/admin/sky/requests/<req_id>/reply", methods=["POST"])
def admin_sky_request_reply(req_id):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    reply_msg = str(body.get("dev_reply") or "").strip()
    req_doc = core_db.sky_course_requests.find_one({"req_id": req_id})
    core_db.sky_course_requests.update_one({"req_id": req_id}, {"$set": {"dev_reply": reply_msg, "status": str(body.get("status") or "in_progress"), "replied_at": _now_str()}})
    if req_doc and reply_msg:
        _create_auto_notification(core_db, req_doc.get("coaching_slug", "rwa"), f"📩 Request Update: {req_doc.get('title', '')}", reply_msg, "tab", "requests", target_type="users", target_user_ids=[req_doc.get("user_id")])
    return jsonify({"ok": True})


@bp_rwa_sky.route("/api/v1/admin/sky/reviews/<review_id>/reply", methods=["POST"])
def admin_sky_review_reply(review_id):
    g = _admin_guard()
    if g:
        return g
    core_db, _ = _get_dbs()
    body = request.get_json(silent=True) or {}
    upd = {k: str(body[k]).strip() for k in ("admin_reply", "status") if k in body}
    core_db.sky_reviews.update_one({"review_id": review_id}, {"$set": upd})
    return jsonify({"ok": True})


# =========================================================================
# 7. AUTO-MERGE USER COURSES + REAL BANNERS + USER TOKEN & SERVER BATCHES
# =========================================================================
def _is_generic_item_title(t):
    s = str(t or "").strip()
    return (not s) or bool(re.fullmatch(r"(?:item|batch|course|series)\s*#?\s*\d+", s, re.I))


def _normalize_media_url(raw_url):
    s = str(raw_url or "").replace("\\/", "/").strip()
    if not s:
        return ""
    if re.fullmatch(r"[A-Za-z0-9_-]{25,45}", s):
        return f"https://drive.google.com/thumbnail?id={s}&sz=w800"
    m = (
        re.search(r"drive\.google\.com/file/d/([^/?#]+)", s, re.I)
        or re.search(r"drive\.google\.com/(?:open|uc|thumbnail)\?.*?id=([^&]+)", s, re.I)
        or re.search(r"drive\.usercontent\.google\.com/download\?.*?id=([^&]+)", s, re.I)
    )
    if m:
        return f"https://drive.google.com/thumbnail?id={m.group(1)}&sz=w800"
    if s.startswith("//"):
        return "https:" + s
    return s


def _extract_best_banner(doc):
    if not isinstance(doc, dict):
        return ""
    for k in (
        "drive_thumb_url", "course_thumbnail", "exam_logo", "course_image",
        "thumbnail", "banner", "image", "image_url", "logo", "pic", "drive_thumb_id"
    ):
        v = doc.get(k)
        if v:
            norm = _normalize_media_url(v)
            if norm:
                return norm
    return ""


def _decode_jwt_exp_info(jwt_str):
    s = str(jwt_str or "").strip()
    if not s or "." not in s:
        return {"expired": True, "exp_str": "Invalid", "jwt_uid": ""}
    try:
        parts = s.split(".")
        b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64).decode("utf-8"))
        exp = payload.get("exp")
        uid = _extract_jwt_uid(s)
        if exp is None:
            return {"expired": False, "exp_str": "No Expiry", "jwt_uid": uid}
        exp_i = int(exp)
        exp_str = datetime.fromtimestamp(exp_i, IST).strftime("%d-%m-%Y • %I:%M %p")
        return {"expired": time.time() > (exp_i - 30), "exp_str": exp_str, "jwt_uid": uid}
    except Exception:
        return {"expired": True, "exp_str": "Invalid", "jwt_uid": ""}


def _upsert_merged_course(core_db, slug, raw_item, owner_uid="", source="live_server"):
    if not isinstance(raw_item, dict):
        return None
    cid = str(raw_item.get("course_id") or raw_item.get("id") or raw_item.get("batch_id") or "").strip()
    if not cid:
        return None
    title = str(raw_item.get("course_name") or raw_item.get("title") or raw_item.get("name") or "").strip()
    banner = _extract_best_banner(raw_item)
    cat = str(raw_item.get("exam_name") or raw_item.get("category") or "RWA Live Batch").strip()
    try:
        price = float(raw_item.get("price_inr") or raw_item.get("price") or 0)
    except Exception:
        price = 0.0
    try:
        tot_v = int(raw_item.get("total_videos") or raw_item.get("video_count") or 0)
    except Exception:
        tot_v = 0

    existing = core_db.sky_merged_courses.find_one({"coaching_slug": slug, "course_id": cid}) or {}
    final_title = title if not _is_generic_item_title(title) else (existing.get("course_name") or title or f"Batch #{cid}")
    final_banner = banner or _normalize_media_url(existing.get("exam_logo") or "")
    final_cat = cat if (cat and cat != "RWA Live Batch") else (existing.get("category") or cat)

    set_doc = {
        "coaching_slug": slug,
        "course_id": cid,
        "course_name": final_title,
        "exam_logo": final_banner,
        "category": final_cat,
        "price_inr": price if price > 0 else float(existing.get("price_inr") or 0),
        "total_videos": max(tot_v, int(existing.get("total_videos") or 0)),
        "test_series_id": str(raw_item.get("test_series_id") or existing.get("test_series_id") or ""),
        "source": source if existing.get("source") != "vault_archiver" else "vault_and_live",
        "updated_ts": _now_ts(),
        "updated_at": _now_str(),
    }
    upd = {"$set": set_doc, "$setOnInsert": {"created_ts": _now_ts(), "created_at": _now_str()}}
    if owner_uid:
        upd["$addToSet"] = {"owner_uids": str(owner_uid).strip()}
    core_db.sky_merged_courses.update_one({"coaching_slug": slug, "course_id": cid}, upd, upsert=True)

    if not _is_generic_item_title(final_title):
        rule = core_db.sky_access_rules.find_one({"coaching_slug": slug, "item_type": "course", "item_id": cid})
        if rule and _is_generic_item_title(rule.get("item_title")):
            core_db.sky_access_rules.update_one({"_id": rule["_id"]}, {"$set": {"item_title": final_title}})
    return set_doc


def _merge_saved_courses_into_map(core_db, slug, vault_map, rules_map, enrolled_map):
    for cid, c in vault_map.items():
        c["exam_logo"] = _normalize_media_url(c.get("exam_logo") or "")

    for mc in core_db.sky_merged_courses.find({"coaching_slug": slug}):
        cid = str(mc.get("course_id") or "").strip()
        if not cid:
            continue
        banner = _normalize_media_url(mc.get("exam_logo") or "")
        cname = str(mc.get("course_name") or "").strip()
        owners = mc.get("owner_uids") or []
        if cid in vault_map:
            if not vault_map[cid].get("exam_logo") and banner:
                vault_map[cid]["exam_logo"] = banner
            if _is_generic_item_title(vault_map[cid].get("course_name")) and not _is_generic_item_title(cname):
                vault_map[cid]["course_name"] = cname
            vault_map[cid]["owner_count"] = len(owners)
            continue

        rule = rules_map.get(cid) or {}
        mode = str(rule.get("access_mode") or "free").lower()
        enr = enrolled_map.get(cid)
        vault_map[cid] = {
            "course_id": cid,
            "course_name": cname or f"Batch #{cid}",
            "category": mc.get("category") or "Merged Live Batch",
            "exam_logo": banner,
            "price_inr": float(rule.get("price_inr") if rule.get("price_inr") is not None else float(mc.get("price_inr") or 0)),
            "mrp_inr": float(rule.get("mrp_inr") or 0),
            "validity_days": int(rule.get("validity_days") or 365),
            "access_mode": mode,
            "demo_count": int(rule.get("demo_count") or 5),
            "flash_sale_ends_ts": int(rule.get("flash_sale_ends_ts") or 0),
            "flash_sale_label": str(rule.get("flash_sale_label") or ""),
            "is_enrolled": bool(enr) or mode == "free",
            "enrollment": enr,
            "total_videos": int(mc.get("total_videos") or 0),
            "test_series_id": str(mc.get("test_series_id") or ""),
            "owner_count": len(owners),
            "source": "merged_users_live",
            "created_ts": int(mc.get("updated_ts") or mc.get("created_ts") or 0),
        }


def _find_user_tokens(core_db, vault_dbs, slug, uid, phone=""):
    keys = []
    for k in (uid, phone):
        ks = str(k or "").strip()
        if ks and ks not in keys:
            keys.append(ks)
            if ks.isdigit():
                keys.append(int(ks))
    found = []
    seen_tok = set()

    def _add(raw_tok, source="sky_pool", added_at="", owner_uid=""):
        tok = _decrypt_legacy_field(raw_tok)
        if not tok or len(tok) < 20 or tok in seen_tok:
            return
        seen_tok.add(tok)
        info = _decode_jwt_exp_info(tok)
        found.append({
            "token": tok,
            "source": source,
            "added_at": added_at or "",
            "jwt_uid": info["jwt_uid"] or str(owner_uid or ""),
            "expired": info["expired"],
            "exp_str": info["exp_str"],
        })

    if keys:
        q = {
            "coaching_slug": {"$in": [slug, "global"]},
            "$or": [{"userId": {"$in": keys}}, {"portal_user_id": {"$in": keys}}, {"phone": {"$in": keys}}],
        }
        for d in core_db.sky_cloud_tokens.find(q).sort("ts", DESCENDING).limit(10):
            _add(d.get("token"), d.get("source", "auto_user_login"), d.get("added_at", ""), d.get("userId", ""))

    str_keys = {str(x) for x in keys}
    for vdb in vault_dbs:
        try:
            cols = set(vdb.list_collection_names())
        except Exception:
            continue
        for col in ("scanner_tokens", "admin_tokens"):
            if col not in cols:
                continue
            try:
                for d in vdb[col].find({}).limit(200):
                    raw_t = d.get("token")
                    duid = str(d.get("userId") or d.get("user_id") or d.get("id") or "")
                    if duid in str_keys:
                        _add(raw_t, col, d.get("added_at", ""), duid)
                    elif raw_t:
                        dec = _decrypt_legacy_field(raw_t)
                        if dec and _extract_jwt_uid(dec) in str_keys:
                            _add(dec, col, d.get("added_at", ""), _extract_jwt_uid(dec))
            except Exception:
                continue
    return found


def _sync_one_token_courses(core_db, slug, uid, token, coaching=None):
    tok = _decrypt_legacy_field(token)
    if not tok or _is_jwt_expired(tok):
        return [], True
    t_uid = _extract_jwt_uid(tok) or str(uid or "").strip() or "4756316"
    c_doc = coaching if coaching is not None else (core_db.coachings.find_one({"slug": slug}) or {})
    raw, rejected = _fetch_rwa_upstream(
        c_doc, "my_courses",
        ["/get/mycourseweb?userid={uid}", "/get/mycourse?userid={uid}"],
        tok, t_uid,
    )
    items = []
    if isinstance(raw, dict):
        d = raw.get("data")
        items = d if isinstance(d, list) else (d.get("courses") or d.get("my_courses") or d.get("list") or [] if isinstance(d, dict) else [])
    elif isinstance(raw, list):
        items = raw

    synced = []
    for it in items:
        if not isinstance(it, dict):
            continue
        saved = _upsert_merged_course(core_db, slug, it, owner_uid=str(uid or t_uid), source="live_server")
        if saved:
            if t_uid and str(uid or "") and t_uid != str(uid):
                core_db.sky_merged_courses.update_one(
                    {"coaching_slug": slug, "course_id": saved["course_id"]},
                    {"$addToSet": {"owner_uids": t_uid}},
                )
            synced.append(saved)
    return synced, rejected


def _bg_sync_user_courses(slug, uid, jwt_tok):
    def _run():
        try:
            core_db, _ = _get_dbs()
            _sync_one_token_courses(core_db, slug, uid, jwt_tok)
        except Exception:
            pass

    threading.Thread(target=_run, daemon=True).start()


def _save_user_token_and_sync(core_db, slug, uid, phone, name, jwt_tok):
    tok = str(jwt_tok or "").strip()
    if len(tok) < 20:
        return
    th = _token_hash(tok)
    jwt_uid = str(_extract_jwt_uid(tok) or uid or "").strip()
    try:
        core_db.sky_cloud_tokens.update_one(
            {"token_hash": th},
            {"$set": {
                "token_hash": th,
                "coaching_slug": slug,
                "userId": jwt_uid,
                "portal_user_id": str(uid or jwt_uid),
                "phone": str(phone or ""),
                "owner_name": name or "Student",
                "label": "Cloud Server",
                "token": tok,
                "source": "auto_user_login",
                "active": not _is_jwt_expired(tok),
                "added_at": _now_str(),
                "ts": _now_ts(),
            }},
            upsert=True,
        )
    except Exception:
        pass
    _bg_sync_user_courses(slug, uid, tok)


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/sync-merged-courses", methods=["POST"])
def admin_sky_sync_all_merged_courses(slug):
    g = _admin_guard()
    if g:
        return g
    try:
        core_db, base_c = _get_dbs()
        vdbs = _get_all_vault_dbs(core_db, base_c)
        coaching = core_db.coachings.find_one({"slug": slug}) or {}
        all_tokens = _collect_cloud_tokens(core_db, vdbs, slug, include_expired=False)

        tokens_checked = 0
        seen_cids = set()
        for t in all_tokens:
            tokens_checked += 1
            uid = str(t.get("userId") or "")
            synced, _ = _sync_one_token_courses(core_db, slug, uid, t.get("token"), coaching)
            for sc in synced:
                seen_cids.add(sc["course_id"])

        total_merged = core_db.sky_merged_courses.count_documents({"coaching_slug": slug})
        return jsonify({
            "ok": True,
            "tokens_checked": tokens_checked,
            "unique_courses_synced": len(seen_cids),
            "total_merged_courses": total_merged,
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/users-overview", methods=["GET"])
def admin_sky_users_overview(slug):
    g = _admin_guard()
    if g:
        return g
    try:
        core_db, base_c = _get_dbs()
        vdbs = _get_all_vault_dbs(core_db, base_c)
        q_txt = (request.args.get("q") or "").strip().lower()

        srv_count_map = {}
        for mc in core_db.sky_merged_courses.find({"coaching_slug": slug}, {"owner_uids": 1}):
            for ouid in (mc.get("owner_uids") or []):
                k = str(ouid)
                srv_count_map[k] = srv_count_map.get(k, 0) + 1

        users = []
        for u in core_db.sky_user_activity.find({"coaching_slug": slug}).sort("last_active_ts", DESCENDING).limit(200):
            uid = str(u.get("user_id") or "")
            name = str(u.get("name") or "Student")
            phone = str(u.get("phone") or uid)
            if q_txt and q_txt not in f"{uid} {name} {phone}".lower():
                continue
            mod = core_db.sky_user_moderation.find_one({"coaching_slug": slug, "user_id": uid}) or {}
            w = core_db.sky_wallets.find_one({"coaching_slug": slug, "user_id": uid}) or {}
            enr = [_clean(e) for e in core_db.sky_enrollments.find({"coaching_slug": slug, "user_id": uid, "active": {"$ne": False}})]
            toks = _find_user_tokens(core_db, vdbs, slug, uid, phone)
            primary_tok = toks[0] if toks else None
            jwt_uid = primary_tok["jwt_uid"] if primary_tok else ""
            srv_cnt = max(srv_count_map.get(uid, 0), srv_count_map.get(jwt_uid, 0) if jwt_uid else 0)

            users.append({
                "user_id": uid,
                "name": name,
                "phone": phone,
                "last_active_at": u.get("last_active_at") or "",
                "is_banned": bool(mod.get("is_banned")),
                "ban_until_str": mod.get("ban_until_str") or "",
                "coins": int(w.get("coins") or 0),
                "unlocked": enr,
                "server_courses_count": srv_cnt,
                "has_token": bool(primary_tok),
                "token_active": bool(primary_tok and not primary_tok["expired"]),
            })
        return jsonify({"ok": True, "users": users})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/user-detail/<user_id>", methods=["GET"])
def admin_sky_user_full_detail(slug, user_id):
    g = _admin_guard()
    if g:
        return g
    try:
        core_db, base_c = _get_dbs()
        vdbs = _get_all_vault_dbs(core_db, base_c)
        uid = str(user_id or "").strip()
        refresh_live = str(request.args.get("refresh_live") or "0") == "1"

        act = core_db.sky_user_activity.find_one({"coaching_slug": slug, "user_id": uid}) or {}
        prof = core_db.sky_profiles.find_one({"coaching_slug": slug, "user_id": uid}) or {}
        mod = core_db.sky_user_moderation.find_one({"coaching_slug": slug, "user_id": uid}) or {}
        wallet = core_db.sky_wallets.find_one({"coaching_slug": slug, "user_id": uid}) or {}
        sess = core_db.sky_user_sessions.find_one({"coaching_slug": slug, "user_id": uid}) or {}
        prog = core_db.sky_user_progress.find_one({"coaching_slug": slug, "user_id": uid}) or {}

        phone = str(prof.get("phone") or act.get("phone") or wallet.get("phone") or uid)
        user_tokens = _find_user_tokens(core_db, vdbs, slug, uid, phone)
        primary_tok = user_tokens[0] if user_tokens else None

        owner_match = list({x for x in (uid, phone, primary_tok["jwt_uid"] if primary_tok else "") if x})
        cached_srv = list(core_db.sky_merged_courses.find({"coaching_slug": slug, "owner_uids": {"$in": owner_match}}))
        live_refreshed = False
        if primary_tok and not primary_tok["expired"] and (refresh_live or not cached_srv):
            synced, _ = _sync_one_token_courses(core_db, slug, uid, primary_tok["token"])
            if synced:
                live_refreshed = True
                cached_srv = list(core_db.sky_merged_courses.find({"coaching_slug": slug, "owner_uids": {"$in": owner_match}}))

        server_courses = [{
            "course_id": str(c.get("course_id") or ""),
            "course_name": c.get("course_name") or f"Batch #{c.get('course_id')}",
            "exam_logo": _normalize_media_url(c.get("exam_logo") or ""),
            "category": c.get("category") or "RWA Live Batch",
            "total_videos": int(c.get("total_videos") or 0),
            "updated_at": c.get("updated_at") or "",
        } for c in cached_srv]

        now = _now_ts()
        enrollments = []
        for e in core_db.sky_enrollments.find({"coaching_slug": slug, "user_id": uid, "active": {"$ne": False}}).sort("updated_at", DESCENDING):
            ed = _clean(e)
            exp = int(ed.get("expires_ts") or 0)
            ed["days_left"] = max(0, int((exp - now) / 86400)) if exp > 0 else 9999
            enrollments.append(ed)

        payments = [_clean(p) for p in core_db.sky_pending_payments.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", DESCENDING).limit(40)]
        coin_txns = [_clean(t) for t in core_db.sky_coin_txns.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", DESCENDING).limit(40)]
        attempts = [_clean(a) for a in core_db.cbt_attempts.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", DESCENDING).limit(25)]
        tickets = [_clean(tk) for tk in core_db.sky_support_tickets.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", DESCENDING).limit(20)]

        total_spent_inr = round(sum(float(p.get("amount") or 0) for p in payments if p.get("status") == "Used"), 2)
        active_sp = [_clean(sp) for sp in core_db.sky_shortener_passes.find({"coaching_slug": slug, "user_id": uid, "expires_ts": {"$gt": now}})]
        recent_acts = [_clean(al) for al in core_db.sky_activity_logs.find({"coaching_slug": slug, "user_id": uid}).sort("created_ts", DESCENDING).limit(25)]
        profile_merged = {
            "user_id": uid,
            "name": prof.get("name") or act.get("name") or wallet.get("user_name") or "Student",
            "phone": phone,
            "email": prof.get("email") or "",
            "state": prof.get("state") or "",
            "city": prof.get("city") or "",
            "category": prof.get("category") or "",
            "gender": prof.get("gender") or "",
            "target_exam": prof.get("target_exam") or "",
            "avatar_url": prof.get("avatar_url") or "",
            "device_id": prof.get("device_id") or act.get("device_id") or "",
            "has_refresh_cookie": bool(prof.get("has_refresh_cookie")),
            "cookie_synced_at": prof.get("cookie_synced_at") or "",
            "shortener_passes": active_sp,
            "recent_activities": recent_acts,
            "last_active_at": act.get("last_active_at") or "",
            "joined_at": wallet.get("created_at") or "",
            "is_banned": bool(mod.get("is_banned")),
            "ban_until_str": mod.get("ban_until_str") or "",
            "total_spent_inr": total_spent_inr,
        }

        return jsonify({
            "ok": True,
            "profile": profile_merged,
            "token_info": primary_tok,
            "all_tokens_count": len(user_tokens),
            "server_courses": server_courses,
            "live_refreshed": live_refreshed,
            "wallet": {
                "coins": int(wallet.get("coins") or 0),
                "total_earned": int(wallet.get("total_earned") or 0),
                "total_spent": int(wallet.get("total_spent") or 0),
                "refer_code": wallet.get("refer_code") or "",
                "referred_by_code": wallet.get("referred_by_code") or "",
                "referrals_count": int(wallet.get("referrals_count") or 0),
            },
            "devices": sess.get("devices") or [],
            "enrollments": enrollments,
            "payments": payments,
            "coin_txns": coin_txns,
            "progress": {
                "videos_watched": len(prog.get("all_watched_lectures") or []),
                "total_watch_mins": round(int(prog.get("total_watch_sec") or 0) / 60, 1),
                "tests_attempted": max(int(prog.get("tests_attempted") or 0), len(attempts)),
                "quizzes_done": int(prog.get("quizzes_done") or 0),
                "recent_attempts": attempts,
            },
            "tickets": tickets,
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/user-detail/<user_id>/token", methods=["POST"])
def admin_sky_user_save_token(slug, user_id):
    g = _admin_guard()
    if g:
        return g
    try:
        core_db, _ = _get_dbs()
        uid = str(user_id or "").strip()
        body = request.get_json(silent=True) or {}
        tok = str(body.get("token") or "").strip()
        if len(tok) < 20:
            return jsonify({"ok": False, "message": "Valid JWT token required"}), 400
        act = core_db.sky_user_activity.find_one({"coaching_slug": slug, "user_id": uid}) or {}
        _save_user_token_and_sync(core_db, slug, uid, act.get("phone") or uid, act.get("name") or "Student", tok)
        synced, rejected = _sync_one_token_courses(core_db, slug, uid, tok)
        return jsonify({"ok": True, "synced_batches": len(synced), "token_rejected": rejected})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/user-detail/<user_id>/profile", methods=["POST"])
def admin_sky_user_edit_profile(slug, user_id):
    g = _admin_guard()
    if g:
        return g
    try:
        core_db, _ = _get_dbs()
        uid = str(user_id or "").strip()
        body = request.get_json(silent=True) or {}
        fields = ["name", "phone", "email", "state", "city", "category", "gender", "target_exam", "avatar_url"]
        upd = {k: str(body[k]).strip() for k in fields if k in body}
        upd.update({"coaching_slug": slug, "user_id": uid, "updated_at": _now_str()})
        core_db.sky_profiles.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": upd}, upsert=True)
        if upd.get("name") or upd.get("phone"):
            act_set = {}
            if upd.get("name"):
                act_set["name"] = upd["name"]
            if upd.get("phone"):
                act_set["phone"] = upd["phone"]
            core_db.sky_user_activity.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": act_set}, upsert=True)
            core_db.sky_wallets.update_one({"coaching_slug": slug, "user_id": uid}, {"$set": {"user_name": upd.get("name", "Student"), "phone": upd.get("phone", uid)}})
        return jsonify({"ok": True, "profile": upd})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@bp_rwa_sky.route("/api/v1/admin/sky/<slug>/access-rules/delete", methods=["POST"])
def admin_sky_delete_access_rule(slug):
    g = _admin_guard()
    if g:
        return g
    try:
        core_db, _ = _get_dbs()
        body = request.get_json(silent=True) or {}
        item_id = str(body.get("item_id") or "").strip()
        item_type = str(body.get("item_type") or "").strip()
        if not item_id:
            return jsonify({"ok": False, "message": "item_id required"}), 400
        q = {"coaching_slug": slug, "item_id": item_id}
        if item_type:
            q["item_type"] = item_type
        core_db.sky_access_rules.delete_many(q)
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


# =========================================================================
# 8. DEDICATED YOUTUBE OFFLINE DOWNLOAD ENGINE (720p / 480p MP4 STREAM)
# =========================================================================
@bp_rwa_sky.route("/api/v1/sky/yt-download", methods=["GET"])
def sky_yt_offline_download():
    vid = (request.args.get("v") or "").strip()
    q = (request.args.get("q") or "720").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{11}", vid):
        return jsonify({"ok": False, "message": "Invalid YouTube video ID"}), 400

    try:
        import yt_dlp
    except Exception:
        return jsonify({"ok": False, "message": "yt-dlp not installed in backend requirements.txt"}), 503

    max_h = 480 if q == "480" else 720
    yt_url = f"https://www.youtube.com/watch?v={vid}"
    ydl_opts = {
        "quiet": True,
        "no_warnings": True,
        "skip_download": True,
        "format": f"best[ext=mp4][height<={max_h}][acodec!=none][vcodec!=none]/best[height<={max_h}][acodec!=none][vcodec!=none]/best[ext=mp4]/best",
        "extractor_args": {"youtube": {"player_client": ["android", "web"]}},
    }

    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(yt_url, download=False)
        direct_url = info.get("url")
        if not direct_url and isinstance(info.get("formats"), list):
            cands = [
                f for f in info["formats"]
                if f.get("url") and f.get("vcodec") not in (None, "none") and f.get("acodec") not in (None, "none")
            ]
            cands.sort(key=lambda x: abs((x.get("height") or 0) - max_h))
            if cands:
                direct_url = cands[0]["url"]

        if not direct_url:
            return jsonify({"ok": False, "message": "No direct progressive stream found"}), 404

        req_hdrs = info.get("http_headers") or {"User-Agent": "Mozilla/5.0"}
        upstream = requests.get(direct_url, headers=req_hdrs, stream=True, timeout=25)
        if not upstream.ok:
            return jsonify({"ok": False, "message": f"Upstream HTTP {upstream.status_code}"}), 502

        resp_headers = {
            "Content-Type": upstream.headers.get("Content-Type", "video/mp4"),
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Expose-Headers": "Content-Length, Content-Type",
            "Cache-Control": "no-store",
        }
        if upstream.headers.get("Content-Length"):
            resp_headers["Content-Length"] = upstream.headers["Content-Length"]

        def _gen():
            try:
                for chunk in upstream.iter_content(chunk_size=131072):
                    if chunk:
                        yield chunk
            finally:
                upstream.close()

        return Response(stream_with_context(_gen()), status=200, headers=resp_headers)
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 502
