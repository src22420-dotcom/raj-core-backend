# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 5/22: raj_proxy_engine.py
# 100% Zero-Hardcode Dynamic Coaching API Executor, Placeholder Compiler,
# Custom Headers & Cookies Builder, AES/Base64 Auto-Decryptor,
# JSON Field Normalizer, Multi-Proxy Auto-Failover + Circuit Breaker,
# Custom URL Slug Resolver, Proxy Health Checker & Live API Workbench
# =========================================================================

import base64
import copy
import json
import re
import time
from datetime import datetime
from urllib.parse import quote, unquote

import requests
from cryptography.hazmat.primitives import padding as crypto_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from raj_config import DEFAULT_COACHING_TEMPLATE
from raj_core_engine import (
    bandwidth_guard,
    circuit_breaker,
    event_bus,
    obs_engine,
    ram_cache,
)
from raj_db import (
    clean_doc,
    deep_merge,
    now_ist,
    now_ist_str,
    raj_db,
    redact_sensitive,
)

SECRET_REF_RE = re.compile(r"\{\{SECRET:([A-Za-z0-9_.-]+)\}\}")


# =========================================================================
# 1. DYNAMIC PLACEHOLDER & SECRET TEMPLATE COMPILER
# =========================================================================
def build_context_vars(coaching_doc, extra_vars=None):
    api_cfg = (coaching_doc or {}).get("api_config") or {}
    base_url = str(api_cfg.get("api_base_url") or "").strip().rstrip("/")
    web_url = str(api_cfg.get("web_origin_url") or base_url).strip().rstrip("/")
    cdn_url = str(api_cfg.get("cdn_base_url") or "").strip().rstrip("/")
    ts_url = str(api_cfg.get("test_series_base_url") or base_url).strip().rstrip("/")

    ctx = {
        "base_url": base_url,
        "base_url_enc": quote(base_url + "/" if base_url else "", safe=""),
        "web_url": web_url,
        "web_url_enc": quote(web_url + "/" if web_url else "", safe=""),
        "cdn_url": cdn_url,
        "test_series_url": ts_url,
        "slug": str((coaching_doc or {}).get("slug") or ""),
        "token": "",
        "token_enc": "",
        "uid": "",
        "course_id": "",
        "subject_id": "",
        "topic_id": "",
        "lecture_id": "",
        "test_id": "",
        "phone": "",
        "otp": "",
        "pass": "",
        "password": "",
        "url": "",
        "url_enc": "",
        "cookie": "",
        "cookie_enc": "",
    }
    if isinstance(extra_vars, dict):
        for k, v in extra_vars.items():
            if v is not None:
                sval = str(v)
                ctx[str(k)] = sval
                if k in ("token", "url", "cookie"):
                    ctx[f"{k}_enc"] = quote(sval, safe="")
    if ctx.get("pass") and not ctx.get("password"):
        ctx["password"] = ctx["pass"]
    if ctx.get("password") and not ctx.get("pass"):
        ctx["pass"] = ctx["password"]
    return ctx


def render_template_str(template, ctx, caller_module="proxy_engine"):
    """Substitutes {placeholders} and internal {{SECRET:KEY}} safely."""
    if template is None:
        return ""
    out = str(template)
    if not out:
        return ""

    # 1. Resolve {{SECRET:KEY}} from Encrypted Secret Vault
    if "{{SECRET:" in out:
        def _rep_secret(match):
            sname = match.group(1)
            return raj_db.get_secret_value(sname, caller_module=caller_module) or ""
        out = SECRET_REF_RE.sub(_rep_secret, out)

    # 2. Replace {key} placeholders
    for k, v in ctx.items():
        ph = "{" + k + "}"
        if ph in out:
            out = out.replace(ph, str(v))
    return out


# =========================================================================
# 2. CRYPTO & AUTO-DECRYPTION ENGINE (APPX AES-128, AES-256, BASE64, URL)
# =========================================================================
class DynamicCryptoEngine:
    def _unpad_and_clean(self, decrypted_bytes, pad_mode="pkcs7"):
        raw = decrypted_bytes
        if str(pad_mode or "pkcs7").lower() == "pkcs7":
            unpadder = crypto_padding.PKCS7(128).unpadder()
            raw = unpadder.update(decrypted_bytes) + unpadder.finalize()
        txt = raw.decode("utf-8", errors="ignore")
        return re.sub(r"[\x00-\x1F\x7F]", "", txt).strip().replace("\\/", "/")

    def _decrypt_aes_cbc(self, b64_cipher, iv_bytes, key_bytes, pad_mode="pkcs7"):
        c_clean = str(b64_cipher or "").replace("\\/", "/").strip()
        c_clean += "=" * (-len(c_clean) % 4)
        ct = base64.b64decode(c_clean)
        cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes))
        dec = cipher.decryptor()
        padded = dec.update(ct) + dec.finalize()
        return self._unpad_and_clean(padded, pad_mode)

    def decrypt_value(self, raw_val, crypto_cfg):
        val = str(raw_val or "").strip()
        if not val:
            return ""
        mode = str((crypto_cfg or {}).get("mode") or "none").strip().lower()
        if mode == "none":
            return val.replace("\\/", "/")

        if mode == "url_decode":
            return unquote(val)

        if mode == "base64":
            try:
                clean = val.replace("-", "+").replace("_", "/")
                clean += "=" * (-len(clean) % 4)
                return base64.b64decode(clean).decode("utf-8", errors="ignore").strip()
            except Exception:
                return val

        # Already plain HTTP URL -> return directly
        if val.startswith(("http://", "https://")):
            return val.replace("\\/", "/")

        secret_key = render_template_str((crypto_cfg or {}).get("secret_key") or "", {}, "crypto")
        pad_mode = (crypto_cfg or {}).get("padding") or "pkcs7"

        try:
            if mode == "aes_128_cbc_colon_iv":
                if ":" not in val:
                    return val
                c_b64, i_b64 = val.split(":", 1)
                i_clean = i_b64.strip()
                i_clean += "=" * (-len(i_clean) % 4)
                iv = base64.b64decode(i_clean)
                key_b = secret_key.encode("utf-8")[:16].ljust(16, b"\0")
                return self._decrypt_aes_cbc(c_b64, iv, key_b, pad_mode)

            if mode == "aes_256_cbc":
                key_b = secret_key.encode("utf-8")[:32].ljust(32, b"\0")
                if ":" in val:
                    c_b64, i_b64 = val.split(":", 1)
                    i_clean = i_b64.strip() + ("=" * (-len(i_b64.strip()) % 4))
                    iv = base64.b64decode(i_clean)[:16].ljust(16, b"\0")
                else:
                    c_b64 = val
                    iv = str((crypto_cfg or {}).get("fixed_iv") or "").encode("utf-8")[:16].ljust(16, b"\0")
                return self._decrypt_aes_cbc(c_b64, iv, key_b, pad_mode)
        except Exception:
            return val

        return val

    def auto_decrypt_object(self, obj, crypto_cfg, depth=0):
        """Recursively decrypts all configured field names inside any API JSON response."""
        if depth > 10 or not crypto_cfg or str(crypto_cfg.get("mode", "none")).lower() == "none":
            return obj
        fields = {str(f).strip() for f in (crypto_cfg.get("auto_decrypt_fields") or []) if str(f).strip()}
        if not fields:
            return obj

        if isinstance(obj, list):
            return [self.auto_decrypt_object(x, crypto_cfg, depth + 1) for x in obj]
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k in fields and isinstance(v, str) and v.strip():
                    dec = self.decrypt_value(v, crypto_cfg)
                    out[k] = dec
                    if dec != v:
                        out[f"_{k}_decrypted"] = True
                elif isinstance(v, (dict, list)):
                    out[k] = self.auto_decrypt_object(v, crypto_cfg, depth + 1)
                else:
                    out[k] = v
            return out
        return obj


# =========================================================================
# 3. JSON PATH EXTRACTOR, NORMALIZER & TRUE HD MEDIA PICKER
# =========================================================================
def extract_json_path(payload, dot_path):
    """Navigates dotted JSON path like 'data.courses' safely."""
    if not dot_path or payload is None:
        return payload
    cur = payload
    for part in str(dot_path).strip().split("."):
        if not part:
            continue
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if 0 <= idx < len(cur) else None
        else:
            return None
    return cur


def normalize_records(data, field_map):
    """Maps any coaching's custom JSON keys into standard Raj Portal keys."""
    if not isinstance(field_map, dict) or not field_map:
        return data

    def _map_one(row):
        if not isinstance(row, dict):
            return row
        norm = {}
        for target_key, source_path in field_map.items():
            if not source_path:
                continue
            val = extract_json_path(row, source_path) if "." in str(source_path) else row.get(source_path)
            norm[target_key] = val if val is not None else ""
        # Keep raw reference keys for debugging/extended fields without bloat
        norm["_raw_keys_count"] = len(row)
        return norm

    if isinstance(data, list):
        return [_map_one(r) for r in data]
    if isinstance(data, dict):
        return _map_one(data)
    return data


def pick_best_hd_media_links(decrypted_data):
    """
    Extracts True HD video (1080p -> 720p -> 480p -> 360p) + fallback chain + PDFs
    from decrypted video_details JSON (compatible with TeachX/AppX & custom APIs).
    """
    if not isinstance(decrypted_data, dict):
        return {"best_video": "", "fallback_videos": [], "pdf1": "", "pdf2": ""}

    candidates = []
    for list_key in ("encrypted_links", "livestream_links", "download_links", "video_links", "links"):
        arr = decrypted_data.get(list_key)
        if not isinstance(arr, list):
            continue
        for item in arr:
            if not isinstance(item, dict):
                continue
            u = str(item.get("path") or item.get("url") or item.get("link") or "").strip()
            if not u or "playlist_eof.m3u8" in u:
                continue
            q = str(item.get("quality") or item.get("label") or "").lower()
            ul = u.lower()
            score = 10
            if "1080" in q or "1080p" in ul or "fhd" in q:
                score = 100
            elif "720" in q or "720p" in ul or "hd" in q:
                score = 80
            elif "480" in q or "480p" in ul:
                score = 50
            elif "360" in q or "360p" in ul:
                score = 30
            elif "240" in q or "240p" in ul:
                score = 15

            if "master.m3u8" in ul:
                score += 15
            elif ".m3u8" in ul:
                score += 10
            elif ".mp4" in ul:
                score += 8
            candidates.append((score, q or "auto", u))

    direct_file = str(decrypted_data.get("file_link") or decrypted_data.get("video_url") or "").strip()
    if direct_file and "playlist_eof.m3u8" not in direct_file:
        candidates.append((35, "direct", direct_file))

    candidates.sort(key=lambda x: x[0], reverse=True)
    seen = set()
    ordered = []
    for sc, qlbl, u in candidates:
        if u not in seen:
            seen.add(u)
            ordered.append({"quality": qlbl, "score": sc, "url": u})

    pdf1 = str(
        decrypted_data.get("pdf_link")
        or decrypted_data.get("ypdf_link")
        or decrypted_data.get("ypdf_link2")
        or decrypted_data.get("pdf1")
        or ""
    ).strip()
    pdf2 = str(decrypted_data.get("pdf_link2") or decrypted_data.get("pdf2") or "").strip()

    return {
        "best_video": ordered[0]["url"] if ordered else "",
        "fallback_videos": ordered,
        "pdf1": pdf1 if pdf1.startswith("http") else "",
        "pdf2": pdf2 if pdf2.startswith("http") else "",
    }


# =========================================================================
# 4. MASTER DYNAMIC PROXY & COACHING EXECUTION ENGINE
# =========================================================================
class RajProxyAndCoachingEngine:
    def __init__(self):
        self.crypto = DynamicCryptoEngine()
        self.http = requests.Session()

    def get_coaching(self, slug):
        raj_db.ensure_connected()
        ck = f"coaching::{slug}"
        cached, _ = ram_cache.get(ck)
        if cached:
            return copy.deepcopy(cached)
        doc = raj_db.core_db.coachings.find_one({"slug": str(slug).strip().lower()})
        if not doc:
            return None
        merged = deep_merge(DEFAULT_COACHING_TEMPLATE, clean_doc(doc))
        merged["_version"] = int(doc.get("_version", 1))
        ram_cache.set(ck, merged, ttl_sec=300)
        return copy.deepcopy(merged)

    def invalidate_coaching_cache(self, slug=""):
        if slug:
            ram_cache.delete(f"coaching::{slug}")
        else:
            ram_cache.purge("coaching::")

    def get_proxy(self, proxy_id):
        if not proxy_id:
            return None
        raj_db.ensure_connected()
        ck = f"proxy::{proxy_id}"
        cached, _ = ram_cache.get(ck)
        if cached:
            return copy.deepcopy(cached)
        doc = raj_db.core_db.proxies.find_one({"proxy_id": str(proxy_id)})
        if not doc:
            return None
        c = clean_doc(doc)
        ram_cache.set(ck, c, ttl_sec=180)
        return copy.deepcopy(c)

    def invalidate_proxy_cache(self, proxy_id=""):
        if proxy_id:
            ram_cache.delete(f"proxy::{proxy_id}")
        else:
            ram_cache.purge("proxy::")

    # ---------------------------------------------------------------------
    # COMPILE HEADERS, COOKIES, URL & PROXY WRAPPER
    # ---------------------------------------------------------------------
    def compile_headers_and_cookies(self, coaching_doc, endpoint_cfg, ctx):
        api_cfg = coaching_doc.get("api_config") or {}
        headers = {}

        # 1. Coaching default headers
        for h in (api_cfg.get("default_headers") or []):
            if isinstance(h, dict) and h.get("enabled", True) and str(h.get("key") or "").strip():
                k = str(h["key"]).strip()
                v = render_template_str(h.get("value", ""), ctx, "coaching_headers")
                headers[k] = v

        # 2. Auth header & UID header
        token_val = ctx.get("token", "").strip()
        if token_val:
            auth_key = str(api_cfg.get("auth_header_key") or "Authorization").strip()
            auth_prefix = str(api_cfg.get("auth_header_prefix") or "")
            if auth_prefix and not token_val.lower().startswith(auth_prefix.strip().lower()):
                headers[auth_key] = f"{auth_prefix}{token_val}"
            else:
                headers[auth_key] = token_val

        uid_val = ctx.get("uid", "").strip()
        uid_key = str(api_cfg.get("uid_header_key") or "User-ID").strip()
        if uid_val and uid_key:
            headers[uid_key] = uid_val

        # 3. Endpoint-specific header overrides
        for h in ((endpoint_cfg or {}).get("extra_headers") or []):
            if isinstance(h, dict) and h.get("enabled", True) and str(h.get("key") or "").strip():
                k = str(h["key"]).strip()
                v = render_template_str(h.get("value", ""), ctx, "endpoint_headers")
                headers[k] = v

        # 4. Dynamic Cookie Builder (template or key-value pairs)
        cookie_mode = str(api_cfg.get("cookie_mode") or "none").lower()
        ep_cookie_override = str((endpoint_cfg or {}).get("cookie_override") or "").strip()
        cookie_str = ""
        if ep_cookie_override:
            cookie_str = render_template_str(ep_cookie_override, ctx, "endpoint_cookie")
        elif cookie_mode == "template":
            tpl = str(api_cfg.get("cookie_template") or "").strip()
            if tpl:
                cookie_str = render_template_str(tpl, ctx, "coaching_cookie")
        elif cookie_mode == "pairs":
            parts = []
            for p in (api_cfg.get("cookie_pairs") or []):
                if isinstance(p, dict) and p.get("enabled", True) and str(p.get("key") or "").strip():
                    pk = str(p["key"]).strip()
                    pv = render_template_str(p.get("value", ""), ctx, "coaching_cookie")
                    parts.append(f"{pk}={pv}")
            cookie_str = "; ".join(parts)

        if cookie_str:
            headers["Cookie"] = cookie_str
            ctx["cookie"] = cookie_str
            ctx["cookie_enc"] = quote(cookie_str, safe="")

        return headers, cookie_str

    def build_proxied_request(self, proxy_doc, target_url, upstream_headers, ctx):
        """
        Formats request for ANY Cloudflare Worker style configured in Admin Panel:
        - query           : {proxy_url}?url={url_enc}&headers={headers_b64}
        - path_proxy      : {proxy_url}/proxy?url={url_enc}&headers={headers_b64}
        - path_stream     : {proxy_url}/stream?url={url_enc}&headers={headers_b64}
        - header_target   : {proxy_url} with X-Raj-Target-URL + X-Raj-Headers-B64
        - custom_template : Custom URL template with {url_enc}, {cookie_enc}, {token}, {uid}, {base_url_enc}
        """
        p_base = str(proxy_doc.get("url") or "").strip().rstrip("/")
        fmt = str(proxy_doc.get("request_format") or "path_proxy").strip().lower()
        p_key = str(proxy_doc.get("access_key") or "").strip()

        hdr_json = json.dumps(upstream_headers, separators=(",", ":")).encode("utf-8")
        hdr_b64 = base64.urlsafe_b64encode(hdr_json).decode("utf-8")

        req_headers = {"User-Agent": "Raj-Master-OS/1.0"}
        if p_key:
            req_headers["X-Raj-Proxy-Key"] = p_key

        if fmt == "header_target":
            req_headers["X-Raj-Target-URL"] = target_url
            req_headers["X-Raj-Headers-B64"] = hdr_b64
            return p_base, req_headers

        if fmt == "custom_template":
            tpl = str(proxy_doc.get("custom_template") or f"{p_base}/?url={{url_enc}}")
            p_ctx = dict(ctx)
            p_ctx["url"] = target_url
            p_ctx["url_enc"] = quote(target_url, safe="")
            p_ctx["headers_b64"] = hdr_b64
            final_url = render_template_str(tpl, p_ctx, "proxy_template")
            return final_url, req_headers

        # Standard raj_worker.js formats (send headers via X-Raj-Headers-B64 header to keep URL short)
        req_headers["X-Raj-Headers-B64"] = hdr_b64
        if fmt == "path_stream":
            return f"{p_base}/stream?url={quote(target_url, safe='')}", req_headers
        if fmt == "path_proxy":
            return f"{p_base}/proxy?url={quote(target_url, safe='')}", req_headers
        return f"{p_base}/?url={quote(target_url, safe='')}", req_headers

    def _collect_proxy_candidates(self, coaching_doc, role="api"):
        pr = coaching_doc.get("proxy_routing") or {}
        ids = []
        primary_key = {"api": "api_proxy_id", "stream": "stream_proxy_id", "segment": "segment_proxy_id"}.get(role, "api_proxy_id")
        if pr.get(primary_key):
            ids.append(pr[primary_key])
        for bid in (pr.get("backup_proxy_ids") or []):
            if bid and bid not in ids:
                ids.append(bid)

        proxies = []
        for pid in ids:
            p = self.get_proxy(pid)
            if p and p.get("enabled", True):
                proxies.append(p)

        # Fallback: pick any enabled universal proxy if none explicitly linked
        if not proxies and raj_db.connected:
            for p in raj_db.core_db.proxies.find({"enabled": {"$ne": False}}).sort("priority", 1).limit(3):
                proxies.append(clean_doc(p))
        return proxies

    def _record_proxy_stat(self, proxy_id, success, latency_ms, status_code=0, err_msg=""):
        if not proxy_id or not raj_db.connected:
            return
        try:
            upd = {
                "$inc": {"requests_today": 1, "errors_today": 0 if success else 1},
                "$set": {
                    "last_latency_ms": round(latency_ms, 1),
                    "last_status_code": int(status_code),
                    "health_status": "HEALTHY" if success else ("RATE_LIMITED" if status_code == 429 else "DEGRADED"),
                    "last_error": "" if success else str(err_msg)[:160],
                    "last_checked_at": now_ist_str(),
                    "last_checked_ts": int(time.time()),
                },
            }
            raj_db.core_db.proxies.update_one({"proxy_id": str(proxy_id)}, upd)
        except Exception:
            pass

    # ---------------------------------------------------------------------
    # CORE DYNAMIC ENDPOINT EXECUTOR (WITH RETRY, FAILOVER & CIRCUIT BREAKER)
    # ---------------------------------------------------------------------
    def execute_endpoint(
        self,
        coaching_slug,
        endpoint_key,
        params=None,
        token="",
        uid="",
        use_cache=False,
        cache_ttl=300,
        override_proxy_id="",
    ):
        coaching = self.get_coaching(coaching_slug)
        if not coaching:
            return {"ok": False, "status_code": 404, "error": f"Coaching '{coaching_slug}' not found"}

        endpoints = coaching.get("endpoints") or {}
        ep_cfg = endpoints.get(endpoint_key)
        if not isinstance(ep_cfg, dict):
            return {"ok": False, "status_code": 404, "error": f"Endpoint '{endpoint_key}' not configured for '{coaching_slug}'"}

        # Check RAM Cache for read-only GET calls
        cache_key = ""
        method = str(ep_cfg.get("method") or "GET").strip().upper()
        if use_cache and method == "GET":
            sig_src = json.dumps({"s": coaching_slug, "e": endpoint_key, "p": params or {}, "u": uid}, sort_keys=True)
            cache_key = f"ep_resp::{coaching_slug}::{endpoint_key}::{abs(hash(sig_src))}"
            hit, _ = ram_cache.get(cache_key)
            if hit is not None:
                return {**hit, "from_cache": True}

        # Build context + compile target URL, Headers, Cookies, Body
        extra = dict(params or {})
        extra["token"] = token or extra.get("token", "")
        extra["uid"] = uid or extra.get("uid", "")
        ctx = build_context_vars(coaching, extra)

        raw_path = str(ep_cfg.get("path") or "").strip()
        resolved_path = render_template_str(raw_path, ctx, "endpoint_path")
        if resolved_path.startswith(("http://", "https://")):
            target_url = resolved_path
        else:
            base = ctx["base_url"]
            if not base:
                return {"ok": False, "status_code": 400, "error": "Coaching API Base URL is empty"}
            target_url = base + (resolved_path if resolved_path.startswith("/") else "/" + resolved_path)

        headers, cookie_str = self.compile_headers_and_cookies(coaching, ep_cfg, ctx)

        # Prepare POST/PUT body if configured
        body_type = str(ep_cfg.get("body_type") or "none").lower()
        body_tpl = str(ep_cfg.get("body_template") or "").strip()
        req_json = None
        req_data = None
        if method in ("POST", "PUT", "PATCH") and body_tpl:
            rendered_body = render_template_str(body_tpl, ctx, "endpoint_body")
            if body_type == "json":
                try:
                    req_json = json.loads(rendered_body)
                except Exception:
                    req_data = rendered_body
            elif body_type == "form":
                try:
                    req_data = json.loads(rendered_body)
                except Exception:
                    req_data = rendered_body
            else:
                req_data = rendered_body

        # Determine Proxy Mode & Attempt Chain
        api_cfg = coaching.get("api_config") or {}
        pr_cfg = coaching.get("proxy_routing") or {}
        ep_pmode = str(ep_cfg.get("proxy_mode") or "inherit").lower()
        proxy_mode = pr_cfg.get("default_proxy_mode", "direct_then_proxy") if ep_pmode == "inherit" else ep_pmode

        timeout_sec = max(3, min(25, int(api_cfg.get("timeout_sec", 12))))
        attempts = []  # list of (route_label, proxy_doc_or_none)

        if override_proxy_id:
            if override_proxy_id == "__DIRECT__":
                attempts.append(("DIRECT", None))
            else:
                ov_p = self.get_proxy(override_proxy_id)
                if ov_p:
                    attempts.append((ov_p.get("name", override_proxy_id), ov_p))
        else:
            proxies = self._collect_proxy_candidates(coaching, role="api")
            if proxy_mode == "direct_only":
                attempts.append(("DIRECT", None))
            elif proxy_mode == "proxy_only":
                for p in proxies:
                    attempts.append((p.get("name", p["proxy_id"]), p))
            else:
                attempts.append(("DIRECT", None))
                for p in proxies:
                    attempts.append((p.get("name", p["proxy_id"]), p))

        if not attempts:
            return {"ok": False, "status_code": 503, "error": "No available direct/proxy route configured"}

        # Execute through attempt chain with Circuit Breaker
        last_error = "Upstream call failed"
        last_status = 502
        trace_attempts = []

        for label, proxy_doc in attempts:
            cb_key = f"proxy::{proxy_doc['proxy_id']}" if proxy_doc else f"direct::{coaching_slug}"
            allowed, cb_state = circuit_breaker.allow_request(cb_key)
            if not allowed:
                trace_attempts.append({"route": label, "skipped": True, "reason": f"circuit_{cb_state}"})
                continue

            t0 = time.time()
            try:
                if proxy_doc:
                    call_url, call_headers = self.build_proxied_request(proxy_doc, target_url, headers, ctx)
                else:
                    call_url, call_headers = target_url, headers

                resp = self.http.request(
                    method=method,
                    url=call_url,
                    headers=call_headers,
                    json=req_json,
                    data=req_data,
                    timeout=(4, timeout_sec),
                )
                lat_ms = round((time.time() - t0) * 1000, 1)
                last_status = resp.status_code

                try:
                    raw_json = resp.json()
                except Exception:
                    raw_json = {"raw_text": resp.text[:4000]}

                if resp.ok:
                    circuit_breaker.record_success(cb_key)
                    if proxy_doc:
                        self._record_proxy_stat(proxy_doc["proxy_id"], True, lat_ms, resp.status_code)

                    # Crypto auto-decrypt + JSON Path + Field Normalizer
                    crypto_cfg = coaching.get("crypto_config") or {}
                    decrypted = self.crypto.auto_decrypt_object(raw_json, crypto_cfg)
                    extracted = extract_json_path(decrypted, ep_cfg.get("data_path", ""))
                    normalized = normalize_records(extracted, ep_cfg.get("field_map") or {})

                    result = {
                        "ok": True,
                        "status_code": resp.status_code,
                        "latency_ms": lat_ms,
                        "route_used": label,
                        "proxy_id": proxy_doc["proxy_id"] if proxy_doc else "",
                        "target_url": target_url,
                        "sent_headers_redacted": redact_sensitive(headers),
                        "cookie_applied": bool(cookie_str),
                        "attempts": trace_attempts + [{"route": label, "status": resp.status_code, "ms": lat_ms}],
                        "raw": raw_json,
                        "decrypted": decrypted,
                        "data": extracted,
                        "normalized": normalized,
                        "from_cache": False,
                    }
                    if endpoint_key == "video_details":
                        result["media_links"] = pick_best_hd_media_links(extracted if isinstance(extracted, dict) else decrypted)

                    if cache_key:
                        ram_cache.set(cache_key, result, ttl_sec=cache_ttl)
                    return result

                # Non-2xx response -> record failure & continue failover chain
                last_error = f"{label}: HTTP {resp.status_code}"
                trace_attempts.append({"route": label, "status": resp.status_code, "ms": lat_ms, "error": last_error})
                if resp.status_code in (403, 429, 500, 502, 503, 504):
                    circuit_breaker.record_failure(cb_key, last_error)
                    if proxy_doc:
                        self._record_proxy_stat(proxy_doc["proxy_id"], False, lat_ms, resp.status_code, last_error)
                        event_bus.emit("proxy.failure", {"proxy_id": proxy_doc["proxy_id"], "status": resp.status_code, "coaching": coaching_slug})
                else:
                    # 400/401/404 upstream logical errors shouldn't open proxy circuit
                    return {
                        "ok": False,
                        "status_code": resp.status_code,
                        "latency_ms": lat_ms,
                        "route_used": label,
                        "target_url": target_url,
                        "sent_headers_redacted": redact_sensitive(headers),
                        "attempts": trace_attempts,
                        "raw": raw_json,
                        "error": last_error,
                    }
            except Exception as e:
                lat_ms = round((time.time() - t0) * 1000, 1)
                last_error = f"{label}: {str(e)[:140]}"
                trace_attempts.append({"route": label, "status": 0, "ms": lat_ms, "error": last_error})
                circuit_breaker.record_failure(cb_key, last_error)
                if proxy_doc:
                    self._record_proxy_stat(proxy_doc["proxy_id"], False, lat_ms, 0, last_error)
                    event_bus.emit("proxy.failure", {"proxy_id": proxy_doc["proxy_id"], "error": last_error, "coaching": coaching_slug})

        # Point 153: Safe Stale Fallback if all upstream routes failed
        if cache_key:
            stale, is_stale = ram_cache.get(cache_key, allow_stale=True)
            if stale is not None and is_stale:
                return {**stale, "from_cache": True, "stale_fallback": True, "upstream_warning": last_error}

        obs_engine.record_error("proxy_engine", f"{coaching_slug}/{endpoint_key}", last_error)
        return {
            "ok": False,
            "status_code": last_status,
            "target_url": target_url,
            "sent_headers_redacted": redact_sensitive(headers),
            "attempts": trace_attempts,
            "error": last_error,
        }

    # ---------------------------------------------------------------------
    # BUILT-IN LIVE API WORKBENCH (MINI-POSTMAN INSIDE ADMIN PANEL)
    # ---------------------------------------------------------------------
    def run_workbench_test(self, coaching_slug, endpoint_key, params=None, token="", uid="", override_proxy_id=""):
        res = self.execute_endpoint(
            coaching_slug=coaching_slug,
            endpoint_key=endpoint_key,
            params=params or {},
            token=token,
            uid=uid,
            use_cache=False,
            override_proxy_id=override_proxy_id,
        )
        # Keep raw preview bounded so Admin UI stays snappy & saves bandwidth
        preview = copy.deepcopy(res)
        if isinstance(preview.get("raw"), dict):
            s = json.dumps(preview["raw"], default=str)
            if len(s) > 25000:
                preview["raw_truncated"] = True
                preview["raw"] = {"preview": s[:25000] + "... [TRUNCATED]"}
        return preview

    # ---------------------------------------------------------------------
    # STREAM URL MASKING & PROXY ROUTING FOR PORTAL PLAYER
    # ---------------------------------------------------------------------
    def wrap_stream_url_for_coaching(self, coaching_slug, raw_stream_url):
        url = str(raw_stream_url or "").strip()
        if not url or not url.startswith("http"):
            return url
        coaching = self.get_coaching(coaching_slug)
        if not coaching:
            return url
        proxies = self._collect_proxy_candidates(coaching, role="stream")
        if not proxies:
            return url
        p = proxies[0]
        p_base = str(p.get("url") or "").strip().rstrip("/")
        is_m3u8 = ".m3u8" in url.lower()
        route = "/stream" if is_m3u8 else "/proxy"
        extra_q = ""
        if p.get("access_key"):
            extra_q = f"&pkey={quote(str(p['access_key']), safe='')}"
        return f"{p_base}{route}?url={quote(url, safe='')}{extra_q}"

    # ---------------------------------------------------------------------
    # CLOUDFLARE PROXY HEALTH TESTER (POINTS 106, 140)
    # ---------------------------------------------------------------------
    def test_proxy_health(self, proxy_id):
        p = self.get_proxy(proxy_id)
        if not p:
            return {"ok": False, "error": "Proxy not found"}
        p_base = str(p.get("url") or "").strip().rstrip("/")
        health_url = f"{p_base}/health"
        t0 = time.time()
        try:
            r = self.http.get(health_url, timeout=(3, 7))
            lat_ms = round((time.time() - t0) * 1000, 1)
            ok = r.ok
            body = {}
            try:
                body = r.json()
            except Exception:
                body = {"text": r.text[:200]}
            self._record_proxy_stat(proxy_id, ok, lat_ms, r.status_code, "" if ok else f"HTTP {r.status_code}")
            self.invalidate_proxy_cache(proxy_id)
            return {
                "ok": ok,
                "proxy_id": proxy_id,
                "name": p.get("name"),
                "status_code": r.status_code,
                "latency_ms": lat_ms,
                "health_status": "HEALTHY" if ok else "DOWN",
                "worker_info": body,
                "checked_at": now_ist_str(),
            }
        except Exception as e:
            lat_ms = round((time.time() - t0) * 1000, 1)
            self._record_proxy_stat(proxy_id, False, lat_ms, 0, str(e)[:120])
            self.invalidate_proxy_cache(proxy_id)
            return {
                "ok": False,
                "proxy_id": proxy_id,
                "name": p.get("name"),
                "status_code": 0,
                "latency_ms": lat_ms,
                "health_status": "DOWN",
                "error": str(e)[:140],
                "checked_at": now_ist_str(),
            }

    def test_all_proxies_health(self):
        raj_db.ensure_connected()
        results = []
        for p in raj_db.core_db.proxies.find({}):
            results.append(self.test_proxy_health(p["proxy_id"]))
        return results

    # ---------------------------------------------------------------------
    # DYNAMIC CUSTOM URL SLUG RESOLVER (UNLIMITED LINKS PER COACHING)
    # ---------------------------------------------------------------------
    def resolve_custom_route(self, route_slug, pin=""):
        """
        Resolves `?u=<custom-slug>` for the Universal Student Portal.
        Supports: ACTIVE / DISABLED / REDIRECT / Expiry Date / PIN / Batch Whitelist
        + Global & Per-Coaching Maintenance Guards.
        """
        raj_db.ensure_connected()
        clean_slug = re.sub(r"[^a-z0-9-]+", "-", str(route_slug or "").strip().lower()).strip("-")
        if not clean_slug:
            return {"ok": False, "action": "NOT_FOUND", "message": "Invalid link slug."}

        sys_cfg = raj_db.get_system_settings()
        sys_block = sys_cfg.get("system") or {}
        emg = sys_cfg.get("emergency") or {}

        if emg.get("stop_all") or emg.get("emergency_lockdown") or sys_block.get("maintenance_mode"):
            return {
                "ok": False,
                "action": "MAINTENANCE",
                "title": "System Maintenance",
                "message": sys_block.get("maintenance_message") or "Portal abhi update par hai.",
                "eta": sys_block.get("maintenance_eta") or "",
            }

        route = raj_db.core_db.custom_routes.find_one({"slug": clean_slug})
        # Also allow direct resolution by coaching slug if no custom route exists
        if not route:
            direct_coaching = self.get_coaching(clean_slug)
            if direct_coaching:
                route = {
                    "slug": clean_slug,
                    "coaching_slug": direct_coaching["slug"],
                    "status": "ACTIVE",
                    "redirect_to": "",
                    "expires_at": "",
                    "access_pin": "",
                    "allowed_course_ids": [],
                    "ui_override": {},
                    "is_default_slug": True,
                }
            else:
                return {"ok": False, "action": "NOT_FOUND", "message": "Yeh portal link maujood nahi hai ya hata diya gaya hai."}

        r_status = str(route.get("status") or "ACTIVE").upper()
        if r_status == "DISABLED":
            return {
                "ok": False,
                "action": "DISABLED",
                "title": "Link Disabled",
                "message": route.get("disabled_message") or "Yeh link admin dwara band kar diya gaya hai. Naye link ke liye contact karein.",
            }

        if r_status == "REDIRECT" and route.get("redirect_to"):
            return {
                "ok": True,
                "action": "REDIRECT",
                "redirect_to": str(route["redirect_to"]).strip(),
            }

        # Check optional expiry date (YYYY-MM-DD)
        exp_str = str(route.get("expires_at") or "").strip()
        if exp_str:
            try:
                exp_dt = datetime.strptime(exp_str[:10], "%Y-%m-%d").date()
                if now_ist().date() > exp_dt:
                    return {
                        "ok": False,
                        "action": "EXPIRED",
                        "title": "Link Expired",
                        "message": "Is custom portal link ki validity samapt ho chuki hai.",
                    }
            except Exception:
                pass

        # Check optional PIN lock
        req_pin = str(route.get("access_pin") or "").strip()
        if req_pin and str(pin or "").strip() != req_pin:
            return {
                "ok": False,
                "action": "PIN_REQUIRED",
                "slug": clean_slug,
                "message": "Is portal link ko kholne ke liye Access PIN dalein.",
            }

        coaching = self.get_coaching(route.get("coaching_slug"))
        if not coaching:
            return {"ok": False, "action": "NOT_FOUND", "message": "Linked coaching profile missing."}

        c_status = str(coaching.get("status") or "LIVE").upper()
        if c_status != "LIVE":
            return {
                "ok": False,
                "action": "MAINTENANCE",
                "title": f"{coaching['name']} — {c_status}",
                "message": coaching.get("maintenance_message") or "Yeh coaching abhi maintenance par hai.",
            }

        # Increment route visit counter asynchronously-safe
        if not route.get("is_default_slug"):
            try:
                raj_db.core_db.custom_routes.update_one(
                    {"slug": clean_slug},
                    {"$inc": {"hits": 1}, "$set": {"last_hit_at": now_ist_str()}},
                )
            except Exception:
                pass

        # Compile SAFE public config (ZERO raw secrets, tokens, or internal keys leaked!)
        portal_ui = deep_merge(sys_cfg.get("ui_global") or {}, coaching.get("portal_ui") or {})
        if isinstance(route.get("ui_override"), dict) and route["ui_override"]:
            portal_ui = deep_merge(portal_ui, route["ui_override"])

        return {
            "ok": True,
            "action": "LOAD_PORTAL",
            "route_slug": clean_slug,
            "coaching": {
                "slug": coaching["slug"],
                "name": coaching["name"],
                "category": coaching.get("category", ""),
                "logo_url": coaching.get("logo_url", ""),
                "accent_color": coaching.get("accent_color", "#0284c7"),
                "notice_bar": coaching.get("notice_bar") or {},
                "feature_flags": coaching.get("feature_flags") or {},
                "playback_mode": (coaching.get("archiver_config") or {}).get("playback_mode", "vault_first"),
            },
            "allowed_course_ids": route.get("allowed_course_ids") or [],
            "portal_ui": portal_ui,
            "player_pdf": sys_cfg.get("player_pdf_global") or {},
            "pwa": sys_cfg.get("pwa_offline") or {},
            "legal": sys_cfg.get("legal") or {},
            "app_remote": coaching.get("app_remote_config") or {},
            "bandwidth_mode": bandwidth_guard.get_mode(),
        }


# Singleton engine imported by Backend Blueprints
raj_proxy_engine = RajProxyAndCoachingEngine()
