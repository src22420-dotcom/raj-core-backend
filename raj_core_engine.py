# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 4/22: raj_core_engine.py
# Bounded 25MB LRU RAM Cache, 4.5GB Bandwidth Guard, Distributed Traces,
# Redacted Audit/Error Logs, Event Bus, Webhooks, IF-THEN Automation,
# Circuit Breaker, Rate/Abuse Limiter, Idempotency, Validation/Dependency/
# Drift Checker, RBAC/JWT/MFA Auth & Approval Workflow Engine
# =========================================================================

import collections
import functools
import hashlib
import hmac
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
import requests
from flask import g, jsonify, request

from raj_config import (
    ADMIN_MASTER_KEY,
    BW_ABSOLUTE_CAP_BYTES,
    BW_ECO_THRESHOLD_BYTES,
    BW_FLUSH_INTERVAL_SEC,
    BW_LOCK_THRESHOLD_BYTES,
    ENVIRONMENT,
    FALLBACK_TG_ADMIN_IDS,
    FALLBACK_TG_BOT_TOKEN,
    JWT_SECRET,
    RAM_CACHE_MAX_ITEMS,
    RAM_CACHE_MAX_MB,
)
from raj_db import (
    clean_doc,
    compute_dict_diff,
    current_month_key,
    new_id,
    now_ist_str,
    raj_db,
    redact_sensitive,
)


# =========================================================================
# 1. BOUNDED 25 MB LRU RAM CACHE (MULTI-LAYER CACHE + STALE FALLBACK)
# =========================================================================
class BoundedRamCache:
    def __init__(self, max_items=RAM_CACHE_MAX_ITEMS, max_mb=RAM_CACHE_MAX_MB):
        self._lock = threading.RLock()
        self._store = collections.OrderedDict()  # key -> {val, exp, bytes, created_ts}
        self.max_items = max(50, int(max_items))
        self.max_bytes = int(max(2.0, float(max_mb)) * 1024 * 1024)
        self.current_bytes = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def _estimate_bytes(self, value):
        try:
            return len(json.dumps(value, default=str).encode("utf-8"))
        except Exception:
            return 512

    def get(self, key, allow_stale=False):
        now = time.time()
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                self.misses += 1
                return None, False
            if entry["exp"] >= now:
                self._store.move_to_end(key)
                self.hits += 1
                return entry["val"], False
            if allow_stale:
                self.hits += 1
                return entry["val"], True
            self._remove_key_unlocked(key)
            self.misses += 1
            return None, False

    def set(self, key, value, ttl_sec=600):
        sz = self._estimate_bytes(value)
        if sz > (self.max_bytes // 2):
            return False  # Never let a single giant payload blow up RAM
        now = time.time()
        with self._lock:
            if key in self._store:
                self._remove_key_unlocked(key)
            while (
                len(self._store) >= self.max_items
                or (self.current_bytes + sz) > self.max_bytes
            ) and self._store:
                oldest_key, oldest_entry = self._store.popitem(last=False)
                self.current_bytes = max(0, self.current_bytes - oldest_entry["bytes"])
                self.evictions += 1
            self._store[key] = {
                "val": value,
                "exp": now + max(5, int(ttl_sec)),
                "bytes": sz,
                "created_ts": int(now),
            }
            self.current_bytes += sz
        return True

    def _remove_key_unlocked(self, key):
        entry = self._store.pop(key, None)
        if entry:
            self.current_bytes = max(0, self.current_bytes - entry["bytes"])

    def delete(self, key):
        with self._lock:
            self._remove_key_unlocked(key)

    def purge(self, prefix=""):
        with self._lock:
            if not prefix:
                count = len(self._store)
                self._store.clear()
                self.current_bytes = 0
                return count
            keys = [k for k in self._store.keys() if k.startswith(prefix)]
            for k in keys:
                self._remove_key_unlocked(k)
            return len(keys)

    def stats(self):
        with self._lock:
            total = self.hits + self.misses
            hit_rate = round((self.hits / total) * 100.0, 1) if total > 0 else 0.0
            return {
                "keys": len(self._store),
                "max_keys": self.max_items,
                "used_mb": round(self.current_bytes / (1024 * 1024), 3),
                "max_mb": round(self.max_bytes / (1024 * 1024), 2),
                "hits": self.hits,
                "misses": self.misses,
                "hit_rate_pct": hit_rate,
                "evictions": self.evictions,
            }


# =========================================================================
# 2. TELEGRAM ALERT & ESCALATION ENGINE (POINTS 42, 82)
# =========================================================================
class AlertManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._cooldowns = {}  # alert_key -> last_sent_ts

    def _get_bot_and_chats(self):
        bot_token = ""
        chat_ids = []
        try:
            if raj_db.connected:
                settings = raj_db.get_system_settings()
                raw_chats = str((settings.get("telegram_core") or {}).get("admin_chat_ids") or "")
                chat_ids = [c.strip() for c in raw_chats.replace("\n", ",").split(",") if c.strip()]
                bot_doc = raj_db.core_db.tg_bots.find_one({"active": {"$ne": False}}, sort=[("order", 1)])
                if bot_doc and bot_doc.get("token"):
                    bot_token = str(bot_doc["token"]).strip()
        except Exception:
            pass
        if not bot_token:
            bot_token = FALLBACK_TG_BOT_TOKEN
        if not chat_ids:
            chat_ids = list(FALLBACK_TG_ADMIN_IDS)
        return bot_token, chat_ids

    def send_telegram_alert(self, title, body_html, severity="WARNING", alert_key="", cooldown_sec=300):
        now = time.time()
        if alert_key:
            with self._lock:
                last = self._cooldowns.get(alert_key, 0)
                if (now - last) < cooldown_sec:
                    return False
                self._cooldowns[alert_key] = now

        # Always save alert to dashboard alerts collection
        try:
            if raj_db.connected:
                raj_db.logs_db.alerts.insert_one({
                    "alert_id": new_id("alrt"),
                    "severity": str(severity).upper(),
                    "title": str(title)[:180],
                    "message": str(body_html)[:1000],
                    "alert_key": str(alert_key),
                    "acknowledged": False,
                    "created_at": now_ist_str(),
                    "ts": int(now),
                })
        except Exception:
            pass

        bot_token, chat_ids = self._get_bot_and_chats()
        if not bot_token or not chat_ids:
            return False

        icon = {"CRITICAL": "🚨", "ERROR": "❌", "WARNING": "⚠️", "INFO": "ℹ️"}.get(str(severity).upper(), "🔔")
        text = f"{icon} <b>[{severity}] {title}</b>\n{body_html}\n<i>{now_ist_str()}</i>"

        def _dispatch():
            url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
            for cid in chat_ids:
                try:
                    requests.post(
                        url,
                        json={"chat_id": cid, "text": text[:3900], "parse_mode": "HTML", "disable_web_page_preview": True},
                        timeout=8,
                    )
                except Exception:
                    pass

        threading.Thread(target=_dispatch, daemon=True).start()
        return True


# =========================================================================
# 3. RENDER 4.5 GB REAL-TIME BANDWIDTH GUARD
# =========================================================================
class BandwidthGuard:
    def __init__(self, alert_mgr):
        self._lock = threading.RLock()
        self.alert_mgr = alert_mgr
        self._pending_out = 0
        self._pending_in = 0
        self._pending_reqs = 0
        self._pending_pings = 0
        self._last_flush_ts = time.time()
        self._cached_db_bytes = 0
        self._cached_month = current_month_key()
        self._eco_alerted = False
        self._lock_alerted = False
        self._sync_initial()

    def _sync_initial(self):
        try:
            if raj_db.connected:
                doc = raj_db.get_bandwidth_doc()
                self._cached_db_bytes = int(doc.get("bytes_out", 0))
                self._cached_month = doc.get("month", current_month_key())
                self._eco_alerted = bool(doc.get("eco_alert_sent", False))
                self._lock_alerted = bool(doc.get("lock_alert_sent", False))
        except Exception:
            pass

    def record(self, bytes_out, bytes_in=0, is_ping=False):
        now = time.time()
        should_flush = False
        with self._lock:
            cur_mk = current_month_key()
            if cur_mk != self._cached_month:
                self._cached_month = cur_mk
                self._cached_db_bytes = 0
                self._pending_out = 0
                self._pending_in = 0
                self._pending_reqs = 0
                self._pending_pings = 0
                self._eco_alerted = False
                self._lock_alerted = False

            self._pending_out += max(0, int(bytes_out))
            self._pending_in += max(0, int(bytes_in))
            self._pending_reqs += 1
            if is_ping:
                self._pending_pings += 1

            total_est = self._cached_db_bytes + self._pending_out
            if (now - self._last_flush_ts) >= BW_FLUSH_INTERVAL_SEC or self._pending_out >= (2 * 1024 * 1024):
                should_flush = True

        if should_flush:
            self.flush()

        # Automatic Yellow ECO / Red LOCK threshold alerts
        if total_est >= BW_LOCK_THRESHOLD_BYTES and not self._lock_alerted:
            self._lock_alerted = True
            self._mark_alert_flag("lock_alert_sent")
            self.alert_mgr.send_telegram_alert(
                "Render Bandwidth RED LOCK (4.2 GB)",
                f"Monthly outbound reached <b>{round(total_est / (1024 ** 3), 2)} GB / 4.5 GB</b>. Heavy public routes auto-locked to protect free tier.",
                severity="CRITICAL",
                alert_key="bw_red_lock",
                cooldown_sec=3600,
            )
        elif total_est >= BW_ECO_THRESHOLD_BYTES and not self._eco_alerted:
            self._eco_alerted = True
            self._mark_alert_flag("eco_alert_sent")
            self.alert_mgr.send_telegram_alert(
                "Render Bandwidth YELLOW ECO (3.5 GB)",
                f"Monthly outbound reached <b>{round(total_est / (1024 ** 3), 2)} GB / 4.5 GB</b>. Cloudflare Edge TTL auto-increased 3x.",
                severity="WARNING",
                alert_key="bw_yellow_eco",
                cooldown_sec=3600,
            )

    def _mark_alert_flag(self, field_name):
        try:
            if raj_db.connected:
                raj_db.core_db.bandwidth_usage.update_one(
                    {"_id": f"bw_{current_month_key()}"},
                    {"$set": {field_name: True, "updated_at": now_ist_str()}},
                )
        except Exception:
            pass

    def flush(self):
        with self._lock:
            p_out = self._pending_out
            p_in = self._pending_in
            p_reqs = self._pending_reqs
            p_pings = self._pending_pings
            self._pending_out = 0
            self._pending_in = 0
            self._pending_reqs = 0
            self._pending_pings = 0
            self._last_flush_ts = time.time()

        if p_out == 0 and p_reqs == 0:
            return
        try:
            if raj_db.connected:
                doc = raj_db.add_bandwidth_bytes(p_out, p_in, p_reqs, p_pings)
                if doc:
                    with self._lock:
                        self._cached_db_bytes = int(doc.get("bytes_out", 0))
        except Exception:
            with self._lock:
                self._pending_out += p_out
                self._pending_in += p_in
                self._pending_reqs += p_reqs
                self._pending_pings += p_pings

    def get_mode(self):
        with self._lock:
            total = self._cached_db_bytes + self._pending_out
        if total >= BW_LOCK_THRESHOLD_BYTES:
            return "LOCKED"
        if total >= BW_ECO_THRESHOLD_BYTES:
            return "ECO"
        return "NORMAL"

    def get_summary(self):
        with self._lock:
            p_out = self._pending_out
        return raj_db.get_bandwidth_summary(pending_bytes_out=p_out)


# =========================================================================
# 4. OBSERVABILITY, DISTRIBUTED TRACES, AUDIT & ERROR CENTER (POINTS 25, 79-81, 101-102)
# =========================================================================
class ObservabilityEngine:
    def __init__(self):
        self._lock = threading.RLock()
        self.started_ts = int(time.time())
        self._endpoint_stats = {}  # path -> {count, errors, total_ms, max_ms}
        self._recent_req_ring = collections.deque(maxlen=250)

    def record_http_metric(self, path, method, status_code, latency_ms, bytes_out=0, trace_id=""):
        now = int(time.time())
        with self._lock:
            key = f"{method} {path}"
            st = self._endpoint_stats.setdefault(key, {"count": 0, "errors": 0, "total_ms": 0.0, "max_ms": 0.0})
            st["count"] += 1
            if int(status_code) >= 400:
                st["errors"] += 1
            st["total_ms"] += float(latency_ms)
            st["max_ms"] = max(st["max_ms"], float(latency_ms))
            self._recent_req_ring.append({
                "ts": now,
                "time": now_ist_str(),
                "method": method,
                "path": path,
                "status": int(status_code),
                "ms": round(latency_ms, 1),
                "bytes": int(bytes_out),
                "trace_id": trace_id,
            })

    def get_metrics_summary(self):
        with self._lock:
            top_endpoints = []
            total_reqs = 0
            total_errs = 0
            total_ms = 0.0
            for k, v in self._endpoint_stats.items():
                total_reqs += v["count"]
                total_errs += v["errors"]
                total_ms += v["total_ms"]
                avg = round(v["total_ms"] / max(1, v["count"]), 1)
                top_endpoints.append({
                    "endpoint": k,
                    "count": v["count"],
                    "errors": v["errors"],
                    "avg_ms": avg,
                    "max_ms": round(v["max_ms"], 1),
                })
            top_endpoints.sort(key=lambda x: x["count"], reverse=True)
            slow_endpoints = sorted(top_endpoints, key=lambda x: x["avg_ms"], reverse=True)[:10]
            recent = list(self._recent_req_ring)[-40:]

        uptime_sec = int(time.time()) - self.started_ts
        err_rate = round((total_errs / total_reqs) * 100.0, 2) if total_reqs > 0 else 0.0
        avg_lat = round(total_ms / total_reqs, 1) if total_reqs > 0 else 0.0

        return {
            "uptime_seconds": uptime_sec,
            "uptime_hours": round(uptime_sec / 3600.0, 2),
            "requests_since_boot": total_reqs,
            "errors_since_boot": total_errs,
            "error_rate_pct": err_rate,
            "avg_latency_ms": avg_lat,
            "top_endpoints": top_endpoints[:15],
            "slow_endpoints": slow_endpoints,
            "recent_requests": list(reversed(recent)),
        }

    def log_audit(self, actor, module, action, target_id="", old_val=None, new_val=None, status="SUCCESS", reason="", ip=""):
        try:
            if not raj_db.connected:
                return ""
            aid = new_id("aud")
            doc = {
                "audit_id": aid,
                "actor": str(actor or "system"),
                "module": str(module or "system"),
                "action": str(action or "UNKNOWN").upper(),
                "target_id": str(target_id or ""),
                "old_value": redact_sensitive(old_val) if old_val is not None else None,
                "new_value": redact_sensitive(new_val) if new_val is not None else None,
                "status": str(status).upper(),
                "reason": str(reason or "")[:240],
                "ip": str(ip or ""),
                "created_at": now_ist_str(),
                "ts": int(time.time()),
            }
            raj_db.logs_db.audit_logs.insert_one(doc)
            return aid
        except Exception:
            return ""

    def log_category(self, category, level, service, message, meta=None, ttl_days=14):
        """Point 79 & 80: Structured redacted logging (app, api, security, worker, deployment, payment, notification)."""
        try:
            if not raj_db.connected:
                return
            allowed_cats = {"app", "api", "security", "admin", "worker", "deployment", "database", "payment", "notification"}
            cat = str(category).lower() if str(category).lower() in allowed_cats else "app"
            exp = datetime.now(timezone.utc) + timedelta(days=max(1, int(ttl_days)))
            raj_db.logs_db[f"{cat}_logs"].insert_one({
                "log_id": new_id("log"),
                "level": str(level or "INFO").upper(),
                "service": str(service or "raj_core"),
                "message": str(message)[:500],
                "meta": redact_sensitive(meta or {}),
                "created_at": now_ist_str(),
                "ts": int(time.time()),
                "expires_at": exp,
            })
        except Exception:
            pass

    def record_error(self, service, endpoint, message, trace_id="", severity="ERROR", meta=None):
        """Point 81: Grouped Error Center with frequency, first_seen, last_seen & status."""
        try:
            if not raj_db.connected:
                return ""
            sig = hashlib.sha1(f"{service}::{endpoint}::{str(message)[:140]}".encode("utf-8")).hexdigest()[:12]
            err_id = f"err_{sig}"
            now_s = now_ist_str()
            now_ts = int(time.time())
            raj_db.logs_db.error_logs.update_one(
                {"error_id": err_id},
                {
                    "$set": {
                        "service": str(service),
                        "endpoint": str(endpoint),
                        "message": str(message)[:400],
                        "severity": str(severity).upper(),
                        "last_trace_id": str(trace_id),
                        "last_meta": redact_sensitive(meta or {}),
                        "last_seen": now_s,
                        "ts": now_ts,
                    },
                    "$inc": {"frequency": 1},
                    "$setOnInsert": {
                        "error_id": err_id,
                        "first_seen": now_s,
                        "status": "OPEN",
                        "assigned_to": "",
                        "resolution_note": "",
                    },
                },
                upsert=True,
            )
            return err_id
        except Exception:
            return ""

    def save_trace(self, trace_id, method, path, status_code, duration_ms, spans=None, error="", actor=""):
        """Point 102: Distributed Trace persistence (3-day auto TTL to stay light on MongoDB)."""
        try:
            if not raj_db.connected:
                return
            # Only persist traces for slow requests (>500ms), errors, or admin mutations to keep DB lean
            if status_code < 400 and duration_ms < 500 and not spans and method == "GET":
                return
            raj_db.logs_db.traces.insert_one({
                "trace_id": str(trace_id),
                "method": method,
                "path": path,
                "status_code": int(status_code),
                "duration_ms": round(duration_ms, 1),
                "spans": redact_sensitive(spans or []),
                "error": str(error or "")[:240],
                "actor": str(actor or ""),
                "created_at": now_ist_str(),
                "ts": int(time.time()),
                "expires_at": datetime.now(timezone.utc) + timedelta(days=3),
            })
        except Exception:
            pass


# =========================================================================
# 5. CIRCUIT BREAKER MANAGER (POINT 150)
# =========================================================================
class CircuitBreakerManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._circuits = {}  # key -> {state, failures, opened_ts, half_open_calls, last_err}

    def _get_policy(self):
        try:
            pol = (raj_db.get_system_settings().get("policies") or {}).get("circuit_breaker") or {}
            return {
                "enabled": bool(pol.get("enabled", True)),
                "failure_threshold": max(2, int(pol.get("failure_threshold", 5))),
                "recovery_timeout_sec": max(15, int(pol.get("recovery_timeout_sec", 120))),
                "half_open_max_calls": max(1, int(pol.get("half_open_max_calls", 2))),
            }
        except Exception:
            return {"enabled": True, "failure_threshold": 5, "recovery_timeout_sec": 120, "half_open_max_calls": 2}

    def allow_request(self, key):
        pol = self._get_policy()
        if not pol["enabled"]:
            return True, "DISABLED"
        now = time.time()
        with self._lock:
            c = self._circuits.get(key)
            if not c or c["state"] == "CLOSED":
                return True, "CLOSED"
            if c["state"] == "OPEN":
                if (now - c["opened_ts"]) >= pol["recovery_timeout_sec"]:
                    c["state"] = "HALF_OPEN"
                    c["half_open_calls"] = 1
                    return True, "HALF_OPEN"
                return False, "OPEN"
            if c["state"] == "HALF_OPEN":
                if c["half_open_calls"] < pol["half_open_max_calls"]:
                    c["half_open_calls"] += 1
                    return True, "HALF_OPEN"
                return False, "HALF_OPEN_LIMIT"
        return True, "CLOSED"

    def record_success(self, key):
        with self._lock:
            self._circuits[key] = {
                "state": "CLOSED",
                "failures": 0,
                "opened_ts": 0,
                "half_open_calls": 0,
                "last_err": "",
                "updated_at": now_ist_str(),
            }

    def record_failure(self, key, err_msg=""):
        pol = self._get_policy()
        with self._lock:
            c = self._circuits.setdefault(key, {
                "state": "CLOSED", "failures": 0, "opened_ts": 0, "half_open_calls": 0, "last_err": ""
            })
            c["failures"] += 1
            c["last_err"] = str(err_msg)[:160]
            c["updated_at"] = now_ist_str()
            if c["failures"] >= pol["failure_threshold"]:
                c["state"] = "OPEN"
                c["opened_ts"] = time.time()

    def reset(self, key=""):
        with self._lock:
            if key:
                self._circuits.pop(key, None)
            else:
                self._circuits.clear()

    def snapshot(self):
        with self._lock:
            return {k: dict(v) for k, v in self._circuits.items()}


# =========================================================================
# 6. TRAFFIC, RATE LIMIT & ABUSE GUARD (POINTS 13, 54, 83, 84)
# =========================================================================
class TrafficGuard:
    def __init__(self):
        self._lock = threading.RLock()
        self._windows = {}       # key -> deque of timestamps
        self._login_fails = {}   # key -> {count, locked_until}

    def check_rate_limit(self, key, limit_per_min=120):
        now = time.time()
        cutoff = now - 60.0
        with self._lock:
            dq = self._windows.setdefault(key, collections.deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= max(5, int(limit_per_min)):
                return False, len(dq)
            dq.append(now)
            return True, len(dq)

    def check_ip_access(self, ip, is_admin_route=False):
        try:
            sec = (raj_db.get_system_settings().get("security") or {})
            blocklist = set(sec.get("ip_blocklist") or [])
            if ip in blocklist:
                return False, "IP is blocked by Raj Security Center"
            if is_admin_route:
                allowlist = [x.strip() for x in (sec.get("admin_ip_allowlist") or []) if x.strip()]
                if allowlist and ip not in allowlist:
                    return False, "IP not in Admin Allowlist"
        except Exception:
            pass
        return True, ""

    def record_login_failure(self, identifier):
        now = time.time()
        try:
            sec = (raj_db.get_system_settings().get("security") or {})
            max_fails = max(3, int(sec.get("max_login_failures", 5)))
            lock_mins = max(1, int(sec.get("lockout_minutes", 15)))
        except Exception:
            max_fails, lock_mins = 5, 15

        with self._lock:
            entry = self._login_fails.setdefault(identifier, {"count": 0, "locked_until": 0})
            entry["count"] += 1
            if entry["count"] >= max_fails:
                entry["locked_until"] = now + (lock_mins * 60)
                return True, lock_mins
            return False, 0

    def is_login_locked(self, identifier):
        now = time.time()
        with self._lock:
            entry = self._login_fails.get(identifier)
            if not entry:
                return False, 0
            if entry["locked_until"] > now:
                return True, int(entry["locked_until"] - now)
            if entry["locked_until"] > 0 and entry["locked_until"] <= now:
                self._login_fails.pop(identifier, None)
        return False, 0

    def clear_login_failures(self, identifier):
        with self._lock:
            self._login_fails.pop(identifier, None)


# =========================================================================
# 7. IDEMPOTENCY CONTROL (POINT 143)
# =========================================================================
class IdempotencyGuard:
    def check_or_lock(self, idem_key, scope="default", ttl_sec=3600):
        """Returns (is_duplicate, cached_response_or_none)."""
        if not idem_key or not raj_db.connected:
            return False, None
        doc_id = f"{scope}::{idem_key}"
        existing = raj_db.core_db.idempotency_keys.find_one({"_id": doc_id})
        if existing:
            return True, existing.get("response")
        try:
            raj_db.core_db.idempotency_keys.insert_one({
                "_id": doc_id,
                "scope": scope,
                "status": "PROCESSING",
                "response": None,
                "created_at": now_ist_str(),
                "expires_at": datetime.now(timezone.utc) + timedelta(seconds=max(60, int(ttl_sec))),
            })
            return False, None
        except Exception:
            existing = raj_db.core_db.idempotency_keys.find_one({"_id": doc_id})
            return True, (existing.get("response") if existing else None)

    def complete(self, idem_key, scope, response_payload):
        if not idem_key or not raj_db.connected:
            return
        raj_db.core_db.idempotency_keys.update_one(
            {"_id": f"{scope}::{idem_key}"},
            {"$set": {"status": "COMPLETED", "response": response_payload, "updated_at": now_ist_str()}},
        )


# =========================================================================
# 8. EVENT BUS, WEBHOOK DISPATCHER & IF-THEN AUTOMATION ENGINE (56, 88-90, 98, 141-142)
# =========================================================================
class EventAndAutomationEngine:
    def __init__(self, alert_mgr, cache_mgr, obs_mgr):
        self.alert_mgr = alert_mgr
        self.cache_mgr = cache_mgr
        self.obs_mgr = obs_mgr
        self._rule_cooldowns = {}
        self._lock = threading.RLock()

    def _eval_condition(self, cond, payload):
        field = str(cond.get("field") or "")
        op = str(cond.get("op") or "equals").lower()
        target = cond.get("value")
        actual = payload.get(field)

        try:
            if op == "equals":
                return str(actual) == str(target)
            if op == "not_equals":
                return str(actual) != str(target)
            if op == "greater_than":
                return float(actual) > float(target)
            if op == "less_than":
                return float(actual) < float(target)
            if op == "contains":
                return str(target).lower() in str(actual or "").lower()
            if op == "starts_with":
                return str(actual or "").lower().startswith(str(target).lower())
            if op == "status_is":
                return str(actual or "").upper() == str(target or "").upper()
        except Exception:
            return False
        return False

    def _execute_action(self, action_obj, event_name, payload, rule_name):
        atype = str(action_obj.get("type") or "alert").lower()
        params = action_obj.get("params") or {}

        if atype == "alert":
            self.alert_mgr.send_telegram_alert(
                f"Automation: {rule_name}",
                f"Event: <code>{event_name}</code>\nDetail: {params.get('message') or json.dumps(redact_sensitive(payload))[:260]}",
                severity=params.get("severity", "WARNING"),
                alert_key=f"rule_{rule_name}",
                cooldown_sec=int(params.get("cooldown_sec", 300)),
            )
        elif atype == "flush_cache":
            self.cache_mgr.purge(params.get("prefix", ""))
        elif atype == "pause_termux":
            if raj_db.connected:
                raj_db.core_db.system_settings.update_one(
                    {"_id": "master_config"},
                    {"$set": {"termux_global.state": "PAUSED", "updated_at": now_ist_str()}},
                )
        elif atype == "resume_termux":
            if raj_db.connected:
                raj_db.core_db.system_settings.update_one(
                    {"_id": "master_config"},
                    {"$set": {"termux_global.state": "RUNNING", "updated_at": now_ist_str()}},
                )
        elif atype == "maintenance":
            if raj_db.connected:
                raj_db.core_db.system_settings.update_one(
                    {"_id": "master_config"},
                    {"$set": {
                        "system.maintenance_mode": bool(params.get("enabled", True)),
                        "system.maintenance_message": str(params.get("message") or "Automated safety maintenance"),
                        "updated_at": now_ist_str(),
                    }},
                )

        self.obs_mgr.log_audit(
            actor="automation_engine",
            module="automation",
            action=f"RULE_{atype.upper()}",
            target_id=rule_name,
            new_val={"event": event_name, "params": params},
            reason=f"Triggered by {event_name}",
        )

    def _dispatch_webhooks(self, event_name, payload):
        if not raj_db.connected:
            return
        hooks = list(raj_db.core_db.webhooks.find({
            "enabled": {"$ne": False},
            "$or": [{"events": event_name}, {"events": "*"}],
        }))
        if not hooks:
            return

        body_str = json.dumps({
            "event": event_name,
            "timestamp": now_ist_str(),
            "data": redact_sensitive(payload),
        }, default=str)

        def _send_all():
            for h in hooks:
                hid = h.get("webhook_id", "")
                url = str(h.get("url") or "").strip()
                if not url.startswith(("http://", "https://")):
                    continue
                secret = str(h.get("secret") or "")
                sig = hmac.new(secret.encode("utf-8"), body_str.encode("utf-8"), hashlib.sha256).hexdigest() if secret else ""
                hdrs = {"Content-Type": "application/json", "X-Raj-Event": event_name}
                if sig:
                    hdrs["X-Raj-Signature-256"] = f"sha256={sig}"

                retries = max(1, min(5, int(h.get("retries", 2))))
                timeout = max(3, min(20, int(h.get("timeout_sec", 8))))
                ok = False
                status_code = 0
                err_txt = ""
                for _ in range(retries):
                    try:
                        r = requests.post(url, data=body_str, headers=hdrs, timeout=timeout)
                        status_code = r.status_code
                        if r.ok:
                            ok = True
                            break
                        err_txt = f"HTTP {r.status_code}"
                    except Exception as e:
                        err_txt = str(e)[:140]
                    time.sleep(1.0)

                try:
                    raj_db.logs_db.webhook_deliveries.insert_one({
                        "delivery_id": new_id("whd"),
                        "webhook_id": hid,
                        "event": event_name,
                        "url": url,
                        "success": ok,
                        "status_code": status_code,
                        "error": err_txt,
                        "created_at": now_ist_str(),
                        "ts": int(time.time()),
                    })
                except Exception:
                    pass

        threading.Thread(target=_send_all, daemon=True).start()

    def emit(self, event_name, payload=None):
        """Point 142: Central Event Bus -> Automation Rules + Webhooks + Event Log."""
        data = payload if isinstance(payload, dict) else {"value": payload}
        now = time.time()

        try:
            if raj_db.connected:
                rules = list(raj_db.core_db.automation_rules.find({
                    "enabled": {"$ne": False},
                    "trigger": event_name,
                }))
                for rule in rules:
                    rid = str(rule.get("rule_id") or "")
                    cooldown = max(0, int(rule.get("cooldown_sec", 60)))
                    with self._lock:
                        last_ts = self._rule_cooldowns.get(rid, 0)
                        if (now - last_ts) < cooldown:
                            continue
                    conds = rule.get("conditions") or []
                    if all(self._eval_condition(c, data) for c in conds):
                        with self._lock:
                            self._rule_cooldowns[rid] = now
                        for act in (rule.get("actions") or []):
                            self._execute_action(act, event_name, data, rule.get("name", rid))
        except Exception as e:
            self.obs_mgr.record_error("automation_engine", event_name, str(e))

        self._dispatch_webhooks(event_name, data)


# =========================================================================
# 9. VALIDATOR, DEPENDENCY CHECKER & DRIFT DETECTOR (POINTS 44-46, 154, 159)
# =========================================================================
class ConfigGuardEngine:
    URL_RE = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)

    def validate_proxy_payload(self, data):
        errors = []
        if not str(data.get("name") or "").strip():
            errors.append("Proxy name is required.")
        url = str(data.get("url") or "").strip()
        if not self.URL_RE.match(url):
            errors.append("Proxy URL must start with http:// or https://")
        fmt = str(data.get("request_format") or "query").lower()
        if fmt not in ("query", "path_stream", "path_proxy", "header_target", "custom_template"):
            errors.append(f"Unsupported request_format: {fmt}")
        return (len(errors) == 0), errors

    def validate_coaching_payload(self, data):
        errors = []
        warnings = []
        slug = str(data.get("slug") or data.get("name") or "").strip()
        if not slug:
            errors.append("Coaching name or slug is required.")
        api_cfg = data.get("api_config") or {}
        base_url = str(api_cfg.get("api_base_url") or "").strip()
        if base_url and not self.URL_RE.match(base_url):
            errors.append("api_config.api_base_url must be a valid http(s) URL.")
        if not base_url and api_cfg.get("adapter_type") != "static_json":
            warnings.append("API Base URL blank hai — jab tak URL nahi dalenge live API fetch nahi chalega.")
        return (len(errors) == 0), errors, warnings

    def run_dependency_check(self):
        """Points 45 & 154: Cross-module Dependency Checker & Feature Dependency Warnings."""
        warnings = []
        blockers = []
        if not raj_db.connected:
            return {"ok": False, "blockers": ["MongoDB disconnected"], "warnings": []}

        settings = raj_db.get_system_settings()
        proxies = {p["proxy_id"]: p for p in raj_db.core_db.proxies.find({})}
        coachings = list(raj_db.core_db.coachings.find({}))
        workers = list(raj_db.core_db.worker_devices.find({"revoked": {"$ne": True}}))

        # 1. Proxy -> Coaching API Dependency
        for c in coachings:
            pr = c.get("proxy_routing") or {}
            mode = pr.get("default_proxy_mode", "direct_then_proxy")
            pid = pr.get("api_proxy_id", "")
            if mode == "proxy_only":
                if not pid or pid not in proxies:
                    blockers.append(f"Coaching '{c['slug']}' Proxy-Only par hai par koi valid API Proxy assigned nahi hai.")
                elif not proxies[pid].get("enabled", True):
                    blockers.append(f"Coaching '{c['slug']}' ka assigned proxy '{proxies[pid].get('name')}' DISABLED hai — API kaam nahi karegi.")

        # 2. Termux Worker vs Active Queue
        wc = settings.get("termux_global") or {}
        if wc.get("state") == "PAUSED" or (not wc.get("yt_worker_enabled", True) and not wc.get("tg_worker_enabled", True)):
            warnings.append("Termux upload engines paused/stopped hain — naye pending lectures process nahi honge.")
        if not workers:
            warnings.append("Abhi koi Termux Worker device paired nahi hai — 1-Click Termux Kit se pair karein.")

        # 3. Telegram Backup Channel vs Auto-Forward
        tg_core = settings.get("telegram_core") or {}
        if tg_core.get("enabled") and tg_core.get("auto_forward_master") and not tg_core.get("master_backup_channel_id"):
            warnings.append("Telegram Auto-Forward ON hai par Master Backup Channel ID set nahi hai.")

        # 4. Feature Flag Dependencies (Point 154)
        flags = {f["flag_id"]: f for f in raj_db.core_db.feature_flags.find({})}
        for fid, fdoc in flags.items():
            if fdoc.get("enabled"):
                for dep_id in (fdoc.get("depends_on") or []):
                    dep = flags.get(dep_id)
                    if dep and not dep.get("enabled"):
                        warnings.append(f"Feature '{fid}' enabled hai par uski dependency '{dep_id}' disabled hai.")

        # 5. DB Storage Cap Guard
        db_ov = raj_db.get_database_overview()
        if db_ov.get("storage_full"):
            blockers.append("Ek ya zyada MongoDB shards 450 MB cap par pahunch chuke hain! Naya shard URI add karein.")

        return {
            "ok": len(blockers) == 0,
            "blockers": blockers,
            "warnings": warnings,
            "checked_at": now_ist_str(),
        }

    def detect_config_drift(self):
        """Point 159: Compares baseline/staging config vs live production config."""
        if not raj_db.connected:
            return {"drifted": False, "diff": {}}
        live = raj_db.get_system_settings()
        baseline = raj_db.core_db.staging_configs.find_one({"_id": "expected_production_baseline"})
        if not baseline:
            return {
                "drifted": False,
                "baseline_exists": False,
                "message": "Abhi koi Expected Production Baseline lock nahi hai. Staging panel se baseline save karein.",
            }
        diff = compute_dict_diff(baseline.get("snapshot") or {}, live)
        return {
            "drifted": diff["has_changes"],
            "baseline_exists": True,
            "baseline_updated_at": baseline.get("updated_at", ""),
            "diff": diff,
            "checked_at": now_ist_str(),
        }


# =========================================================================
# 10. SECURITY, RBAC, MFA, JWT & APPROVAL ENGINE (POINTS 6-7, 53, 91-92, 155-157)
# =========================================================================
class SecurityAndPolicyEngine:
    def create_admin_jwt(self, admin_doc, ttl_hours=72):
        now_ts = int(time.time())
        payload = {
            "sub": admin_doc.get("username", "raj_super"),
            "admin_id": admin_doc.get("admin_id", "adm_super_01"),
            "role": admin_doc.get("role_id", "super_admin"),
            "iat": now_ts,
            "exp": now_ts + (max(1, int(ttl_hours)) * 3600),
            "jti": new_id("jti"),
            "type": "admin",
        }
        token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
        if raj_db.connected:
            raj_db.core_db.admin_sessions.insert_one({
                "jti": payload["jti"],
                "username": payload["sub"],
                "role": payload["role"],
                "ip": request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip() if request else "",
                "ua": (request.headers.get("User-Agent", "") if request else "")[:160],
                "revoked": False,
                "created_at": now_ist_str(),
                "ts": now_ts,
            })
        return token

    def verify_jwt(self, token_str, expected_type="admin"):
        try:
            decoded = jwt.decode(token_str, JWT_SECRET, algorithms=["HS256"])
            if expected_type and decoded.get("type") != expected_type:
                return None, "Invalid token type"
            jti = decoded.get("jti")
            if jti and raj_db.connected and expected_type == "admin":
                sess = raj_db.core_db.admin_sessions.find_one({"jti": jti})
                if sess and sess.get("revoked"):
                    return None, "Session revoked"
            return decoded, ""
        except jwt.ExpiredSignatureError:
            return None, "Token expired"
        except Exception:
            return None, "Invalid token"

    def verify_mfa_totp(self, secret_enc, code):
        secret = raj_db.vault_crypto.decrypt(secret_enc)
        if not secret:
            return False
        totp = pyotp.TOTP(secret)
        return bool(totp.verify(str(code or "").strip(), valid_window=1))

    def check_permission(self, role_id, module_id, action="VIEW"):
        if role_id == "super_admin":
            return True
        if not raj_db.connected:
            return False
        role = raj_db.core_db.roles.find_one({"role_id": role_id})
        if not role:
            return False
        mods = role.get("modules") or []
        acts = role.get("actions") or []
        mod_ok = ("*" in mods) or (not module_id) or (module_id in mods)
        act_ok = ("*" in acts) or (str(action).upper() in acts)
        return bool(mod_ok and act_ok)

    def authenticate_admin_request(self):
        """
        Supports both:
        1) Master Key via `X-Raj-Admin-Key` (for fast Super Admin / automation access)
        2) Admin JWT via `Authorization: Bearer <jwt>` (for multi-admin RBAC + MFA)
        """
        ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "0.0.0.0").split(",")[0].strip()
        ip_ok, ip_err = traffic_guard.check_ip_access(ip, is_admin_route=True)
        if not ip_ok:
            return False, None, ip_err, 403

        master_key = (request.headers.get("X-Raj-Admin-Key") or request.args.get("admin_key") or "").strip()
        if master_key and hmac.compare_digest(master_key, ADMIN_MASTER_KEY):
            return True, {"username": "raj_super", "role": "super_admin", "auth_via": "master_key", "ip": ip}, "", 200

        auth_hdr = (request.headers.get("Authorization") or "").strip()
        if auth_hdr.lower().startswith("bearer "):
            tok = auth_hdr[7:].strip()
            decoded, err = self.verify_jwt(tok, expected_type="admin")
            if decoded:
                if raj_db.connected:
                    adm = raj_db.core_db.admins.find_one({"username": decoded["sub"]})
                    if adm and adm.get("status") != "ACTIVE":
                        return False, None, "Admin account is frozen/disabled", 403
                return True, {
                    "username": decoded["sub"],
                    "role": decoded.get("role", "viewer"),
                    "jti": decoded.get("jti", ""),
                    "auth_via": "jwt",
                    "ip": ip,
                }, "", 200
            return False, None, err or "Invalid Admin JWT", 401

        return False, None, "Unauthorized: valid X-Raj-Admin-Key or Admin Bearer JWT required", 401

    def create_approval_request(self, action_type, target_id, payload, requested_by, reason=""):
        """Points 91, 92 & 157: Multi-Admin Change Approval Workflow."""
        raj_db.ensure_connected()
        req_id = new_id("apr")
        doc = {
            "approval_id": req_id,
            "action_type": str(action_type).upper(),
            "target_id": str(target_id),
            "payload": payload,
            "requested_by": str(requested_by),
            "reason": str(reason)[:240],
            "status": "PENDING",  # PENDING | APPROVED | REJECTED
            "reviewed_by": "",
            "review_note": "",
            "created_at": now_ist_str(),
            "updated_at": now_ist_str(),
            "ts": int(time.time()),
        }
        raj_db.core_db.approval_requests.insert_one(doc)
        alert_manager.send_telegram_alert(
            "Approval Required",
            f"Admin <b>{requested_by}</b> requested <code>{action_type}</code> on <b>{target_id}</b>.\nReason: {reason or 'N/A'}",
            severity="INFO",
            alert_key=f"apr_{req_id}",
            cooldown_sec=5,
        )
        return clean_doc(doc)


# =========================================================================
# SINGLETON INSTANCES & ROUTE DECORATORS
# =========================================================================
ram_cache = BoundedRamCache()
alert_manager = AlertManager()
bandwidth_guard = BandwidthGuard(alert_manager)
obs_engine = ObservabilityEngine()
circuit_breaker = CircuitBreakerManager()
traffic_guard = TrafficGuard()
idempotency_guard = IdempotencyGuard()
event_bus = EventAndAutomationEngine(alert_manager, ram_cache, obs_engine)
config_guard = ConfigGuardEngine()
security_engine = SecurityAndPolicyEngine()


def require_admin(module_id=None, action="VIEW"):
    """RBAC + Emergency Lockdown + Read-Only Mode + Audit-Ready Flask Decorator."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            ok, actor, err, code = security_engine.authenticate_admin_request()
            if not ok:
                obs_engine.log_category("security", "WARN", "admin_auth", f"Denied {request.path}: {err}")
                return jsonify({"status": "error", "message": err}), code

            if not security_engine.check_permission(actor["role"], module_id, action):
                obs_engine.log_category("security", "WARN", "rbac", f"{actor['username']} ({actor['role']}) blocked from {module_id}:{action}")
                return jsonify({
                    "status": "error",
                    "message": f"Permission denied: role '{actor['role']}' cannot perform {action} on '{module_id}'."
                }), 403

            # Enforce Read-Only Mode on write operations (except super_admin emergency/system routes)
            if request.method in ("POST", "PUT", "PATCH", "DELETE") and module_id not in ("emergency_center", "system"):
                try:
                    if raj_db.connected and (raj_db.get_system_settings().get("system") or {}).get("read_only_mode"):
                        if actor["role"] != "super_admin":
                            return jsonify({"status": "error", "message": "System is currently in Read-Only Mode."}), 423
                except Exception:
                    pass

            g.admin_actor = actor
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def require_worker_auth(fn):
    """Authenticates paired Termux devices via their revocable Worker Pair Token."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        tok = (request.headers.get("X-Raj-Worker-Token") or request.args.get("worker_token") or "").strip()
        if not tok:
            return jsonify({"status": "error", "message": "X-Raj-Worker-Token required"}), 401

        # Also allow master key for quick debugging
        if hmac.compare_digest(tok, ADMIN_MASTER_KEY):
            g.worker_device = {"worker_id": "master_debug_worker", "label": "Master Debug"}
            return fn(*args, **kwargs)

        tok_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        dev = raj_db.core_db.worker_devices.find_one({"pair_token_hash": tok_hash, "revoked": {"$ne": True}})
        if not dev:
            return jsonify({"status": "error", "message": "Invalid or revoked Termux Worker Token"}), 401

        g.worker_device = clean_doc(dev)
        return fn(*args, **kwargs)
    return wrapper


def get_client_ip():
    return (request.headers.get("X-Forwarded-For") or request.remote_addr or "0.0.0.0").split(",")[0].strip()


def api_ok(payload=None, message="", status_code=200, cache_ttl=0):
    body = {"status": "success"}
    if message:
        body["message"] = message
    if isinstance(payload, dict):
        body.update(payload)
    resp = jsonify(body)
    resp.status_code = status_code
    if cache_ttl > 0:
        resp.headers["X-Raj-Cache-TTL"] = str(int(cache_ttl))
    resp.headers["X-Raj-Bandwidth-Mode"] = bandwidth_guard.get_mode()
    return resp


def api_err(message, status_code=400, extra=None):
    body = {"status": "error", "message": str(message)}
    if isinstance(extra, dict):
        body.update(extra)
    resp = jsonify(body)
    resp.status_code = status_code
    return resp
