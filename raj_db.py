# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 3/22: raj_db.py
# Multi-Shard MongoDB Manager (450MB Auto-Cap), Client Pool Deduplication,
# Encrypted Secret Vault, Optimistic Locking, Config Versioning/Diff/Undo,
# Restart-Safe 4.5GB Bandwidth Store, DB Control Center & Dynamic Modules
# =========================================================================

import copy
import hashlib
import json
import re
import threading
import time
import uuid
from datetime import datetime, timedelta

import certifi
from cryptography.fernet import Fernet, InvalidToken
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import DuplicateKeyError, PyMongoError

from raj_config import (
    APP_VERSION,
    BW_ABSOLUTE_CAP_BYTES,
    BW_ECO_THRESHOLD_BYTES,
    BW_LOCK_THRESHOLD_BYTES,
    CORE_DB_NAME,
    CORE_MONGO_URI,
    CORE_MODULE_REGISTRY,
    COURSE_DB_NAME,
    COURSE_MONGO_URIS,
    DEFAULT_COACHING_TEMPLATE,
    DEFAULT_ROLES,
    DEFAULT_SYSTEM_SETTINGS,
    ENVIRONMENT,
    IST,
    LOGS_DB_NAME,
    LOGS_MONGO_URI,
    MAX_DB_SIZE_MB,
    SENSITIVE_FIELD_KEYWORDS,
    USERS_DB_NAME,
    USERS_MONGO_URI,
    VAULT_FERNET_KEY,
)

# =========================================================================
# TIME, SERIALIZATION & SENSITIVE DATA REDACTION HELPERS (POINT 80)
# =========================================================================
def now_ist():
    return datetime.now(IST)


def now_ist_str():
    return now_ist().strftime("%d-%m-%Y %I:%M:%S %p")


def current_month_key():
    return now_ist().strftime("%Y_%m")


def new_id(prefix=""):
    raw = uuid.uuid4().hex[:12]
    return f"{prefix}_{raw}" if prefix else raw


def deep_merge(base, override):
    out = copy.deepcopy(base)
    if not isinstance(override, dict):
        return out
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def clean_doc(doc):
    """Converts MongoDB documents cleanly to JSON-safe dicts."""
    if doc is None:
        return None
    if isinstance(doc, list):
        return [clean_doc(x) for x in doc]
    if isinstance(doc, dict):
        out = {}
        for k, v in doc.items():
            if k == "_id":
                out["_id"] = str(v)
            elif isinstance(v, datetime):
                out[k] = v.isoformat()
            elif isinstance(v, (dict, list)):
                out[k] = clean_doc(v)
            else:
                out[k] = v
        return out
    return doc


def redact_sensitive(obj, depth=0):
    """Point 80: Recursively masks passwords, tokens, cookies, OTPs & secrets."""
    if depth > 12:
        return "[TRUNCATED]"
    if isinstance(obj, list):
        return [redact_sensitive(x, depth + 1) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            is_secret = any(kw in kl for kw in SENSITIVE_FIELD_KEYWORDS)
            if is_secret and v not in (None, "", False, True):
                sval = str(v)
                if len(sval) > 8:
                    out[k] = f"{sval[:3]}***REDACTED***{sval[-3:]}"
                else:
                    out[k] = "***REDACTED***"
            else:
                out[k] = redact_sensitive(v, depth + 1)
        return out
    return obj


def compute_dict_diff(before, after, prefix=""):
    """Point 36 & 96: Produces structured ADDED / REMOVED / CHANGED / UNCHANGED diff."""
    added, removed, changed, unchanged = [], [], [], []
    b = before if isinstance(before, dict) else {}
    a = after if isinstance(after, dict) else {}
    all_keys = sorted(set(b.keys()) | set(a.keys()))

    for k in all_keys:
        if k in ("_id", "updated_at", "ts"):
            continue
        path = f"{prefix}.{k}" if prefix else k
        if k not in b:
            added.append({"path": path, "new": redact_sensitive({k: a[k]})[k]})
        elif k not in a:
            removed.append({"path": path, "old": redact_sensitive({k: b[k]})[k]})
        elif isinstance(b[k], dict) and isinstance(a[k], dict):
            sub = compute_dict_diff(b[k], a[k], path)
            added.extend(sub["added"])
            removed.extend(sub["removed"])
            changed.extend(sub["changed"])
            unchanged.extend(sub["unchanged"])
        elif b[k] != a[k]:
            changed.append({
                "path": path,
                "old": redact_sensitive({k: b[k]})[k],
                "new": redact_sensitive({k: a[k]})[k],
            })
        else:
            unchanged.append(path)

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged_count": len(unchanged),
        "has_changes": bool(added or removed or changed),
    }


# =========================================================================
# ENCRYPTED SECRET VAULT HELPER (POINT 52)
# =========================================================================
class SecretVaultCrypto:
    def __init__(self, fernet_key):
        self._fernet = Fernet(fernet_key)

    def encrypt(self, plaintext):
        raw = str(plaintext or "").encode("utf-8")
        return self._fernet.encrypt(raw).decode("utf-8")

    def decrypt(self, ciphertext):
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(str(ciphertext).encode("utf-8")).decode("utf-8")
        except (InvalidToken, Exception):
            return ""

    def fingerprint(self, plaintext):
        return hashlib.sha256(str(plaintext or "").encode("utf-8")).hexdigest()[:12]


# =========================================================================
# MASTER MULTI-SHARD DATABASE MANAGER
# =========================================================================
class RajDatabaseManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._clients_by_uri = {}
        self.vault_crypto = SecretVaultCrypto(VAULT_FERNET_KEY)

        self.connected = False
        self.init_error = ""
        self.core_db = None
        self.users_db = None
        self.logs_db = None
        self.course_shards = []  # [{"index": 1, "label": "COURSE-DB-1", "db": ..., "uri_hash": ...}]

        # Cached shard stats so DB stats command isn't spammed on every request
        self._shard_size_cache = {"ts": 0, "data": []}
        self._connect_all()
        if self.connected:
            self.bootstrap_defaults()

    def _get_or_create_client(self, uri):
        clean_uri = str(uri or "").strip()
        if not clean_uri:
            return None
        if clean_uri in self._clients_by_uri:
            return self._clients_by_uri[clean_uri]

        client = MongoClient(
            clean_uri,
            tls=True,
            tlsCAFile=certifi.where(),
            retryWrites=True,
            maxPoolSize=15,
            minPoolSize=1,
            serverSelectionTimeoutMS=8000,
            connectTimeoutMS=8000,
            socketTimeoutMS=15000,
        )
        client.admin.command("ping")
        self._clients_by_uri[clean_uri] = client
        return client

    def _connect_all(self):
        if not CORE_MONGO_URI:
            self.connected = False
            self.init_error = "MONGO_URI / RAJ_CORE_MONGO_URI environment variable missing!"
            return

        try:
            core_client = self._get_or_create_client(CORE_MONGO_URI)
            self.core_db = core_client[CORE_DB_NAME]

            users_client = self._get_or_create_client(USERS_MONGO_URI) if USERS_MONGO_URI else core_client
            self.users_db = users_client[USERS_DB_NAME]

            logs_client = self._get_or_create_client(LOGS_MONGO_URI) if LOGS_MONGO_URI else core_client
            self.logs_db = logs_client[LOGS_DB_NAME]

            self.course_shards = []
            for idx, curi in enumerate(COURSE_MONGO_URIS, start=1):
                try:
                    c_cli = self._get_or_create_client(curi)
                    db_suffix = "" if idx == 1 or curi != CORE_MONGO_URI else f"_s{idx}"
                    self.course_shards.append({
                        "index": idx,
                        "label": f"COURSE-DB-{idx}",
                        "db_name": f"{COURSE_DB_NAME}{db_suffix}",
                        "db": c_cli[f"{COURSE_DB_NAME}{db_suffix}"],
                        "uri_hash": hashlib.md5(curi.encode()).hexdigest()[:8],
                    })
                except Exception as se:
                    print(f"[RajDB] Course Shard #{idx} skipped: {se}")

            if not self.course_shards:
                self.course_shards.append({
                    "index": 1,
                    "label": "COURSE-DB-1",
                    "db_name": COURSE_DB_NAME,
                    "db": core_client[COURSE_DB_NAME],
                    "uri_hash": hashlib.md5(CORE_MONGO_URI.encode()).hexdigest()[:8],
                })

            self.connected = True
            self.init_error = ""
            print(
                f"[RajDB] Connected! Core={CORE_DB_NAME} | Users={USERS_DB_NAME} | "
                f"Logs={LOGS_DB_NAME} | CourseShards={len(self.course_shards)}"
            )
        except Exception as e:
            self.connected = False
            self.init_error = str(e)
            print(f"[RajDB] Connection Error: {e}")

    def ensure_connected(self):
        if not self.connected:
            with self._lock:
                if not self.connected:
                    self._connect_all()
        if not self.connected:
            raise RuntimeError(f"Database not connected: {self.init_error}")

    # =====================================================================
    # BOOTSTRAP INDEXES & DEFAULT SYSTEM DATA (IDEMPOTENT / CRASH-SAFE)
    # =====================================================================
    def bootstrap_defaults(self):
        try:
            # 1. Core DB Indexes
            self.core_db.coachings.create_index("slug", unique=True)
            self.core_db.custom_routes.create_index("slug", unique=True)
            self.core_db.custom_routes.create_index("coaching_slug")
            self.core_db.proxies.create_index("proxy_id", unique=True)
            self.core_db.worker_devices.create_index("worker_id", unique=True)
            self.core_db.worker_devices.create_index("pair_token_hash")
            self.core_db.tg_bots.create_index("bot_id", unique=True)
            self.core_db.yt_channels.create_index("client_key", unique=True)
            self.core_db.secrets.create_index([("name", ASCENDING), ("env", ASCENDING)], unique=True)
            self.core_db.roles.create_index("role_id", unique=True)
            self.core_db.admins.create_index("username", unique=True)
            self.core_db.custom_modules.create_index("id", unique=True)
            self.core_db.custom_module_records.create_index([("module_id", ASCENDING), ("created_ts", DESCENDING)])
            self.core_db.config_versions.create_index([("scope", ASCENDING), ("created_ts", DESCENDING)])
            self.core_db.idempotency_keys.create_index("expires_at", expireAfterSeconds=0)

            # 2. Course Shard Indexes
            for sh in self.course_shards:
                cdb = sh["db"]
                cdb.courses.create_index([("coaching_slug", ASCENDING), ("course_id", ASCENDING)], unique=True)
                cdb.subjects.create_index([("coaching_slug", ASCENDING), ("course_id", ASCENDING), ("subject_id", ASCENDING)], unique=True)
                cdb.topics.create_index([("coaching_slug", ASCENDING), ("course_id", ASCENDING), ("subject_id", ASCENDING), ("topic_id", ASCENDING)], unique=True)
                cdb.lectures.create_index([("coaching_slug", ASCENDING), ("lecture_id", ASCENDING)], unique=True)
                cdb.lectures.create_index([("status", ASCENDING), ("seq_index", ASCENDING)])
                cdb.scanner_tokens.create_index([("coaching_slug", ASCENDING), ("user_id", ASCENDING)], unique=True)

            # 3. Users & CBT DB Indexes
            self.users_db.users.create_index("user_id", unique=True)
            self.users_db.users.create_index([("coaching_slug", ASCENDING), ("phone", ASCENDING)])
            self.users_db.user_sessions.create_index("session_id", unique=True)
            self.users_db.cbt_exams.create_index("exam_id", unique=True)
            self.users_db.question_bank.create_index("q_id", unique=True)
            self.users_db.test_scores.create_index([("exam_id", ASCENDING), ("score", DESCENDING)])
            self.users_db.orders.create_index("order_id", unique=True)
            self.users_db.support_tickets.create_index("ticket_id", unique=True)

            # 4. Logs DB Indexes (TTL auto-cleanup protects M0 512MB quota)
            self.logs_db.audit_logs.create_index([("ts", DESCENDING)])
            self.logs_db.error_logs.create_index([("ts", DESCENDING)])
            self.logs_db.traces.create_index("trace_id")
            self.logs_db.traces.create_index("expires_at", expireAfterSeconds=0)
            self.logs_db.api_logs.create_index("expires_at", expireAfterSeconds=0)

            # 5. Seed Master System Settings (non-destructive)
            existing_settings = self.core_db.system_settings.find_one({"_id": "master_config"})
            if not existing_settings:
                seed = copy.deepcopy(DEFAULT_SYSTEM_SETTINGS)
                seed["_id"] = "master_config"
                seed["_version"] = 1
                seed["updated_at"] = now_ist_str()
                self.core_db.system_settings.insert_one(seed)

            # 6. Seed Default Roles (Point 6)
            for rid, rdata in DEFAULT_ROLES.items():
                self.core_db.roles.update_one(
                    {"role_id": rid},
                    {"$setOnInsert": {
                        "role_id": rid,
                        "is_system": True,
                        "created_at": now_ist_str(),
                        **rdata
                    }},
                    upsert=True
                )

            # 7. Seed Default Super Admin (Point 53)
            self.core_db.admins.update_one(
                {"username": "raj_super"},
                {"$setOnInsert": {
                    "admin_id": "adm_super_01",
                    "username": "raj_super",
                    "display_name": "Raj (Super Admin)",
                    "role_id": "super_admin",
                    "status": "ACTIVE",
                    "mfa_enabled": False,
                    "mfa_secret_enc": "",
                    "recovery_codes_hashes": [],
                    "created_at": now_ist_str(),
                    "last_login": ""
                }},
                upsert=True
            )

            # 8. Seed Initial Service Catalog (Point 135)
            default_services = [
                {"service_id": "svc_render_core", "name": "Raj Core Backend", "purpose": "Master Control API & Gateway", "environment": ENVIRONMENT, "criticality": "CRITICAL", "health_endpoint": "/api/health/selfcheck", "dependencies": ["svc_mongo_core"], "version": APP_VERSION},
                {"service_id": "svc_mongo_core", "name": "MongoDB Multi-Shard", "purpose": "Core, Course, Users & Logs Storage", "environment": ENVIRONMENT, "criticality": "CRITICAL", "health_endpoint": "/api/v1/admin/db/overview", "dependencies": [], "version": "Atlas"},
                {"service_id": "svc_cf_edge", "name": "Cloudflare Proxy Fleet", "purpose": "Edge Cache, 10-Min Cron & Stream Proxy", "environment": ENVIRONMENT, "criticality": "HIGH", "health_endpoint": "/health", "dependencies": ["svc_render_core"], "version": "Worker-v1"},
                {"service_id": "svc_termux_fleet", "name": "Termux Media Archiver", "purpose": "HD Download, YT Failover & TG 2GB Upload", "environment": ENVIRONMENT, "criticality": "MEDIUM", "health_endpoint": "/api/v1/admin/termux/fleet", "dependencies": ["svc_mongo_core", "svc_cf_edge"], "version": "Worker-v1"},
                {"service_id": "svc_student_portal", "name": "Universal Student Portal", "purpose": "White-Label Courses, Borderless Player & CBT", "environment": ENVIRONMENT, "criticality": "HIGH", "health_endpoint": "/api/v1/public/resolve", "dependencies": ["svc_cf_edge", "svc_render_core"], "version": "Portal-v1"},
            ]
            for svc in default_services:
                self.core_db.service_catalog.update_one(
                    {"service_id": svc["service_id"]},
                    {"$setOnInsert": {**svc, "owner": "Raj", "status": "Operational", "updated_at": now_ist_str()}},
                    upsert=True
                )

            # 9. Seed Core Data Dictionary (Point 128)
            default_dict = [
                {"field": "coaching_slug", "type": "string", "required": True, "source": "coachings", "used_by": ["API", "Portal", "Termux", "Reports"]},
                {"field": "course_id", "type": "string", "required": True, "source": "courses", "used_by": ["CMS", "Scanner", "Termux", "Portal"]},
                {"field": "lecture_id", "type": "string", "required": True, "source": "lectures", "used_by": ["Player", "Archiver", "Analytics"]},
                {"field": "proxy_id", "type": "string", "required": True, "source": "proxies", "used_by": ["Proxy Engine", "Termux", "Health Grid"]},
                {"field": "custom_route.slug", "type": "string", "required": True, "source": "custom_routes", "used_by": ["Portal URL Resolver", "Analytics"]},
                {"field": "exam_id", "type": "string", "required": True, "source": "cbt_exams", "used_by": ["CBT Engine", "Leaderboard", "Reports"]},
            ]
            for item in default_dict:
                self.core_db.data_dictionary.update_one(
                    {"field": item["field"]},
                    {"$setOnInsert": {**item, "updated_at": now_ist_str()}},
                    upsert=True
                )
        except Exception as e:
            print(f"[RajDB] Bootstrap warning: {e}")

    # =====================================================================
    # SYSTEM SETTINGS & OPTIMISTIC LOCKING (POINTS 145–146)
    # =====================================================================
    def get_system_settings(self):
        self.ensure_connected()
        doc = self.core_db.system_settings.find_one({"_id": "master_config"}) or {}
        merged = deep_merge(DEFAULT_SYSTEM_SETTINGS, doc)
        merged["_version"] = int(doc.get("_version", 1))
        merged["updated_at"] = doc.get("updated_at", now_ist_str())
        return merged

    def update_with_lock(self, db, collection_name, query, set_fields, expected_version=None):
        """
        Points 145 & 146: Concurrency Control + Optimistic Locking.
        Returns (ok, updated_doc_or_none, error_message).
        """
        self.ensure_connected()
        coll = db[collection_name]
        existing = coll.find_one(query)
        if not existing:
            return False, None, "Record not found"

        cur_ver = int(existing.get("_version", 1))
        if expected_version is not None:
            try:
                exp = int(expected_version)
            except (TypeError, ValueError):
                return False, None, "Invalid expected_version"
            if exp != cur_ver:
                return False, clean_doc(existing), (
                    f"Concurrency conflict: expected version {exp}, "
                    f"but record is already at version {cur_ver}. Refresh and retry."
                )

        payload = dict(set_fields)
        payload.pop("_id", None)
        payload.pop("_version", None)
        payload["updated_at"] = now_ist_str()

        lock_query = dict(query)
        if "_version" in existing:
            lock_query["_version"] = cur_ver
        else:
            lock_query["_version"] = {"$exists": False}

        res = coll.update_one(lock_query, {"$set": payload, "$inc": {"_version": 1}})
        if res.matched_count == 0:
            latest = coll.find_one(query)
            return False, clean_doc(latest), "Concurrent edit detected by another admin. Please refresh."

        return True, clean_doc(coll.find_one(query)), ""

    def save_system_settings(self, partial_updates, admin_actor="raj_super", reason="", expected_version=None):
        self.ensure_connected()
        before = self.get_system_settings()
        merged = deep_merge(before, partial_updates)

        set_fields = {k: merged[k] for k in DEFAULT_SYSTEM_SETTINGS if k in merged}
        ok, updated, err = self.update_with_lock(
            self.core_db, "system_settings", {"_id": "master_config"}, set_fields, expected_version
        )
        if not ok:
            return False, updated, err

        self.save_config_version(
            scope="system_settings",
            target_id="master_config",
            before_doc=before,
            after_doc=updated,
            actor=admin_actor,
            reason=reason or "System settings updated"
        )
        return True, updated, ""

    # =====================================================================
    # CONFIG VERSIONING, DIFF & ROLLBACK (POINTS 25, 36, 73, 96)
    # =====================================================================
    def save_config_version(self, scope, target_id, before_doc, after_doc, actor="system", reason=""):
        try:
            diff = compute_dict_diff(before_doc or {}, after_doc or {})
            ver_id = new_id("ver")
            entry = {
                "version_id": ver_id,
                "scope": str(scope),
                "target_id": str(target_id),
                "actor": str(actor),
                "reason": str(reason)[:240],
                "before_snapshot": copy.deepcopy(before_doc) if isinstance(before_doc, dict) else {},
                "after_snapshot": copy.deepcopy(after_doc) if isinstance(after_doc, dict) else {},
                "diff": diff,
                "created_at": now_ist_str(),
                "created_ts": int(time.time()),
            }
            self.core_db.config_versions.insert_one(entry)
            return ver_id
        except Exception:
            return ""

    def list_config_versions(self, scope=None, target_id=None, limit=30):
        self.ensure_connected()
        q = {}
        if scope:
            q["scope"] = str(scope)
        if target_id:
            q["target_id"] = str(target_id)
        rows = list(
            self.core_db.config_versions.find(
                q, {"before_snapshot": 0, "after_snapshot": 0}
            ).sort("created_ts", DESCENDING).limit(max(1, min(100, int(limit))))
        )
        return clean_doc(rows)

    def rollback_config_version(self, version_id, actor="raj_super", reason="Rollback"):
        self.ensure_connected()
        ver = self.core_db.config_versions.find_one({"version_id": str(version_id)})
        if not ver:
            return False, "Version snapshot not found"

        snap = ver.get("before_snapshot")
        if not isinstance(snap, dict) or not snap:
            return False, "No valid before_snapshot available for rollback"

        scope = ver.get("scope")
        target_id = ver.get("target_id")
        snap_clean = copy.deepcopy(snap)
        snap_clean.pop("_id", None)
        snap_clean.pop("_version", None)
        snap_clean["updated_at"] = now_ist_str()

        if scope == "system_settings":
            cur = self.get_system_settings()
            self.core_db.system_settings.update_one(
                {"_id": "master_config"},
                {"$set": snap_clean, "$inc": {"_version": 1}},
                upsert=True
            )
            self.save_config_version(scope, target_id, cur, snap_clean, actor, f"Rollback to {version_id}: {reason}")
            return True, "System settings rolled back successfully"

        if scope == "coaching":
            cur = self.core_db.coachings.find_one({"slug": target_id}) or {}
            self.core_db.coachings.update_one(
                {"slug": target_id},
                {"$set": snap_clean, "$inc": {"_version": 1}},
                upsert=True
            )
            self.save_config_version(scope, target_id, clean_doc(cur), snap_clean, actor, f"Rollback to {version_id}: {reason}")
            return True, f"Coaching '{target_id}' rolled back successfully"

        if scope == "proxy":
            cur = self.core_db.proxies.find_one({"proxy_id": target_id}) or {}
            self.core_db.proxies.update_one(
                {"proxy_id": target_id},
                {"$set": snap_clean, "$inc": {"_version": 1}},
                upsert=True
            )
            self.save_config_version(scope, target_id, clean_doc(cur), snap_clean, actor, f"Rollback to {version_id}: {reason}")
            return True, f"Proxy '{target_id}' rolled back successfully"

        return False, f"Unsupported rollback scope: {scope}"

    # =====================================================================
    # ENCRYPTED SECRET VAULT CRUD (POINT 52)
    # =====================================================================
    def set_secret(self, name, value, env=None, allowed_modules=None, expires_at="", actor="raj_super"):
        self.ensure_connected()
        clean_name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name or "").strip()).upper()
        if not clean_name:
            raise ValueError("Secret name required")
        env_name = str(env or ENVIRONMENT).strip().lower()
        enc = self.vault_crypto.encrypt(value)
        fp = self.vault_crypto.fingerprint(value)
        now_s = now_ist_str()

        self.core_db.secrets.update_one(
            {"name": clean_name, "env": env_name},
            {
                "$set": {
                    "name": clean_name,
                    "env": env_name,
                    "encrypted_value": enc,
                    "fingerprint": fp,
                    "allowed_modules": list(allowed_modules or ["*"]),
                    "expires_at": str(expires_at or ""),
                    "revoked": False,
                    "rotated_by": actor,
                    "updated_at": now_s,
                    "updated_ts": int(time.time()),
                },
                "$inc": {"rotation_count": 1},
                "$setOnInsert": {"created_at": now_s, "usage_count": 0, "last_used_by": ""},
            },
            upsert=True,
        )
        return {"name": clean_name, "env": env_name, "fingerprint": fp, "updated_at": now_s}

    def get_secret_value(self, name, env=None, caller_module="*"):
        """Internal backend use ONLY — never expose directly to API responses."""
        self.ensure_connected()
        env_name = str(env or ENVIRONMENT).strip().lower()
        doc = self.core_db.secrets.find_one({"name": str(name).upper(), "env": env_name, "revoked": {"$ne": True}})
        if not doc:
            return ""
        allowed = doc.get("allowed_modules") or ["*"]
        if "*" not in allowed and caller_module not in allowed:
            return ""
        self.core_db.secrets.update_one(
            {"_id": doc["_id"]},
            {"$inc": {"usage_count": 1}, "$set": {"last_used_by": caller_module, "last_used_at": now_ist_str()}}
        )
        return self.vault_crypto.decrypt(doc.get("encrypted_value", ""))

    def list_secrets_masked(self, env=None):
        self.ensure_connected()
        q = {"env": str(env).lower()} if env else {}
        docs = list(self.core_db.secrets.find(q, {"encrypted_value": 0}).sort("name", ASCENDING))
        return clean_doc(docs)

    def revoke_secret(self, name, env=None, actor="raj_super"):
        self.ensure_connected()
        env_name = str(env or ENVIRONMENT).strip().lower()
        res = self.core_db.secrets.update_one(
            {"name": str(name).upper(), "env": env_name},
            {"$set": {"revoked": True, "revoked_by": actor, "updated_at": now_ist_str()}}
        )
        return res.matched_count > 0

    # =====================================================================
    # RENDER 4.5 GB RESTART-SAFE BANDWIDTH PERSISTENCE
    # =====================================================================
    def get_bandwidth_doc(self, month_key=None):
        self.ensure_connected()
        mk = month_key or current_month_key()
        doc_id = f"bw_{mk}"
        doc = self.core_db.bandwidth_usage.find_one({"_id": doc_id})
        if not doc:
            doc = {
                "_id": doc_id,
                "month": mk,
                "bytes_out": 0,
                "bytes_in": 0,
                "requests_total": 0,
                "ping_requests": 0,
                "eco_alert_sent": False,
                "lock_alert_sent": False,
                "created_at": now_ist_str(),
                "updated_at": now_ist_str(),
            }
            try:
                self.core_db.bandwidth_usage.insert_one(doc)
            except DuplicateKeyError:
                doc = self.core_db.bandwidth_usage.find_one({"_id": doc_id}) or doc
        return doc

    def add_bandwidth_bytes(self, bytes_out, bytes_in=0, requests_inc=1, ping_inc=0, month_key=None):
        if not self.connected:
            return None
        mk = month_key or current_month_key()
        doc_id = f"bw_{mk}"
        self.core_db.bandwidth_usage.update_one(
            {"_id": doc_id},
            {
                "$inc": {
                    "bytes_out": max(0, int(bytes_out)),
                    "bytes_in": max(0, int(bytes_in)),
                    "requests_total": max(0, int(requests_inc)),
                    "ping_requests": max(0, int(ping_inc)),
                },
                "$set": {"updated_at": now_ist_str()},
                "$setOnInsert": {
                    "month": mk,
                    "eco_alert_sent": False,
                    "lock_alert_sent": False,
                    "created_at": now_ist_str(),
                },
            },
            upsert=True,
        )
        return self.core_db.bandwidth_usage.find_one({"_id": doc_id})

    def get_bandwidth_summary(self, pending_bytes_out=0):
        doc = self.get_bandwidth_doc() if self.connected else {"bytes_out": 0, "requests_total": 0, "ping_requests": 0, "month": current_month_key()}
        total_out = int(doc.get("bytes_out", 0)) + max(0, int(pending_bytes_out))
        gb_used = round(total_out / (1024 ** 3), 4)
        mb_used = round(total_out / (1024 ** 2), 2)
        cap_gb = round(BW_ABSOLUTE_CAP_BYTES / (1024 ** 3), 2)
        pct = min(100.0, round((total_out / max(1, BW_ABSOLUTE_CAP_BYTES)) * 100.0, 2))

        if total_out >= BW_LOCK_THRESHOLD_BYTES:
            mode = "LOCKED"
            color = "RED"
        elif total_out >= BW_ECO_THRESHOLD_BYTES:
            mode = "ECO"
            color = "YELLOW"
        else:
            mode = "NORMAL"
            color = "GREEN"

        return {
            "month": doc.get("month", current_month_key()),
            "bytes_out": total_out,
            "mb_used": mb_used,
            "gb_used": gb_used,
            "cap_gb": cap_gb,
            "eco_gb": round(BW_ECO_THRESHOLD_BYTES / (1024 ** 3), 2),
            "lock_gb": round(BW_LOCK_THRESHOLD_BYTES / (1024 ** 3), 2),
            "usage_pct": pct,
            "mode": mode,
            "color": color,
            "requests_total": int(doc.get("requests_total", 0)),
            "ping_requests": int(doc.get("ping_requests", 0)),
            "updated_at": doc.get("updated_at", now_ist_str()),
        }

    # =====================================================================
    # MULTI-SHARD COURSE STORAGE (450 MB AUTO-CAP PER SHARD)
    # =====================================================================
    def _get_db_size_mb(self, db):
        try:
            st = db.command("dbStats", scale=1024 * 1024)
            data_mb = float(st.get("dataSize", 0))
            idx_mb = float(st.get("indexSize", 0))
            return round(data_mb + idx_mb, 2)
        except Exception:
            return 0.0

    def get_course_shards_health(self, force_refresh=False):
        self.ensure_connected()
        now = time.time()
        if not force_refresh and (now - self._shard_size_cache["ts"] < 45) and self._shard_size_cache["data"]:
            return self._shard_size_cache["data"]

        out = []
        for sh in self.course_shards:
            cdb = sh["db"]
            t0 = time.time()
            size_mb = self._get_db_size_mb(cdb)
            lat_ms = round((time.time() - t0) * 1000, 1)
            is_full = size_mb >= MAX_DB_SIZE_MB
            out.append({
                "index": sh["index"],
                "label": sh["label"],
                "db_name": sh["db_name"],
                "size_mb": size_mb,
                "max_mb": MAX_DB_SIZE_MB,
                "usage_pct": min(100.0, round((size_mb / max(1.0, MAX_DB_SIZE_MB)) * 100.0, 1)),
                "is_full": is_full,
                "latency_ms": lat_ms,
                "courses": cdb.courses.estimated_document_count(),
                "lectures": cdb.lectures.estimated_document_count(),
            })

        self._shard_size_cache = {"ts": now, "data": out}
        return out

    def get_writable_course_shard(self):
        """Returns the first Course DB shard strictly below the 450 MB cap."""
        self.ensure_connected()
        health = self.get_course_shards_health()
        for idx, h in enumerate(health):
            if not h["is_full"]:
                return self.course_shards[idx]
        return None  # All shards >= 450 MB -> Triggers storage full guard!

    def find_all_course_shards(self, collection_name, query=None, projection=None, limit=0):
        self.ensure_connected()
        q = query or {}
        results = []
        for sh in self.course_shards:
            cur = sh["db"][collection_name].find(q, projection)
            if limit and limit > 0:
                cur = cur.limit(limit)
            for doc in cur:
                d = clean_doc(doc)
                d["_shard"] = sh["label"]
                results.append(d)
                if limit and len(results) >= limit:
                    return results
        return results

    def find_one_course_shards(self, collection_name, query):
        self.ensure_connected()
        for sh in self.course_shards:
            doc = sh["db"][collection_name].find_one(query)
            if doc:
                return sh, clean_doc(doc)
        return None, None

    def update_one_course_shards(self, collection_name, query, update_ops, upsert_if_missing=False):
        self.ensure_connected()
        for sh in self.course_shards:
            res = sh["db"][collection_name].update_one(query, update_ops, upsert=False)
            if res.matched_count > 0:
                return True, sh["label"]
        if upsert_if_missing:
            wsh = self.get_writable_course_shard()
            if not wsh:
                return False, "STORAGE_FULL_450MB"
            wsh["db"][collection_name].update_one(query, update_ops, upsert=True)
            return True, wsh["label"]
        return False, "NOT_FOUND"

    # =====================================================================
    # DATABASE CONTROL CENTER (POINTS 50 & 51)
    # =====================================================================
    def _inspect_single_db(self, label, db):
        t0 = time.time()
        try:
            st = db.command("dbStats", scale=1024 * 1024)
            lat_ms = round((time.time() - t0) * 1000, 1)
            colls = sorted(db.list_collection_names())
            size_mb = round(float(st.get("dataSize", 0)) + float(st.get("indexSize", 0)), 2)
            total_docs = int(st.get("objects", 0))
            status = "HEALTHY"
            if size_mb >= MAX_DB_SIZE_MB:
                status = "FULL_LOCKED"
            elif size_mb >= (MAX_DB_SIZE_MB * 0.85):
                status = "WARNING"
            return {
                "label": label,
                "db_name": db.name,
                "status": status,
                "size_mb": size_mb,
                "max_mb": MAX_DB_SIZE_MB,
                "usage_pct": min(100.0, round((size_mb / max(1.0, MAX_DB_SIZE_MB)) * 100.0, 1)),
                "collections_count": len(colls),
                "collections": colls,
                "documents_total": total_docs,
                "latency_ms": lat_ms,
            }
        except Exception as e:
            return {
                "label": label,
                "db_name": getattr(db, "name", "unknown"),
                "status": "DOWN",
                "error": str(e)[:150],
                "size_mb": 0,
                "max_mb": MAX_DB_SIZE_MB,
                "latency_ms": round((time.time() - t0) * 1000, 1),
            }

    def get_database_overview(self):
        self.ensure_connected()
        dbs = [
            self._inspect_single_db("CORE-CONFIG-DB", self.core_db),
            self._inspect_single_db("USERS-CBT-DB", self.users_db),
            self._inspect_single_db("LOGS-OBS-DB", self.logs_db),
        ]
        for sh in self.course_shards:
            dbs.append(self._inspect_single_db(sh["label"], sh["db"]))

        storage_full = any(d.get("status") == "FULL_LOCKED" for d in dbs)
        return {
            "connected": self.connected,
            "storage_full": storage_full,
            "max_mb_per_db": MAX_DB_SIZE_MB,
            "databases": dbs,
            "checked_at": now_ist_str(),
        }

    def resolve_db_by_key(self, db_key):
        self.ensure_connected()
        k = str(db_key or "core").strip().lower()
        if k in ("core", "core-config-db"):
            return self.core_db
        if k in ("users", "users-cbt-db"):
            return self.users_db
        if k in ("logs", "logs-obs-db"):
            return self.logs_db
        for sh in self.course_shards:
            if k in (sh["label"].lower(), f"course_{sh['index']}", "course"):
                return sh["db"]
        return self.core_db

    def inspect_collection_schema(self, db_key, collection_name, sample_size=25):
        """Point 50.3 & 50.4: Schema Viewer + Index List."""
        db = self.resolve_db_by_key(db_key)
        coll = db[collection_name]
        docs = list(coll.find({}).limit(max(1, min(100, int(sample_size)))))
        field_types = {}
        for d in docs:
            for k, v in d.items():
                tname = type(v).__name__
                field_types.setdefault(k, set()).add(tname)

        schema = [
            {"field": k, "types": sorted(list(ts))}
            for k, ts in sorted(field_types.items())
        ]
        indexes = []
        for idx_name, idx_info in coll.index_information().items():
            indexes.append({
                "name": idx_name,
                "keys": idx_info.get("key", []),
                "unique": bool(idx_info.get("unique", False)),
            })
        return {
            "db": db.name,
            "collection": collection_name,
            "document_count": coll.estimated_document_count(),
            "schema": schema,
            "indexes": indexes,
        }

    def detect_db_anomalies(self):
        """Points 50.10, 50.11, 65: Duplicate & Orphan Record Detector."""
        self.ensure_connected()
        coaching_slugs = {d["slug"] for d in self.core_db.coachings.find({}, {"slug": 1})}

        orphan_routes = [
            r["slug"] for r in self.core_db.custom_routes.find({}, {"slug": 1, "coaching_slug": 1})
            if r.get("coaching_slug") not in coaching_slugs
        ]

        orphan_courses = 0
        dup_lectures = 0
        seen_lecs = set()
        for sh in self.course_shards:
            for c in sh["db"].courses.find({}, {"coaching_slug": 1}):
                if c.get("coaching_slug") and c["coaching_slug"] not in coaching_slugs:
                    orphan_courses += 1
            for l in sh["db"].lectures.find({}, {"coaching_slug": 1, "lecture_id": 1}):
                key = f"{l.get('coaching_slug')}::{l.get('lecture_id')}"
                if key in seen_lecs:
                    dup_lectures += 1
                else:
                    seen_lecs.add(key)

        return {
            "orphan_custom_routes": orphan_routes,
            "orphan_courses_count": orphan_courses,
            "cross_shard_duplicate_lectures": dup_lectures,
            "checked_at": now_ist_str(),
        }

    def run_safe_retention_cleanup(self):
        """Point 50.12 & 85: Retention-based Safe Cleanup on Logs DB."""
        self.ensure_connected()
        ret = (self.get_system_settings().get("policies") or {}).get("retention") or {}
        now_ts = int(time.time())
        deleted = {}

        rules = [
            ("app_logs", int(ret.get("app_logs_days", 14))),
            ("api_logs", int(ret.get("api_logs_days", 7))),
            ("error_logs", int(ret.get("error_logs_days", 30))),
            ("security_logs", int(ret.get("security_logs_days", 90))),
            ("audit_logs", int(ret.get("audit_logs_days", 180))),
        ]
        for cname, days in rules:
            cutoff = now_ts - (max(1, days) * 86400)
            res = self.logs_db[cname].delete_many({"ts": {"$lt": cutoff}})
            deleted[cname] = res.deleted_count

        return {"deleted": deleted, "ran_at": now_ist_str()}

    # =====================================================================
    # AUTO-DISCOVERY DYNAMIC MODULE REGISTRY (ADD NEW FEATURES LIVE!)
    # =====================================================================
    def list_all_modules(self):
        """
        Merges built-in CORE_MODULE_REGISTRY with dynamically created custom modules.
        Admin Panel reads this endpoint to auto-render every new feature automatically!
        """
        self.ensure_connected()
        base = copy.deepcopy(CORE_MODULE_REGISTRY)
        custom = list(self.core_db.custom_modules.find({"enabled": {"$ne": False}}).sort("order", ASCENDING))
        for cm in custom:
            d = clean_doc(cm)
            d["is_custom"] = True
            d["api"] = f"/api/v1/admin/system/custom-modules/{d['id']}/records"
            base.append(d)
        base.sort(key=lambda x: (int(x.get("order", 50)), str(x.get("name", ""))))
        return base

    def create_or_update_custom_module(self, mod_data, actor="raj_super"):
        self.ensure_connected()
        raw_id = str(mod_data.get("id") or mod_data.get("name") or "").strip().lower()
        mod_id = re.sub(r"[^a-z0-9_]+", "_", raw_id).strip("_")
        if not mod_id:
            return False, None, "Valid module id/name required"

        # Prevent clashing with core module IDs
        core_ids = {m["id"] for m in CORE_MODULE_REGISTRY}
        if mod_id in core_ids:
            return False, None, f"Module ID '{mod_id}' is reserved by core OS"

        doc = {
            "id": mod_id,
            "name": str(mod_data.get("name") or mod_id).strip(),
            "icon": str(mod_data.get("icon") or "🧩").strip(),
            "group": str(mod_data.get("group") or "Custom").strip(),
            "scope": str(mod_data.get("scope") or "global").strip().lower(),  # global | coaching
            "description": str(mod_data.get("description") or "").strip(),
            "order": int(mod_data.get("order", 60)),
            "enabled": bool(mod_data.get("enabled", True)),
            "fields": mod_data.get("fields") or [
                {"key": "title", "label": "Title", "type": "text", "required": True},
                {"key": "status", "label": "Status", "type": "select", "options": ["ACTIVE", "INACTIVE"], "default": "ACTIVE"},
                {"key": "notes", "label": "Details", "type": "textarea", "required": False},
            ],
            "updated_by": actor,
            "updated_at": now_ist_str(),
        }
        self.core_db.custom_modules.update_one(
            {"id": mod_id},
            {"$set": doc, "$setOnInsert": {"created_at": now_ist_str(), "created_by": actor}},
            upsert=True,
        )
        return True, clean_doc(self.core_db.custom_modules.find_one({"id": mod_id})), ""

    # =====================================================================
    # FULL & SELECTIVE ECOSYSTEM JSON BACKUP / VALIDATED RESTORE (POINTS 14, 39, 95)
    # =====================================================================
    BACKUP_TABLES = {
        "system_settings": ("core", "system_settings"),
        "proxies": ("core", "proxies"),
        "coachings": ("core", "coachings"),
        "custom_routes": ("core", "custom_routes"),
        "roles": ("core", "roles"),
        "tg_bots": ("core", "tg_bots"),
        "yt_channels": ("core", "yt_channels"),
        "automation_rules": ("core", "automation_rules"),
        "custom_modules": ("core", "custom_modules"),
        "custom_module_records": ("core", "custom_module_records"),
        "pages": ("core", "pages"),
        "feature_flags": ("core", "feature_flags"),
        "apk_releases": ("core", "apk_releases"),
        "translations": ("core", "translations"),
        "courses": ("course", "courses"),
        "subjects": ("course", "subjects"),
        "topics": ("course", "topics"),
        "lectures": ("course", "lectures"),
        "cbt_exams": ("users", "cbt_exams"),
        "plans": ("users", "plans"),
        "coupons": ("users", "coupons"),
    }

    def export_ecosystem_backup(self, modules=None, redact_secrets=True):
        self.ensure_connected()
        selected = modules if (isinstance(modules, list) and modules) else list(self.BACKUP_TABLES.keys())
        data_bundle = {}
        counts = {}

        for key in selected:
            spec = self.BACKUP_TABLES.get(key)
            if not spec:
                continue
            target_db, cname = spec
            if target_db == "course":
                rows = self.find_all_course_shards(cname, {})
            else:
                db_obj = self.resolve_db_by_key(target_db)
                rows = clean_doc(list(db_obj[cname].find({})))

            if redact_secrets:
                rows = redact_sensitive(rows)
            data_bundle[key] = rows
            counts[key] = len(rows)

        payload = {
            "raj_backup_version": "1.0",
            "app_version": APP_VERSION,
            "environment": ENVIRONMENT,
            "exported_at": now_ist_str(),
            "exported_ts": int(time.time()),
            "secrets_redacted": bool(redact_secrets),
            "counts": counts,
            "data": data_bundle,
        }
        # Compute integrity checksum (Point 14.11 Restore Verification)
        raw_bytes = json.dumps(data_bundle, sort_keys=True, default=str).encode("utf-8")
        payload["checksum_sha256"] = hashlib.sha256(raw_bytes).hexdigest()
        return payload

    def validate_backup_payload(self, payload):
        """Point 14.9, 14.11 & 40.1: Restore Preview + Checksum Verification + Dry Run."""
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return False, {"error": "Invalid Raj Backup JSON structure"}

        data_bundle = payload["data"]
        expected_sum = str(payload.get("checksum_sha256") or "")
        calc_sum = hashlib.sha256(json.dumps(data_bundle, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        checksum_valid = (not expected_sum) or (expected_sum == calc_sum)

        preview = {}
        for k, rows in data_bundle.items():
            if k in self.BACKUP_TABLES and isinstance(rows, list):
                preview[k] = {"records": len(rows), "supported": True}
            else:
                preview[k] = {"records": len(rows) if isinstance(rows, list) else 0, "supported": False}

        return checksum_valid, {
            "checksum_valid": checksum_valid,
            "exported_at": payload.get("exported_at", "unknown"),
            "secrets_redacted": bool(payload.get("secrets_redacted", True)),
            "modules_preview": preview,
        }

    def import_ecosystem_backup(self, payload, selective_modules=None, dry_run=False):
        self.ensure_connected()
        ok, report = self.validate_backup_payload(payload)
        if not ok:
            return False, {"message": "Backup checksum verification failed!", "report": report}
        if dry_run:
            return True, {"dry_run": True, "report": report}

        data_bundle = payload.get("data") or {}
        allowed = set(selective_modules) if (isinstance(selective_modules, list) and selective_modules) else set(self.BACKUP_TABLES.keys())
        restored = {}

        unique_key_map = {
            "system_settings": "_id",
            "proxies": "proxy_id",
            "coachings": "slug",
            "custom_routes": "slug",
            "roles": "role_id",
            "tg_bots": "bot_id",
            "yt_channels": "client_key",
            "automation_rules": "rule_id",
            "custom_modules": "id",
            "pages": "page_id",
            "feature_flags": "flag_id",
            "apk_releases": "release_id",
            "translations": "lang",
            "cbt_exams": "exam_id",
            "plans": "plan_id",
            "coupons": "code",
        }

        for mod_key, rows in data_bundle.items():
            if mod_key not in allowed or mod_key not in self.BACKUP_TABLES or not isinstance(rows, list):
                continue
            target_db, cname = self.BACKUP_TABLES[mod_key]
            done = 0

            for r in rows:
                if not isinstance(r, dict):
                    continue
                doc = copy.deepcopy(r)
                doc.pop("_shard", None)
                orig_id = doc.pop("_id", None)

                if target_db == "course":
                    if cname == "courses" and doc.get("course_id"):
                        q = {"coaching_slug": doc.get("coaching_slug", "default"), "course_id": str(doc["course_id"])}
                    elif cname == "lectures" and doc.get("lecture_id"):
                        q = {"coaching_slug": doc.get("coaching_slug", "default"), "lecture_id": str(doc["lecture_id"])}
                    else:
                        continue
                    ok_u, _ = self.update_one_course_shards(cname, q, {"$set": doc}, upsert_if_missing=True)
                    if ok_u:
                        done += 1
                else:
                    db_obj = self.resolve_db_by_key(target_db)
                    uk = unique_key_map.get(mod_key)
                    if uk == "_id" and orig_id:
                        db_obj[cname].update_one({"_id": orig_id}, {"$set": doc}, upsert=True)
                        done += 1
                    elif uk and doc.get(uk) is not None:
                        db_obj[cname].update_one({uk: doc[uk]}, {"$set": doc}, upsert=True)
                        done += 1
                    elif orig_id:
                        db_obj[cname].update_one({"_id": orig_id}, {"$set": doc}, upsert=True)
                        done += 1

            restored[mod_key] = done

        self.logs_db.backup_history.insert_one({
            "event": "RESTORE",
            "restored_counts": restored,
            "ts": int(time.time()),
            "created_at": now_ist_str(),
        })
        return True, {"dry_run": False, "restored": restored}

    # =====================================================================
    # DEFAULT COACHING BUILDER HELPER
    # =====================================================================
    def build_new_coaching_doc(self, payload, actor="raj_super"):
        slug = re.sub(r"[^a-z0-9-]+", "-", str(payload.get("slug") or payload.get("name") or "").strip().lower()).strip("-")
        if not slug:
            raise ValueError("Valid coaching slug/name required")
        base = copy.deepcopy(DEFAULT_COACHING_TEMPLATE)
        merged = deep_merge(base, payload)
        merged["slug"] = slug
        merged["name"] = str(merged.get("name") or slug.upper()).strip()
        if not merged["portal_ui"].get("title"):
            merged["portal_ui"]["title"] = f"{merged['name']} — Raj Study Portal"
        merged["_version"] = 1
        merged["created_by"] = actor
        merged["created_at"] = now_ist_str()
        merged["updated_at"] = now_ist_str()
        return merged


# Singleton database instance imported by all Raj Core modules
raj_db = RajDatabaseManager()
