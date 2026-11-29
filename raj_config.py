# =========================================================================
# RAJ PROJECT — MASTER CONTROL OS | FILE 2/22: raj_config.py
# Zero-Hardcode Environment Config, Multi-DB Shard Map, 4.5 GB Hard Cap,
# Universal 20-Action Lifecycle, RBAC Roles & Full A-Z Default Schemas
# =========================================================================

import base64
import hashlib
import os
from datetime import timezone, timedelta

# =========================================================================
# TIMEZONE & RUNTIME ENVIRONMENT
# =========================================================================
IST = timezone(timedelta(hours=5, minutes=30))
APP_VERSION = os.getenv("RAJ_APP_VERSION", "1.0.0-os")
ENVIRONMENT = os.getenv("RAJ_ENV", "production").strip().lower()  # development | staging | production
PORT = int(os.getenv("PORT", "10000"))

# Render 512 MB RAM Safe Limits
WAITRESS_THREADS = max(2, min(12, int(os.getenv("WAITRESS_THREADS", "8"))))
RAM_CACHE_MAX_ITEMS = int(os.getenv("RAM_CACHE_MAX_ITEMS", "600"))
RAM_CACHE_MAX_MB = float(os.getenv("RAM_CACHE_MAX_MB", "25.0"))
MAX_DB_SIZE_MB = float(os.getenv("MAX_DB_SIZE_MB", "450.0"))

# =========================================================================
# RENDER 4.5 GB HARD BANDWIDTH CAP (NEVER CROSSES 5 GB FREE LIMIT)
# =========================================================================
GB = 1024 * 1024 * 1024
BW_ECO_THRESHOLD_BYTES = int(float(os.getenv("BW_ECO_GB", "3.5")) * GB)       # Yellow Eco Mode (3.5 GB)
BW_LOCK_THRESHOLD_BYTES = int(float(os.getenv("BW_LOCK_GB", "4.2")) * GB)     # Red Hard Lock (4.2 GB)
BW_ABSOLUTE_CAP_BYTES = int(float(os.getenv("BW_CAP_GB", "4.5")) * GB)        # Absolute Cap (4.5 GB)
BW_FLUSH_INTERVAL_SEC = int(os.getenv("BW_FLUSH_INTERVAL_SEC", "45"))
FREE_INSTANCE_HOURS_CAP = 750

# =========================================================================
# MASTER SECURITY KEYS (ALWAYS SET IN RENDER ENVIRONMENT VARIABLES)
# =========================================================================
ADMIN_MASTER_KEY = os.getenv("ADMIN_MASTER_KEY", "RAJ_CHANGE_ME_IN_RENDER_ENV").strip()
JWT_SECRET = os.getenv("JWT_SECRET", "").strip() or hashlib.sha256(f"jwt::{ADMIN_MASTER_KEY}".encode()).hexdigest()

# Derive a valid 32-byte URL-safe Fernet key from SECRET_ENCRYPTION_KEY or ADMIN_MASTER_KEY
_raw_enc_seed = os.getenv("SECRET_ENCRYPTION_KEY", "").strip() or f"vault::{ADMIN_MASTER_KEY}"
VAULT_FERNET_KEY = base64.urlsafe_b64encode(hashlib.sha256(_raw_enc_seed.encode("utf-8")).digest())

ALLOWED_ORIGINS = [
    o.strip().rstrip("/").lower()
    for o in os.getenv("ALLOWED_ORIGINS", "").split(",")
    if o.strip()
]

# =========================================================================
# MULTI-DATABASE MONGODB ARCHITECTURE (SUPPORTS 1 URI OR SEPARATE CLUSTERS)
# =========================================================================
_DEFAULT_MONGO_URI = os.getenv("MONGO_URI", "").strip()

CORE_MONGO_URI = os.getenv("RAJ_CORE_MONGO_URI", _DEFAULT_MONGO_URI).strip()
USERS_MONGO_URI = os.getenv("RAJ_USERS_MONGO_URI", CORE_MONGO_URI).strip()
LOGS_MONGO_URI = os.getenv("RAJ_LOGS_MONGO_URI", CORE_MONGO_URI).strip()

CORE_DB_NAME = os.getenv("RAJ_CORE_DB_NAME", "raj_core_os_db").strip()
COURSE_DB_NAME = os.getenv("RAJ_COURSE_DB_NAME", "raj_course_vault_db").strip()
USERS_DB_NAME = os.getenv("RAJ_USERS_DB_NAME", "raj_users_cbt_db").strip()
LOGS_DB_NAME = os.getenv("RAJ_LOGS_DB_NAME", "raj_logs_obs_db").strip()


def _collect_course_shard_uris():
    uris = []
    # Support comma-separated RAJ_COURSE_MONGO_URIS
    raw_list = os.getenv("RAJ_COURSE_MONGO_URIS", "").strip()
    if raw_list:
        for item in raw_list.split(","):
            u = item.strip()
            if u and u not in uris:
                uris.append(u)
    # Support numbered RAJ_COURSE_MONGO_URI_1 .. RAJ_COURSE_MONGO_URI_10
    for idx in range(1, 11):
        u = os.getenv(f"RAJ_COURSE_MONGO_URI_{idx}", "").strip()
        if u and u not in uris:
            uris.append(u)
    # Fallback to CORE_MONGO_URI if no separate course shard URI is provided
    if not uris and CORE_MONGO_URI:
        uris.append(CORE_MONGO_URI)
    return uris


COURSE_MONGO_URIS = _collect_course_shard_uris()

# Optional fallback Telegram bot env for initial alerts before Admin Panel setup
FALLBACK_TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "").strip()
FALLBACK_TG_ADMIN_IDS = [
    x.strip() for x in os.getenv("TG_ADMIN_IDS", "").replace("\n", ",").split(",") if x.strip()
]

# =========================================================================
# POINT 80: LOG PRIVACY / SENSITIVE FIELD REDACTION KEYS
# =========================================================================
SENSITIVE_FIELD_KEYWORDS = (
    "password", "pass", "secret", "token", "authorization", "cookie",
    "api_hash", "api_key", "otp", "pin", "private_key", "master_key",
    "fernet", "jwt", "refresh_token", "mfa_secret", "recovery_code",
    "mongo_uri", "smtp_pass", "webhook_secret"
)

# =========================================================================
# POINT 160: UNIVERSAL 20-ACTION LIFECYCLE CHECKLIST
# =========================================================================
UNIVERSAL_ACTIONS = [
    "VIEW", "CREATE", "EDIT", "DELETE", "ENABLE", "DISABLE",
    "TEST", "VALIDATE", "MONITOR", "LOG", "AUDIT", "BACKUP",
    "RESTORE", "EXPORT", "IMPORT", "VERSION", "APPROVE",
    "REJECT", "ROLLBACK", "EMERGENCY_STOP"
]

# =========================================================================
# POINT 6: RBAC ROLE MATRIX (DEFAULT ROLES + CUSTOM ROLE SUPPORT)
# =========================================================================
DEFAULT_ROLES = {
    "super_admin": {
        "label": "Super Admin",
        "level": 100,
        "modules": ["*"],
        "actions": ["*"],
        "can_approve": True,
        "can_emergency": True
    },
    "admin": {
        "label": "Admin",
        "level": 80,
        "modules": ["*"],
        "actions": [a for a in UNIVERSAL_ACTIONS if a != "EMERGENCY_STOP"],
        "can_approve": True,
        "can_emergency": False
    },
    "manager": {
        "label": "Manager",
        "level": 60,
        "modules": ["dashboard", "coachings", "cms", "users", "cbt", "notifications", "support", "reports"],
        "actions": ["VIEW", "CREATE", "EDIT", "ENABLE", "DISABLE", "VALIDATE", "MONITOR", "EXPORT", "APPROVE"],
        "can_approve": True,
        "can_emergency": False
    },
    "teacher": {
        "label": "Teacher / Faculty",
        "level": 50,
        "modules": ["cms", "cbt", "attendance", "timetable", "announcements", "analytics_learning"],
        "actions": ["VIEW", "CREATE", "EDIT", "VALIDATE"],
        "can_approve": False,
        "can_emergency": False
    },
    "content_manager": {
        "label": "Content Manager",
        "level": 45,
        "modules": ["cms", "cbt", "media", "pages", "seo", "localization"],
        "actions": ["VIEW", "CREATE", "EDIT", "ENABLE", "DISABLE", "VALIDATE", "EXPORT"],
        "can_approve": False,
        "can_emergency": False
    },
    "support": {
        "label": "Support Agent",
        "level": 35,
        "modules": ["users", "support", "notifications", "reports"],
        "actions": ["VIEW", "EDIT", "LOG"],
        "can_approve": False,
        "can_emergency": False
    },
    "scanner": {
        "label": "Scanner Operator",
        "level": 30,
        "modules": ["scanner", "coachings", "proxies", "jobs"],
        "actions": ["VIEW", "TEST", "MONITOR", "ENABLE", "DISABLE"],
        "can_approve": False,
        "can_emergency": False
    },
    "uploader": {
        "label": "Uploader Operator",
        "level": 30,
        "modules": ["termux", "youtube", "telegram", "jobs", "media"],
        "actions": ["VIEW", "MONITOR", "ENABLE", "DISABLE", "TEST"],
        "can_approve": False,
        "can_emergency": False
    },
    "viewer": {
        "label": "Read-Only Viewer",
        "level": 10,
        "modules": ["dashboard", "analytics", "reports", "status"],
        "actions": ["VIEW", "MONITOR"],
        "can_approve": False,
        "can_emergency": False
    }
}

# =========================================================================
# MASTER DEFAULT SYSTEM SETTINGS (POINTS 1–160 + CORE INFRA CONTROLS)
# =========================================================================
DEFAULT_SYSTEM_SETTINGS = {
    "system": {
        "os_name": "Raj Master Control OS",
        "environment": ENVIRONMENT,
        "release_version": APP_VERSION,
        "timezone": "Asia/Kolkata",
        "default_language": "hi",
        "currency": "INR",
        "date_format": "DD-MM-YYYY hh:mm A",
        "default_page_size": 25,
        "default_timeout_sec": 10,
        "default_retry_count": 3,
        "default_cache_ttl_sec": 600,
        "log_level": "INFO",
        "production_mode": True,
        "read_only_mode": False,
        "maintenance_mode": False,
        "maintenance_scope": "none",  # none | full | read_only | admin_only | selected
        "maintenance_message": "System upgrade chal raha hai. Kripya thodi der baad try karein.",
        "maintenance_eta": ""
    },
    "bandwidth_guard": {
        "enabled": True,
        "eco_gb": 3.5,
        "lock_gb": 4.2,
        "hard_cap_gb": 4.5,
        "eco_ttl_multiplier": 3,
        "alert_on_eco": True,
        "alert_on_lock": True,
        "gzip_enabled": True,
        "etag_enabled": True
    },
    "emergency": {
        "stop_all": False,
        "stop_api": False,
        "stop_login": False,
        "stop_upload": False,
        "stop_scanner": False,
        "stop_termux": False,
        "stop_telegram": False,
        "stop_youtube": False,
        "disable_registration": False,
        "disable_payments": False,
        "emergency_lockdown": False,
        "last_emergency_note": "",
        "updated_at": ""
    },
    "security": {
        "admin_ip_allowlist": [],
        "ip_blocklist": [],
        "rate_limit_rpm": 120,
        "per_user_rpm": 60,
        "per_ip_rpm": 90,
        "burst_limit": 30,
        "max_login_failures": 5,
        "lockout_minutes": 15,
        "captcha_enabled": False,
        "admin_mfa_required": False,
        "session_expiry_hours": 168,
        "max_devices_default": 2,
        "approval_required_actions": ["PRODUCTION_PROMOTE", "EMERGENCY_LOCKDOWN", "DB_MIGRATION"],
        "require_backup_before_destructive": True
    },
    "policies": {
        "circuit_breaker": {
            "enabled": True,
            "failure_threshold": 5,
            "recovery_timeout_sec": 120,
            "half_open_max_calls": 2
        },
        "retry_policy": {
            "max_retries": 3,
            "base_delay_sec": 1.5,
            "exponential_backoff": True,
            "retryable_statuses": [408, 429, 500, 502, 503, 504]
        },
        "timeout_policy": {
            "api_sec": 10,
            "db_sec": 5,
            "external_sec": 15,
            "proxy_sec": 12
        },
        "cache_policy": {
            "static_assets_ttl": 86400,
            "public_api_ttl": 600,
            "user_api_ttl": 0,
            "temp_data_ttl": 60,
            "asset_version": 101
        },
        "retention": {
            "app_logs_days": 14,
            "api_logs_days": 7,
            "security_logs_days": 90,
            "audit_logs_days": 180,
            "error_logs_days": 30,
            "analytics_days": 90,
            "backup_keep_versions": 10
        }
    },
    "telegram_core": {
        "enabled": True,
        "api_id": "",
        "api_hash": "",
        "master_backup_channel_id": "",
        "admin_chat_ids": ",".join(FALLBACK_TG_ADMIN_IDS),
        "global_upload_mode": "both",
        "auto_forward_master": True,
        "topic_pinned_index": True,
        "sequential_indexing": True
    },
    "captions": {
        "branding_tag": "RAJ OS",
        "channel_link": "",
        "video_template": (
            "🎬 {course_name}\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━\n"
            "🔢 Index   : #{seq_code}\n"
            "📚 Subject : {subject_name}\n"
            "📂 Topic   : {topic_name}\n"
            "📝 Class   : {title}\n"
            "🆔 Class ID: #{lecture_id}\n"
            "📅 Date    : {date_and_time}\n"
            "🏷️ Backup  : {branding_tag}"
        ),
        "pdf_template": (
            "📄 [PDF {pdf_num}] #{seq_code} {title}\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━\n"
            "🎓 Batch   : {course_name}\n"
            "📚 Subject : {subject_name}\n"
            "📂 Topic   : {topic_name}\n"
            "🆔 Class ID: #{lecture_id}\n"
            "🏷️ Backup  : {branding_tag}"
        )
    },
    "inline_buttons": {
        "enabled": False,
        "buttons": []
    },
    "size_guard": {
        "enabled": True,
        "max_mb": 1950,
        "mode": "split"  # split | compress
    },
    "termux_global": {
        "state": "RUNNING",
        "yt_worker_enabled": True,
        "tg_worker_enabled": True,
        "skip_lecture_id": "",
        "proxy_mode": "round_robin",       # single | round_robin | failover
        "active_proxy_count": 2,           # 1, 2, 4, or all selected
        "selected_proxy_ids": [],
        "download_threads": 12,            # 2 to 32
        "segment_chunk_size": 100,         # segments batch tracking
        "segment_timeout_sec": 25,
        "segment_max_retries": 4,
        "alt_link_fallback_chain": ["1080p", "720p", "480p", "download_links", "file_link", "alt_proxy"],
        "storage_guard_enabled": True,
        "min_free_gb": 2.0,
        "battery_guard_enabled": True,
        "min_battery_pct": 15,
        "silent_wakelock_once": True
    },
    "backup_and_reports": {
        "auto_retry_enabled": True,
        "max_retries": 3,
        "retry_cooldown_mins": 10,
        "daily_report_enabled": True,
        "daily_report_hour_ist": 22,
        "last_daily_report_date": "",
        "auto_json_backup_enabled": True,
        "backup_schedule": "daily",        # hourly | daily | weekly
        "backup_every_uploads": 50,
        "backup_interval_hours": 24,
        "last_backup_ts": 0,
        "uploads_since_backup": 0
    },
    "alerts": {
        "bandwidth_pct_warn": 78,
        "storage_pct_warn": 80,
        "mongodb_mb_warn": 400,
        "worker_offline_sec": 120,
        "api_error_rate_warn": 15,
        "escalation_levels": ["dashboard", "telegram", "repeat_30m", "emergency_pause"]
    },
    "email_sms": {
        "smtp_enabled": False,
        "smtp_host": "",
        "smtp_port": 587,
        "sender_name": "Raj Master OS",
        "sender_email": "",
        "otp_provider": "coaching_upstream",
        "otp_expiry_sec": 300,
        "otp_max_retries": 3,
        "otp_rate_limit_min": 5
    },
    "player_pdf_global": {
        "borderless_player": True,
        "borderless_pdf": True,
        "pdf_close_only": True,
        "transparent_auto_hide_ms": 3000,
        "default_quality": "hd1080",
        "quality_options": ["1080p", "720p", "480p", "360p", "240p", "144p"],
        "allowed_speeds": [0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0],
        "stream_only_no_tg": True,
        "error_153_strict_referrer": True,
        "player_version": "v2_borderless_hd"
    },
    "ui_global": {
        "site_title": "Raj Master Portal",
        "favicon_url": "",
        "header_logo_url": "",
        "login_logo_url": "",
        "theme_default": "sky_light",
        "allow_theme_toggle": True,
        "colors": {
            "primary": "#0284c7",
            "secondary": "#2563eb",
            "background": "#f0f9ff",
            "text": "#0f172a",
            "accent": "#38bdf8"
        },
        "font_family": "Segoe UI, system-ui, sans-serif",
        "font_scale": 1.0,
        "button_radius_px": 14,
        "loader_style": "skeleton",
        "loading_message": "Loading HD Content...",
        "custom_css": "",
        "custom_js_enabled": False,
        "custom_js": ""
    },
    "pwa_offline": {
        "pwa_enabled": True,
        "app_name": "Raj Study Pro",
        "short_name": "RajPro",
        "theme_color": "#0284c7",
        "background_color": "#f0f9ff",
        "install_prompt_enabled": True,
        "offline_mode_enabled": True,
        "offline_message": "Internet disconnected. Cached notes aur UI available hain.",
        "cache_version": "raj-pwa-v1"
    },
    "legal": {
        "privacy_policy": "Aapka data surakshit rakha jata hai.",
        "terms_conditions": "Portal ka upyog keval authorized padhai ke liye karein.",
        "refund_policy": "Refund policy coaching ke niyam anusar laagu hoti hai.",
        "cookie_notice_enabled": False,
        "policy_version": "1.0"
    }
}

# =========================================================================
# DEFAULT COACHING PROFILE TEMPLATE (FOR "+ ADD NEW COACHING" / CLONE)
# =========================================================================
DEFAULT_COACHING_TEMPLATE = {
    "slug": "",
    "name": "",
    "category": "Competitive Exams",
    "status": "LIVE",                      # LIVE | MAINTENANCE | DISABLED
    "maintenance_message": "Is coaching ka server update par hai.",
    "logo_url": "",
    "accent_color": "#0284c7",
    "notice_bar": {"enabled": False, "text": "", "priority": "normal"},
    "api_config": {
        "adapter_type": "teachx_appx",     # teachx_appx | classplus | custom_rest | static_json
        "api_base_url": "",
        "web_origin_url": "",
        "cdn_base_url": "",
        "test_series_base_url": "",
        "auth_header_key": "Authorization",
        "auth_header_prefix": "",          # "" | "Bearer " | "JWT "
        "uid_header_key": "User-ID",
        "default_headers": [
            {"key": "Client-Service", "value": "Appx", "enabled": True},
            {"key": "Auth-Key", "value": "appxapi", "enabled": True},
            {"key": "source", "value": "website", "enabled": True},
            {"key": "User-Agent", "value": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36", "enabled": True}
        ],
        "cookie_mode": "template",         # template | pairs | none
        "cookie_template": "base_url={base_url_enc}; Authorization={token}; User-ID={uid}",
        "cookie_pairs": [],
        "timeout_sec": 12,
        "max_retries": 2
    },
    "crypto_config": {
        "mode": "aes_128_cbc_colon_iv",    # none | aes_128_cbc_colon_iv | aes_256_cbc | base64 | url_decode
        "secret_key": "638udh3829162018",
        "fixed_iv": "",
        "padding": "pkcs7",
        "auto_decrypt_fields": ["path", "file_link", "pdf_link", "pdf_link2", "ypdf_link"],
        "carry_forward_query_params": ["edge-cache-token"]
    },
    "proxy_routing": {
        "api_proxy_id": "",
        "stream_proxy_id": "",
        "segment_proxy_id": "",
        "backup_proxy_ids": [],
        "default_proxy_mode": "direct_then_proxy",  # direct_only | proxy_only | direct_then_proxy
        "termux_proxy_mode": "round_robin",
        "termux_proxy_ids": []
    },
    "endpoints": {
        "send_otp": {"method": "GET", "path": "/get/sendotp?phone={phone}", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {}},
        "verify_otp": {"method": "GET", "path": "/get/otpverify?useremail={phone}&otp={otp}&device_id=WebBrowser&mydeviceid=&mydeviceid2=", "proxy_mode": "inherit", "data_path": "user", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"token": "token", "uid": "userid", "name": "name"}},
        "login_pass": {"method": "POST", "path": "/post/userLogin", "proxy_mode": "inherit", "data_path": "data", "body_type": "form", "body_template": "{\"email\":\"{phone}\",\"password\":\"{pass}\"}", "extra_headers": [], "field_map": {"token": "token", "uid": "userid", "name": "name"}},
        "user_profile": {"method": "GET", "path": "/get/get_user_dt?userid={uid}", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"name": "name", "phone": "phone", "email": "email"}},
        "my_courses": {"method": "GET", "path": "/get/mycourseweb?userid={uid}", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"id": "id", "title": "course_name", "logo": "exam_logo", "test_series_id": "test_series_id"}},
        "free_courses": {"method": "GET", "path": "/get/courselist?start=-1", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"id": "id", "title": "course_name", "logo": "exam_logo"}},
        "subjects": {"method": "GET", "path": "/get/allsubjectfrmlivecourseclass?courseid={course_id}&start=-1", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"id": "subjectid", "title": "subject_name", "logo": "subject_logo"}},
        "topics": {"method": "GET", "path": "/get/alltopicfrmlivecourseclass?courseid={course_id}&subjectid={subject_id}&start=-1", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"id": "topicid", "title": "topic_name"}},
        "lectures": {"method": "GET", "path": "/get/livecourseclassbycoursesubtopconceptapiv3?courseid={course_id}&subjectid={subject_id}&topicid={topic_id}&conceptid=1&start=0", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"id": "id", "title": "Title", "thumb": "thumbnail", "date": "date_and_time"}},
        "video_details": {"method": "GET", "path": "/get/fetchVideoDetailsById?course_id={course_id}&video_id={lecture_id}&ytflag=0&folder_wise_course=0&lc_app_api_url=", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"video": "file_link", "pdf1": "pdf_link", "pdf2": "pdf_link2"}},
        "test_series": {"method": "GET", "path": "/get/test_series?start=-1", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {"id": "id", "title": "title", "logo": "logo"}},
        "test_questions": {"method": "GET", "path": "/get/test_questions?test_id={test_id}", "proxy_mode": "inherit", "data_path": "data", "body_type": "none", "body_template": "", "extra_headers": [], "field_map": {}}
    },
    "archiver_config": {
        "upload_mode": "both",
        "priority": "normal",
        "playback_mode": "vault_first",
        "yt_enabled": True,
        "tg_enabled": True,
        "tg_group_id": "",
        "tg_public_link": "",
        "topic_pinned_index": True,
        "download_threads": 12,
        "alt_link_fallback_chain": ["1080p", "720p", "480p", "download_links", "file_link", "alt_proxy"]
    },
    "portal_ui": {
        "title": "",
        "favicon_url": "",
        "theme": "sky_light",
        "primary_color": "#0284c7",
        "borderless_player": True,
        "borderless_pdf": True,
        "stream_only_mode": True,
        "home_sections": ["notice", "continue_watching", "paid_batches", "free_batches", "test_series", "study_vault"],
        "custom_css": "",
        "seo": {
            "meta_description": "",
            "canonical_url": "",
            "robots": "index,follow",
            "og_image": ""
        }
    },
    "app_remote_config": {
        "latest_version_code": 1,
        "latest_version_name": "1.0.0",
        "min_supported_version_code": 1,
        "force_update": False,
        "soft_update": False,
        "apk_download_url": "",
        "apk_checksum_sha256": "",
        "release_notes": "",
        "vpn_block_enabled": True,
        "screenshot_block_enabled": True,
        "offline_fallback_enabled": True,
        "emergency_disable": False
    },
    "feature_flags": {
        "enable_otp_login": True,
        "enable_pass_login": True,
        "enable_token_login": True,
        "enable_cbt_tests": True,
        "enable_referrals": False,
        "enable_certificates": True,
        "enable_attendance": False,
        "enable_payments": False
    },
    "custom_fields": {}
}

# =========================================================================
# AUTO-DISCOVERY MODULE REGISTRY (ADMIN PANEL DYNAMICALLY RENDERS THESE +
# ANY NEW CUSTOM MODULE YOU ADD LATER APPEARS AUTOMATICALLY IN UI!)
# =========================================================================
CORE_MODULE_REGISTRY = [
    {"id": "global_dashboard", "name": "Global Live Health", "icon": "📡", "group": "Overview", "scope": "global", "order": 1, "api": "/api/v1/admin/overview"},
    {"id": "coachings", "name": "Coaching Folders (A-Z)", "icon": "🏫", "group": "Core", "scope": "global", "order": 2, "api": "/api/v1/admin/coachings"},
    {"id": "custom_urls", "name": "Custom URL Manager", "icon": "🔗", "group": "Core", "scope": "coaching", "order": 3, "api": "/api/v1/admin/custom-routes"},
    {"id": "proxies", "name": "Cloudflare Proxies", "icon": "☁️", "group": "Infrastructure", "scope": "global", "order": 4, "api": "/api/v1/admin/proxies"},
    {"id": "api_workbench", "name": "Live API Workbench", "icon": "🧪", "group": "Core", "scope": "coaching", "order": 5, "api": "/api/v1/admin/workbench/test"},
    {"id": "termux_fleet", "name": "Termux Fleet & 1-Click Kit", "icon": "📱", "group": "Archiver", "scope": "global", "order": 6, "api": "/api/v1/admin/termux/fleet"},
    {"id": "yt_tg_analytics", "name": "YT Quota & TG Storage", "icon": "📈", "group": "Archiver", "scope": "global", "order": 7, "api": "/api/v1/admin/analytics/channels"},
    {"id": "cms_content", "name": "Course CMS & QA", "icon": "📚", "group": "Content", "scope": "coaching", "order": 8, "api": "/api/v1/admin/cms/courses"},
    {"id": "cbt_exams", "name": "CBT & Question Bank", "icon": "📝", "group": "Content", "scope": "coaching", "order": 9, "api": "/api/v1/admin/cbt/exams"},
    {"id": "users_crm", "name": "Student CRM & Access", "icon": "👥", "group": "Users", "scope": "global", "order": 10, "api": "/api/v1/admin/users"},
    {"id": "roles_rbac", "name": "Roles & Permissions", "icon": "🛡️", "group": "Security", "scope": "global", "order": 11, "api": "/api/v1/admin/roles"},
    {"id": "ui_page_builder", "name": "Website UI, Pages & SEO", "icon": "🎨", "group": "Frontend", "scope": "coaching", "order": 12, "api": "/api/v1/admin/ui/pages"},
    {"id": "android_apk", "name": "Android APK & Flags", "icon": "🤖", "group": "Frontend", "scope": "global", "order": 13, "api": "/api/v1/admin/apps/releases"},
    {"id": "payments_plans", "name": "Payments, Coupons & Plans", "icon": "💳", "group": "Business", "scope": "global", "order": 14, "api": "/api/v1/admin/payments/orders"},
    {"id": "faculty_ops", "name": "Faculty, Attendance & Certs", "icon": "🎓", "group": "Academic", "scope": "coaching", "order": 15, "api": "/api/v1/admin/academic/faculty"},
    {"id": "forms_surveys", "name": "Forms, Surveys & Feedback", "icon": "📋", "group": "Engagement", "scope": "global", "order": 16, "api": "/api/v1/admin/engagement/forms"},
    {"id": "notifications", "name": "Notices, Email & Webhooks", "icon": "🔔", "group": "Engagement", "scope": "global", "order": 17, "api": "/api/v1/admin/notifications"},
    {"id": "observability", "name": "Observability, Traces & Logs", "icon": "📊", "group": "Operations", "scope": "global", "order": 18, "api": "/api/v1/admin/obs/summary"},
    {"id": "automation_rules", "name": "IF-THEN Automation & Cron", "icon": "⚡", "group": "Operations", "scope": "global", "order": 19, "api": "/api/v1/admin/automation/rules"},
    {"id": "db_secrets", "name": "Database & Secret Vault", "icon": "🗄️", "group": "Infrastructure", "scope": "global", "order": 20, "api": "/api/v1/admin/db/overview"},
    {"id": "staging_deploy", "name": "Staging, Diff, Drift & Approvals", "icon": "🚀", "group": "Operations", "scope": "global", "order": 21, "api": "/api/v1/admin/ops/staging"},
    {"id": "backup_dr", "name": "Backup, Restore & DR Drill", "icon": "♻️", "group": "Operations", "scope": "global", "order": 22, "api": "/api/v1/admin/backup/status"},
    {"id": "localization_legal", "name": "Translations, Legal & Dict", "icon": "🌐", "group": "System", "scope": "global", "order": 23, "api": "/api/v1/admin/system/localization"},
    {"id": "custom_modules", "name": "Dynamic Feature Builder (+)", "icon": "🧩", "group": "System", "scope": "global", "order": 24, "api": "/api/v1/admin/system/custom-modules"},
    {"id": "emergency_center", "name": "RED EMERGENCY CENTER", "icon": "🚨", "group": "Security", "scope": "global", "order": 99, "api": "/api/v1/admin/emergency"}
]
