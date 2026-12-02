"""Telegram Business security assistant.

Monitors only business chats explicitly granted to the bot. Automatic monitoring
does not download files. Owner-requested APK inspection uses bounded memory or a
temporary upload file with explicit consent. Opt-in history stores text and media identifiers.
"""

from __future__ import annotations

import asyncio
import alerts
import channel_recovery
import weekly_report
import group_rules
import safety
import stranger
import trusted_links
import i18n
import recovery_announcement
import secret_pdf
import webapp
import hashlib
import io
import struct
from collections import Counter, OrderedDict
import html
import ipaddress
import json
import logging
import os
import re
import sqlite3
import secrets
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import aiohttp
from aiohttp import web
from common import InteractionLimiter, TelegramAPIError, TelegramTemporaryError
from history_store import MEDIA_METHODS, PostgresMessageHistory, TemporaryMessageHistory, history_media  # noqa: F401 (re-export)
from threat_intel import DomainReputation, HashReputation, MAX_APK_BYTES, MAX_UPLOAD_BYTES, RISK_PERMISSIONS, inspect_apk, inspect_apk_file
from subscription import SubscriptionGate


def load_dotenv(path: Path = Path(".env")) -> None:
    """Load simple KEY=VALUE entries without requiring a dotenv dependency."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if value.startswith(("'", '"')) and value.endswith(value[:1]):
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


os.umask(0o077)
load_dotenv()
BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
DATA_DIR = Path(os.environ.get("DATA_DIR", "data"))
DB_PATH = Path(os.environ.get("DATABASE_PATH", str(DATA_DIR / "himoya.sqlite3")))
THREAT_INTEL = DomainReputation(DATA_DIR / "phishing_domains.txt")
HASH_REPUTATION = HashReputation(os.environ.get("VIRUSTOTAL_API_KEY", ""))
SUBSCRIPTION_GATE = SubscriptionGate(os.environ.get("REQUIRED_CHANNEL", "@qalqon_ai1").strip())
REQUIRED_CHANNEL_URL = os.environ.get("REQUIRED_CHANNEL_URL", "https://t.me/qalqon_ai1").strip()
API_BASE = f"https://api.telegram.org/bot{BOT_TOKEN}"
POLL_TIMEOUT = 30
MAX_ALERT_TEXT = 3500
WEBHOOK_PATH = "/telegram/webhook"
MAX_WEBHOOK_BYTES = 262144
MAX_PENDING_UPDATES = 32
BUTTON_STATUS = "📊 Bot holati"
BUTTON_TIPS = "🔐 Maslahatlar"
BUTTON_SCAN = "🔎 Xabar tekshirish"
BUTTON_HELP = "🎬 Video qo‘llanma"
BUTTON_DELETE_MODE = "🗑 Avto o‘chirish"
BUTTON_OUTGOING_WARNING = "⚠️ Chiquvchi ogohlantirish"
BUTTON_HISTORY = "📝 O‘chirilgan xabarlar"
BUTTON_SECURITY_CENTER = "🛡 Xavfsizlik markazi"
BUTTON_APK_UPLOAD = "🔬 APK · 100 MB"
LEGACY_PROTECTED_SEND = "🖼 Himoyali yuborish"  # removed feature; old keyboards may still send it
MAIN_KEYBOARD = {
    "keyboard": [
        [BUTTON_SCAN, BUTTON_STATUS],
        [BUTTON_HISTORY, BUTTON_SECURITY_CENTER],
        [BUTTON_DELETE_MODE, BUTTON_OUTGOING_WARNING],
        [BUTTON_TIPS, channel_recovery.BUTTON],
        [i18n.BUTTON_LANGUAGE],
        [BUTTON_HELP, "✖️ Menyuni yopish"],
    ],
    "resize_keyboard": True,
    "is_persistent": False,
    "one_time_keyboard": True,
    "selective": False,
    "input_field_placeholder": "Tugmalardan birini tanlang",
}
MENU_LAUNCHER = {"inline_keyboard": [[{"text": "☰ Menyu · Меню", "callback_data": "menu:open"}], [{"text": "🎬 Video qo‘llanma", "callback_data": "guide:watch"}]]}
BOT_USERNAME = ""
WEBAPP_URL = ""  # set in run_webhook: the Mini App needs the public HTTPS address
APP_BUTTON_TEXT = {"uz": "🛡 Qalqon ilovasini ochish", "ru": "🛡 Открыть приложение Qalqon"}


def app_keyboard(lang: str) -> dict[str, Any] | None:
    if not WEBAPP_URL:
        return None
    return {"inline_keyboard": [[{"text": APP_BUTTON_TEXT.get(lang, APP_BUTTON_TEXT["uz"]), "web_app": {"url": WEBAPP_URL}}]]}
ALLOWED_UPDATES = [
    "message", "business_connection", "business_message", "chat_join_request", "my_chat_member",
    "edited_business_message", "edited_message", "callback_query", "deleted_business_messages",
    "chat_member",
]

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("telegram_himoya")


def redact_secrets(text: str) -> str:
    for value in (BOT_TOKEN, os.environ.get("WEBHOOK_SECRET", ""), os.environ.get("VIRUSTOTAL_API_KEY", "")):
        if value:
            text = text.replace(value, "[REDACTED]")
    text = re.sub(r"QALQON_[A-Za-z0-9_-]{43}", "[REDACTED_RECOVERY_KEY]", text)
    return re.sub(r"(?<![0-9])[0-9]{6,}:[A-Za-z0-9_-]{20,}", "[REDACTED]", text)


class SafeLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact_secrets(super().format(record))


for handler in logging.getLogger().handlers:
    handler.setFormatter(SafeLogFormatter("%(asctime)s %(levelname)s %(message)s"))
ERROR_ALERTS = alerts.ErrorAlerts(redact_secrets)
log.addHandler(ERROR_ALERTS)


PRIVATE_LIMITER = InteractionLimiter()
SUBSCRIPTION_NOTICE_LIMITER = InteractionLimiter(capacity=1, period=600)
APK_SCAN_LIMITER = InteractionLimiter(capacity=3, period=3600)
APK_REQUESTS: OrderedDict[str, dict[str, Any]] = OrderedDict()
APK_SCAN_JOBS: set[asyncio.Task] = set()
APK_SCAN_SEMAPHORE = asyncio.Semaphore(1)


DELETED_HISTORY = TemporaryMessageHistory()
GROUP_RULES: group_rules.GroupRules | None = None
LANGUAGES = i18n.Languages()
SAFETY: safety.Safety | None = None
STRANGER: stranger.StrangerGuard | None = None
TRUSTED_LINKS: trusted_links.TrustedLinks | None = None
GUARDIAN_LIMITER = InteractionLimiter(capacity=2, period=3600)
IMPERSONATION_LIMITER = InteractionLimiter(capacity=5, period=3600)
GROUP_ADMIN_CACHE: dict[int, tuple[float, list[dict[str, Any]]]] = {}
TRUST_REQUEST_ID = 7401  # KeyboardButtonRequestUsers id for picking a trusted contact


def user_lang(user_id: Any) -> str:
    return LANGUAGES.get(int(user_id)) if isinstance(user_id, int) else "uz"


def menu_payload(chat_id: int) -> dict[str, Any]:
    lang = user_lang(chat_id)
    return {"chat_id": chat_id, "text": i18n.t("choose_section", lang), "reply_markup": i18n.main_keyboard(MAIN_KEYBOARD, lang)}
DELETION_NOTICE_LIMITER = InteractionLimiter(capacity=6)

URL_RE = re.compile(r"(?i)(?:https?://|www\.)[^\s<>\]\[(){}\"']+|\bt\.me/[^\s<>\]\[(){}\"']+")
TRAILING_URL_PUNCTUATION = ".,!?;:)]}>'\""
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy",
    "tiny.cc", "shorturl.at", "soo.gd", "rebrand.ly", "ow.ly",
}
SUSPICIOUS_PHRASES = (
    "sms kod", "telegram kodi", "tasdiqlash kodi", "kodni yubor",
    "kodni ayt", "akkauntingiz blok", "akkaunt blok", "tezda to'lov",
    "pul o'tkazing", "sovrin yutdingiz", "hisobingizni tasdiqlang",
    "пароль", "код подтверждения", "отправьте код", "аккаунт заблок",
    "переведите деньги", "вы выиграли", "подтвердите аккаунт",
)
GROUP_SCAM_PHRASES = (
    "sms kod", "telegram kodi", "tasdiqlash kodi", "kodni yubor",
    "kodni ayt", "akkauntingiz blok", "akkaunt blok", "tezda to'lov",
    "pul o'tkazing", "sovrin yutdingiz", "hisobingizni tasdiqlang",
    "отправьте код", "аккаунт заблок", "переведите деньги",
    "вы выиграли", "подтвердите аккаунт",
)
EXECUTABLE_SUFFIXES = (".exe", ".scr", ".msi", ".jar", ".bat", ".cmd")


class Store:
    """Persist only connection routing and update offset, never message text."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(path)
        path.chmod(0o600)
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("DROP TABLE IF EXISTS photo_tests")
        self.db.execute("DROP TABLE IF EXISTS sender_profiles")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS processed_updates ("
            "update_id INTEGER PRIMARY KEY, processed_at INTEGER NOT NULL)"
        )
        self.db.execute("CREATE INDEX IF NOT EXISTS processed_updates_age ON processed_updates(processed_at)")
        self.db.execute("DELETE FROM processed_updates WHERE processed_at < ?", (int(time.time()) - 172800,))
        self._processed_since_cleanup = 0
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS connections ("
            "connection_id TEXT PRIMARY KEY, owner_chat_id INTEGER NOT NULL, "
            "owner_user_id INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS user_settings ("
            "owner_user_id INTEGER PRIMARY KEY, auto_delete_harmful INTEGER NOT NULL DEFAULT 0, "
            "outgoing_warning INTEGER NOT NULL DEFAULT 0)"
        )
        setting_columns = {row[1] for row in self.db.execute("PRAGMA table_info(user_settings)")}
        if "outgoing_warning" not in setting_columns:
            self.db.execute(
                "ALTER TABLE user_settings ADD COLUMN outgoing_warning INTEGER NOT NULL DEFAULT 0"
            )
        if "deleted_history" not in setting_columns:
            self.db.execute("ALTER TABLE user_settings ADD COLUMN deleted_history INTEGER NOT NULL DEFAULT 0")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS qalqon_security_events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, owner_user_id INTEGER NOT NULL, "
            "connection_id TEXT NOT NULL, chat_id INTEGER NOT NULL, chat_label TEXT NOT NULL, "
            "category TEXT NOT NULL, action TEXT NOT NULL, score INTEGER NOT NULL, created_at REAL NOT NULL)"
        )
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS qalqon_security_events_owner_age "
            "ON qalqon_security_events(owner_user_id,created_at)"
        )
        self.db.execute("DELETE FROM qalqon_security_events WHERE created_at<?", (time.time() - 30 * 86400,))
        self.db.commit()

    def save_connection(self, connection: dict[str, Any]) -> None:
        connection_id = connection.get("id")
        user = connection.get("user") or {}
        owner_chat_id = connection.get("user_chat_id")
        owner_user_id = user.get("id")
        if not connection_id or not owner_chat_id or not owner_user_id:
            log.warning("Business ulanishida egani aniqlash uchun ma'lumot yetarli emas")
            return
        enabled = int(bool(connection.get("is_enabled", False)))
        if enabled:
            self.db.execute(
                "UPDATE connections SET enabled=0 WHERE owner_user_id=? AND connection_id<>?",
                (int(owner_user_id), str(connection_id)),
            )
        self.db.execute(
            "INSERT INTO connections(connection_id, owner_chat_id, owner_user_id, enabled) "
            "VALUES(?,?,?,?) ON CONFLICT(connection_id) DO UPDATE SET "
            "owner_chat_id=excluded.owner_chat_id, owner_user_id=excluded.owner_user_id, "
            "enabled=excluded.enabled",
            (str(connection_id), int(owner_chat_id), int(owner_user_id), enabled),
        )
        self.db.commit()
        durable = getattr(self, "_durable", None)
        if durable is not None:
            statements = []
            if enabled:
                statements.append((
                    "UPDATE qalqon_connections SET enabled=0 WHERE owner_user_id=%s AND connection_id<>%s",
                    (int(owner_user_id), str(connection_id)),
                ))
            statements.append((
                "INSERT INTO qalqon_connections(connection_id,owner_chat_id,owner_user_id,enabled) VALUES(%s,%s,%s,%s) "
                "ON CONFLICT(connection_id) DO UPDATE SET owner_chat_id=excluded.owner_chat_id, "
                "owner_user_id=excluded.owner_user_id, enabled=excluded.enabled",
                (str(connection_id), int(owner_chat_id), int(owner_user_id), enabled),
            ))
            try:
                durable._execute(statements)
            except TelegramTemporaryError:
                log.warning("Business ulanishi doimiy bazaga yozilmadi; lokal nusxa ishlatiladi")

    def attach_durable(self, backend: Any) -> None:
        """Mirror Business connections to PostgreSQL so a Render restart does not forget them."""
        rows = backend._execute([
            ("CREATE TABLE IF NOT EXISTS qalqon_connections (connection_id TEXT PRIMARY KEY, owner_chat_id BIGINT NOT NULL, owner_user_id BIGINT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)", ()),
            ("SELECT connection_id, owner_chat_id, owner_user_id, enabled FROM qalqon_connections", ()),
        ])
        for connection_id, owner_chat_id, owner_user_id, enabled in rows:
            self.db.execute(
                "INSERT INTO connections(connection_id, owner_chat_id, owner_user_id, enabled) VALUES(?,?,?,?) "
                "ON CONFLICT(connection_id) DO UPDATE SET owner_chat_id=excluded.owner_chat_id, "
                "owner_user_id=excluded.owner_user_id, enabled=excluded.enabled",
                (str(connection_id), int(owner_chat_id), int(owner_user_id), int(enabled)),
            )
        self.db.commit()
        self._durable = backend
        log.info("Business connections: %d restored from PostgreSQL", len(rows))

    def connection(self, connection_id: str) -> tuple[int, int] | None:
        row = self.db.execute(
            "SELECT owner_chat_id, owner_user_id FROM connections "
            "WHERE connection_id=? AND enabled=1", (connection_id,)
        ).fetchone()
        return (int(row[0]), int(row[1])) if row else None

    def _protection_setting(self, owner: int, key: str, value: bool | None = None) -> bool:
        if key not in {"auto_delete_harmful", "outgoing_warning"}:
            raise ValueError("Unknown protection setting")
        url = os.environ.get("HISTORY_DATABASE_URL", "").strip()
        if not url:
            row = self.db.execute(f"SELECT {key} FROM user_settings WHERE owner_user_id=?", (owner,)).fetchone()
            return bool(row[0]) if row else False
        backend = getattr(self, "_protection_backend", None)
        if backend is None:
            if isinstance(DELETED_HISTORY, PostgresMessageHistory):
                backend = DELETED_HISTORY
            else:
                import psycopg
                backend = PostgresMessageHistory.__new__(PostgresMessageHistory)
                backend.driver, backend.url = psycopg, url
            backend._execute([("CREATE TABLE IF NOT EXISTS qalqon_protection_settings (owner BIGINT NOT NULL, setting TEXT NOT NULL, enabled INTEGER NOT NULL, PRIMARY KEY(owner,setting))", ())])
            self._protection_backend = backend
        if value is not None:
            backend._execute([("INSERT INTO qalqon_protection_settings(owner,setting,enabled) VALUES(%s,%s,%s) ON CONFLICT(owner,setting) DO UPDATE SET enabled=excluded.enabled", (owner, key, int(value)))])
            return value
        rows = backend._execute([("SELECT enabled FROM qalqon_protection_settings WHERE owner=%s AND setting=%s", (owner, key))])
        if not rows:
            # Migrate existing local choice once, never overwrite a durable choice.
            local = self.db.execute(f"SELECT {key} FROM user_settings WHERE owner_user_id=?", (owner,)).fetchone()
            rows = backend._execute([
                ("INSERT INTO qalqon_protection_settings(owner,setting,enabled) VALUES(%s,%s,%s) ON CONFLICT(owner,setting) DO NOTHING", (owner, key, int(bool(local[0])) if local else 0)),
                ("SELECT enabled FROM qalqon_protection_settings WHERE owner=%s AND setting=%s", (owner, key)),
            ])
        return bool(rows[0][0])

    def auto_delete_enabled(self, owner_user_id: int) -> bool:
        return self._protection_setting(int(owner_user_id), "auto_delete_harmful")

    def active_connection_id(self, owner_user_id: int) -> str | None:
        row = self.db.execute(
            "SELECT connection_id FROM connections WHERE owner_user_id=? AND enabled=1 ORDER BY rowid DESC LIMIT 1",
            (int(owner_user_id),),
        ).fetchone()
        return str(row[0]) if row else None

    def set_auto_delete(self, owner_user_id: int, enabled: bool) -> None:
        self._protection_setting(int(owner_user_id), "auto_delete_harmful", enabled)
        self.db.execute(
            "INSERT INTO user_settings(owner_user_id, auto_delete_harmful) VALUES(?,?) "
            "ON CONFLICT(owner_user_id) DO UPDATE SET auto_delete_harmful=excluded.auto_delete_harmful",
            (int(owner_user_id), int(enabled)),
        )
        self.db.commit()

    def outgoing_warning_enabled(self, owner_user_id: int) -> bool:
        return self._protection_setting(int(owner_user_id), "outgoing_warning")

    def set_outgoing_warning(self, owner_user_id: int, enabled: bool) -> None:
        self._protection_setting(int(owner_user_id), "outgoing_warning", enabled)
        self.db.execute(
            "INSERT INTO user_settings(owner_user_id, outgoing_warning) VALUES(?,?) "
            "ON CONFLICT(owner_user_id) DO UPDATE SET outgoing_warning=excluded.outgoing_warning",
            (int(owner_user_id), int(enabled)),
        )
        self.db.commit()


    def set_offset(self, offset: int) -> None:
        self.db.execute(
            "INSERT INTO state(key,value) VALUES('update_offset',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(offset),)
        )
        self.db.commit()

    def history_enabled(self, owner: int) -> bool:
        if isinstance(DELETED_HISTORY, PostgresMessageHistory):
            return DELETED_HISTORY.enabled(owner)
        row = self.db.execute("SELECT deleted_history FROM user_settings WHERE owner_user_id=?", (owner,)).fetchone()
        return bool(row[0]) if row else False

    def set_history(self, owner: int, enabled: bool) -> None:
        if isinstance(DELETED_HISTORY, PostgresMessageHistory):
            DELETED_HISTORY.set_enabled(owner, enabled)
        self.db.execute(
            "INSERT INTO user_settings(owner_user_id,deleted_history) VALUES(?,?) "
            "ON CONFLICT(owner_user_id) DO UPDATE SET deleted_history=excluded.deleted_history",
            (owner, int(enabled)),
        )
        self.db.commit()

    def record_security_event(
        self, owner: int, connection: str, chat_id: int, chat_label: str,
        category: str, action: str, score: int,
    ) -> None:
        if isinstance(DELETED_HISTORY, PostgresMessageHistory):
            try:
                DELETED_HISTORY.record_security_event(
                    owner, connection, chat_id, chat_label, category, action, score,
                )
            except TelegramTemporaryError:
                # The protection action must not fail because an optional report entry could not be saved.
                log.warning("Xavfsizlik hisobotiga hodisani yozib bo‘lmadi")
            return
        now = time.time()
        self.db.execute(
            "INSERT INTO qalqon_security_events(owner_user_id,connection_id,chat_id,chat_label,category,action,score,created_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (owner, connection, chat_id, chat_label[:96], category[:32], action[:32], max(0, min(100, score)), now),
        )
        self.db.execute("DELETE FROM qalqon_security_events WHERE created_at<?", (now - 30 * 86400,))
        self.db.execute(
            "DELETE FROM qalqon_security_events WHERE owner_user_id=? AND id IN "
            "(SELECT id FROM qalqon_security_events WHERE owner_user_id=? ORDER BY created_at DESC LIMIT -1 OFFSET 1000)",
            (owner, owner),
        )
        self.db.commit()

    def security_events(self, owner: int, since: float) -> list[tuple[Any, ...]]:
        if isinstance(DELETED_HISTORY, PostgresMessageHistory):
            return DELETED_HISTORY.security_events(owner, since)
        self.db.execute("DELETE FROM qalqon_security_events WHERE created_at<?", (time.time() - 30 * 86400,))
        self.db.commit()
        return self.db.execute(
            "SELECT chat_id,chat_label,category,action,score,created_at FROM qalqon_security_events "
            "WHERE owner_user_id=? AND created_at>=? ORDER BY created_at DESC LIMIT 1000",
            (owner, since),
        ).fetchall()


    def update_processed(self, update_id: int) -> bool:
        return self.db.execute(
            "SELECT 1 FROM processed_updates WHERE update_id=?", (update_id,)
        ).fetchone() is not None

    def mark_update_processed(self, update_id: int) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO processed_updates VALUES(?,?)", (update_id, int(time.time())),
        )
        self._processed_since_cleanup += 1
        if self._processed_since_cleanup >= 128:
            self.db.execute("DELETE FROM processed_updates WHERE processed_at < ?", (int(time.time()) - 172800,))
            self._processed_since_cleanup = 0
        self.db.commit()

    def offset(self) -> int | None:
        row = self.db.execute("SELECT value FROM state WHERE key='update_offset'").fetchone()
        return int(row[0]) if row else None


def api_error_text(data: dict[str, Any]) -> str:
    description = redact_secrets(str(data.get("description", "noma’lum xato")))
    description = " ".join(description.split())[:250]
    return f"Telegram API xatosi ({data.get('error_code', '?')}): {description}"


async def api(session: aiohttp.ClientSession, method: str, payload: dict[str, Any] | None = None) -> Any:
    if not re.fullmatch(r"[A-Za-z]+", method):
        raise TelegramAPIError("Telegram API metodi noto‘g‘ri")
    if (
        method == "sendMessage" and payload
        and type(payload.get("chat_id")) is int and payload["chat_id"] > 0
        and not payload.get("business_connection_id") and "reply_markup" not in payload
    ):
        payload = {**payload, "reply_markup": MENU_LAUNCHER}
    try:
        async with session.post(f"{API_BASE}/{method}", json=payload or {}, allow_redirects=False) as response:
            if response.status == 429 or response.status >= 500:
                raise TelegramTemporaryError(f"Telegram vaqtinchalik xatosi ({response.status})")
            if 300 <= response.status < 400:
                raise TelegramAPIError("Telegram API kutilmagan yo‘naltirish qaytardi")
            body = bytearray()
            async for chunk in response.content.iter_chunked(65536):
                body.extend(chunk)
                if len(body) > 2097152:
                    raise TelegramAPIError("Telegram API javobi juda katta")
            data = json.loads(body)
            if not isinstance(data, dict):
                raise TelegramAPIError("Telegram API javobi noto‘g‘ri")
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, UnicodeError) as exc:
        # Network exception strings can contain the bot-token-bearing request URL.
        raise TelegramTemporaryError(f"Telegram bilan aloqa xatosi ({type(exc).__name__})") from None
    if not data.get("ok"):
        raise TelegramAPIError(api_error_text(data))
    return data.get("result")


def urls_from_message(message: dict[str, Any]) -> list[str]:
    text = message.get("text") or message.get("caption") or ""
    found = {match.rstrip(TRAILING_URL_PUNCTUATION) for match in URL_RE.findall(text)}
    for key in ("entities", "caption_entities"):
        for entity in message.get(key) or []:
            if entity.get("type") == "text_link" and entity.get("url"):
                found.add(str(entity["url"]).rstrip(TRAILING_URL_PUNCTUATION))
            elif entity.get("type") == "url":
                # Telegram entity offsets and lengths use UTF-16 code units.
                encoded = text.encode("utf-16-le")
                start = int(entity.get("offset", 0)) * 2
                end = start + int(entity.get("length", 0)) * 2
                visible_url = encoded[start:end].decode("utf-16-le", errors="ignore")
                if visible_url:
                    found.add(visible_url.rstrip(TRAILING_URL_PUNCTUATION))
    return sorted(url for url in found if url)


def host_from_url(url: str) -> str:
    normalized = url if "://" in url else f"https://{url}"
    try:
        host = (urlsplit(normalized).hostname or "").rstrip(".").lower()
        return host.encode("idna").decode("ascii") if host else ""
    except (ValueError, UnicodeError):
        return ""


def inspect_url(url: str) -> tuple[int, list[str], str]:
    host = host_from_url(url)
    reasons: list[str] = []
    score = 0
    if not host:
        return 55, ["Havola manzilini to‘g‘ri aniqlab bo‘lmadi"], "noma’lum domen"
    try:
        if urlsplit(url if "://" in url else f"https://{url}").username is not None:
            score += 45
            reasons.append("Havolada @ belgisi bor: haqiqiy domen undan keyin keladi")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        score += 45
        reasons.append("Domen xalqaro/punycode yozuvidan foydalanadi")
    try:
        ipaddress.ip_address(host.strip("[]"))
        score += 45
        reasons.append("Havola domen o‘rniga IP manzilga olib boradi")
    except ValueError:
        pass
    if host in SHORTENERS:
        score += 35
        reasons.append("Qisqartirilgan havola asl manzilni yashirishi mumkin")
    if "telegram" in host and host not in {"telegram.org", "t.me", "telegram.me"} and not host.endswith(".telegram.org"):
        score += 50
        reasons.append("Domen Telegram nomiga o‘xshatib yozilgan bo‘lishi mumkin")
    if THREAT_INTEL.matches(host):
        score = max(score, 90)
        reasons.insert(0, "Phishing.Database bazasida ushbu domen fishing xavfi sifatida qayd etilgan")
    return min(score, 100), reasons, host


def analyze(message: dict[str, Any], trusted: Any = None) -> dict[str, Any] | None:
    """trusted: optional host predicate; links to trusted hosts are skipped unless disguised."""
    reasons: list[str] = []
    score = 0
    document = message.get("document") or {}
    file_name = str(document.get("file_name") or "")
    mime = str(document.get("mime_type") or "").lower()
    is_apk = file_name.lower().endswith(".apk") or mime == "application/vnd.android.package-archive"
    if is_apk:
        score = max(score, 85)
        reasons.append("Android APK ilovasi yuborilgan; faylning xavfsizligi bu botda tekshirilmagan")
    elif file_name.lower().endswith((".exe", ".scr", ".msi", ".jar", ".bat", ".cmd")):
        score = max(score, 65)
        reasons.append("Ishga tushiriladigan dastur fayli yuborilgan")

    body = f"{message.get('text') or ''} {message.get('caption') or ''}".lower()
    matched_phrases = [phrase for phrase in SUSPICIOUS_PHRASES if phrase in body]
    if matched_phrases:
        score = min(100, score + 35)
        reasons.append("Xabarda kod, parol, pul yoki akkauntni shoshilinch tasdiqlashga undovchi ibora bor")

    # Telegram can display one domain while the text_link opens another.
    # Compare only labels that visibly contain a URL, and never open either site.
    disguised_urls = set()
    for text_key, entity_key in (("text", "entities"), ("caption", "caption_entities")):
        encoded = (message.get(text_key) or "").encode("utf-16-le")
        for entity in message.get(entity_key) or []:
            if entity.get("type") != "text_link" or not entity.get("url"):
                continue
            start = int(entity.get("offset", 0)) * 2
            end = start + int(entity.get("length", 0)) * 2
            label = encoded[start:end].decode("utf-16-le", errors="ignore")
            target = str(entity["url"]).rstrip(TRAILING_URL_PUNCTUATION)
            target_host = host_from_url(target)
            for visible in URL_RE.findall(label):
                visible_host = host_from_url(visible.rstrip(TRAILING_URL_PUNCTUATION))
                if visible_host and target_host and visible_host != target_host:
                    disguised_urls.add(target)

    link_results = []
    for url in urls_from_message(message):
        link_score, link_reasons, host = inspect_url(url)
        if trusted is not None and url not in disguised_urls and trusted(host):
            continue
        if url in disguised_urls:
            link_score = min(100, link_score + 50)
            link_reasons.append("Ko‘rsatilgan havola domeni haqiqiy manzil domenidan farq qiladi")
        link_results.append({"host": host, "score": link_score, "reasons": link_reasons})
        if link_score:
            score = min(100, score + link_score)
            reasons.extend(link_reasons)

    if score < 35 and not link_results:
        return None
    sender = message.get("from") or {}
    sender_name = " ".join(part for part in (sender.get("first_name"), sender.get("last_name")) if part)
    if not sender_name:
        sender_name = "Telegram foydalanuvchisi"
    return {
        "score": min(score, 100),
        "level": (
            "YUQORI XAVF" if score >= 70 else
            "HAVOLA ESLATMASI" if score < 35 and link_results else
            "SHUBHALI"
        ),
        "reasons": list(dict.fromkeys(reasons)),
        "file_name": file_name if is_apk or file_name.lower().endswith((".exe", ".scr", ".msi", ".jar", ".bat", ".cmd")) else "",
        "links": link_results,
        "sender": sender_name,
    }


def business_deletion_reason(message: dict[str, Any], result: dict[str, Any]) -> str:
    """Delete executable files and every detected link when the owner enables the mode."""
    document = message.get("document") or {}
    file_name = str(document.get("file_name") or result.get("file_name") or "").lower()
    mime = str(document.get("mime_type") or "").lower()
    if file_name.endswith(".apk") or mime == "application/vnd.android.package-archive":
        return "APK ilovasi"
    if file_name.endswith(EXECUTABLE_SUFFIXES) or mime in {
        "application/x-msdownload", "application/x-executable", "application/java-archive",
    }:
        return "ishga tushiriladigan fayl"
    if result.get("links"):  # trusted links were already left out by analyze()
        return "havola"
    return ""


def business_outgoing_warning_reason(message: dict[str, Any], result: dict[str, Any]) -> str:
    document = message.get("document") or {}
    file_name = str(document.get("file_name") or result.get("file_name") or "").lower()
    mime = str(document.get("mime_type") or "").lower()
    if file_name.endswith(".apk") or mime == "application/vnd.android.package-archive":
        return "APK"
    if any(int(link.get("score", 0)) >= 35 for link in result.get("links", [])):
        return "shubhali havola"
    return ""


def security_event_category(message: dict[str, Any], result: dict[str, Any]) -> str:
    document = message.get("document") or {}
    file_name = str(document.get("file_name") or result.get("file_name") or "").lower()
    mime = str(document.get("mime_type") or "").lower()
    if file_name.endswith(".apk") or mime == "application/vnd.android.package-archive":
        return "APK"
    if urls_from_message(message):
        return "Havola"
    return "Shubhali matn"


def security_chat_label(message: dict[str, Any]) -> str:
    chat = message.get("chat") or {}
    username = str(chat.get("username") or "").strip()
    if username:
        return "@" + username[:95]
    name = " ".join(str(chat.get(field) or "").strip() for field in ("first_name", "last_name")).strip()
    return name[:96] if name else f"Chat {chat.get('id', '')}"[:96]


def alert_message(result: dict[str, Any], lang: str = "uz") -> str:
    intro = i18n.t("alert_link_intro" if result["level"] == "HAVOLA ESLATMASI" else "alert_intro", lang)
    lines = [f"⚠️ <b>{i18n.level(result['level'], lang)}</b>", intro, ""]
    lines.append(f"{i18n.t('sender', lang)}: {html.escape(result['sender'][:128])}")
    if result["file_name"]:
        lines.append(f"{i18n.t('file', lang)}: <code>{html.escape(result['file_name'][:256])}</code>")
    for link in result["links"][:3]:
        lines.append(f"{i18n.t('domain', lang)}: <code>{html.escape(link['host'][:253])}</code>")
    if result["links"]:
        lines.append(f"{i18n.t('domain_db', lang)}: " + THREAT_INTEL.status())
    lines.append(f"\n<b>{i18n.t('reason', lang)}:</b>")
    lines.extend(f"• {html.escape(i18n.reason(reason, lang)[:256])}" for reason in result["reasons"][:5])
    if not result["reasons"]:
        lines.append("• " + i18n.t("no_reason", lang))
    lines.append("\n" + i18n.t("advice", lang))
    # Bound visible fields before escaping; slicing HTML can break tags/entities.
    return "\n".join(lines)


def alert_keyboard(result: dict[str, Any], lang: str = "uz") -> dict[str, Any]:
    category = "apk" if result["file_name"].lower().endswith(".apk") else "link"
    rows = [[
        {"text": i18n.t("why", lang), "callback_data": f"why:{category}"},
        {"text": i18n.t("tips", lang), "callback_data": "tips"},
    ]]
    # A plain link reminder (nothing risky found) offers to trust that one site.
    hosts = {str(link.get("host") or "") for link in result.get("links", [])}
    if (TRUSTED_LINKS is not None and len(hosts) == 1 and int(result.get("score", 0)) < 35
            and not result.get("file_name") and all(int(l.get("score", 0)) == 0 for l in result.get("links", []))):
        try:
            domain = trusted_links.normalize(hosts.pop())
        except trusted_links.InvalidDomain:
            domain = ""
        if domain and len(("tl:" + domain).encode()) <= 64:
            rows.append([{"text": i18n.t("tl_btn", lang).format(domain=domain), "callback_data": "tl:" + domain}])
    return {"inline_keyboard": rows}


def trusted_links_text(owner: int, lang: str) -> str:
    domains = TRUSTED_LINKS.domains(owner) if TRUSTED_LINKS is not None else []
    items = "\n".join("• " + html.escape(d) for d in domains) or i18n.t("tl_empty", lang)
    return i18n.t("tl_list", lang).format(items=items)


async def handle_trusted_links_command(session: aiohttp.ClientSession, chat_id: int, argument: str) -> None:
    lang = user_lang(chat_id)
    if TRUSTED_LINKS is None:
        await send_text(session, chat_id, "Bu funksiya hozircha mavjud emas.")
        return
    argument = argument.strip()
    if argument:
        try:
            if argument.startswith("-"):
                domain = trusted_links.normalize(argument[1:])
                TRUSTED_LINKS.remove(chat_id, domain)
                note = i18n.t("tl_removed", lang).format(domain=html.escape(domain))
            else:
                domain = TRUSTED_LINKS.add(chat_id, argument)
                note = i18n.t("tl_added", lang).format(domain=html.escape(domain))
        except trusted_links.InvalidDomain as exc:
            await send_text(session, chat_id, i18n.t("tl_err_" + exc.code, lang))
            return
        await send_text(session, chat_id, note + "\n\n" + trusted_links_text(chat_id, lang))
        return
    await send_text(session, chat_id, trusted_links_text(chat_id, lang))


async def subscription_state(session: aiohttp.ClientSession, owner: int, force: bool = False) -> str:
    return await SUBSCRIPTION_GATE.check(lambda method, payload: api(session, method, payload), owner, force=force)


async def subscription_upload_allowed(session: aiohttp.ClientSession, owner: int) -> bool:
    return await subscription_state(session, owner, force=True) == "member"


async def send_subscription_prompt(session: aiohttp.ClientSession, owner: int, state: str) -> None:
    text = (
        "📢 <b>Botdan foydalanish uchun kanalimizga obuna bo‘ling.</b>\n\n"
        "1. «Obuna bo‘lish» tugmasini bosing.\n"
        "2. Kanalga a’zo bo‘ling.\n"
        "3. Shu yerga qaytib «Obunani tekshirish»ni bosing."
    )
    if state == "unavailable":
        text = "⚠️ <b>Obunani hozir tekshirib bo‘lmadi.</b>\n\nBot kanalga administrator qilib qo‘shilgan bo‘lishi kerak. Birozdan keyin «Obunani tekshirish»ni bosing."
    await api(session, "sendMessage", {
        "chat_id": owner, "text": text, "parse_mode": "HTML",
        "reply_markup": {"inline_keyboard": [
            [{"text": "📢 Obuna bo‘lish", "url": REQUIRED_CHANNEL_URL}],
            [{"text": "✅ Obunani tekshirish", "callback_data": "subscription:check"}],
        ]},
    })


async def business_subscription_allowed(session: aiohttp.ClientSession, owner: int, owner_chat: int) -> bool:
    state = await subscription_state(session, owner)
    if state == "member":
        return True
    if SUBSCRIPTION_NOTICE_LIMITER.allow(("subscription", owner)):
        await send_subscription_prompt(session, owner_chat, state)
    return False


async def handle_start(session: aiohttp.ClientSession, chat_id: int) -> None:
    if user_lang(chat_id) == "ru":
        await api(session, "sendMessage", {"chat_id": chat_id, "text": i18n.t("welcome", "ru"), "parse_mode": "HTML",
                                           "disable_web_page_preview": True, "reply_markup": {"remove_keyboard": True}})
        await send_text(session, chat_id, i18n.t("open_menu_hint", "ru"))
        return
    await api(session, "sendMessage", {
        "chat_id": chat_id,
        "text": (
            "🛡 <b>Qalqon AI’ga xush kelibsiz!</b>\n"
            "Telegram chatlaringiz va guruhlaringizni boshqarishga yordam beraman.\n\n"
            "<b>Men nimalar qila olaman?</b>\n"
            "🔍 Shubhali havola va APK haqida ogohlantirish.\n"
            "🗑 Sozlamaga ko‘ra APK va havolali xabarlarni o‘chirish.\n"
            "⚠️ Akkauntingizdan shubhali xabar yuborilsa, ogohlantirish yozish.\n"
            "📝 Oldindan saqlangan o‘chirilgan xabarlarni ko‘rsatish.\n"
            "👥 Guruhda APK va havolali xabarlarni o‘chirish.\n"
            "🔑 Oldindan tayyorlangan kod yoki zaxira kalit bilan kanal va guruhga admin sifatida qaytishga yordam berish.\n\n"
            "<b>Qanday boshlash kerak?</b>\n"
            "1️⃣ Shaxsiy chatlar uchun Telegram <b>Sozlamalar → Telegram Business → Chatbotlar</b> bo‘limida Qalqon AI’ni ulang va kerakli ruxsatlarni bering.\n"
            "2️⃣ Guruh himoyasi uchun botni guruhga qo‘shib, xabarlarni o‘chirish huquqiga ega admin qiling.\n"
            "3️⃣ Kanal yoki guruhga qaytish uchun uni oldindan ulang va zaxira kalitni xavfsiz saqlang.\n\n"
            "🔒 Tarix ixtiyoriy: yoqilganda xabar matni va media identifikatori 24 soat saqlanadi; bazada AES-256 bilan shifrlanadi, kalit faqat serverda turadi. Batafsil: «O‘chirilgan xabarlar».\n\n"
            "ℹ️ Bot to‘liq antivirus emas; ayrim funksiyalar Telegram ruxsatlari va cheklovlariga bog‘liq."
        ),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": {"remove_keyboard": True},
    })

    await send_text(session, chat_id, "Kerakli bo‘limni ochish uchun quyidagi tugmani bosing.")


async def send_text(session: aiohttp.ClientSession, chat_id: int, text: str) -> None:
    await api(session, "sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": MENU_LAUNCHER,
    })


async def send_history_menu(session: aiohttp.ClientSession, store: Store, owner: int) -> None:
    status = "🟢 YOQILGAN" if store.history_enabled(owner) else "⚪ O‘CHIRILGAN"
    await send_text(session, owner,
        f"📝 <b>O‘chirilgan xabarlar: {status}</b>\n\n"
        "Yoqsangiz, bot yangi kiruvchi xabarlarning matni va oddiy media identifikatorini "
        "24 soatgacha (1 kun), oxirgi 1000 ta xabar doirasida saqlaydi. O‘chirilishi aniqlansa yana 24 soat saqlaydi. "
        "Rasm, video, ovoz, audio, hujjat, GIF va stiker qo‘llanadi. Fayl yuklab olinmaydi. "
        "Bir martalik va himoyalangan media saqlanmaydi. "
        + ("Matn va media identifikatorlari bazada AES-256 bilan shifrlangan holda saqlanadi; kalit faqat bot serverida turadi, "
           "shuning uchun bot xizmati ularni ocha oladi — faqat ishonchingiz bo‘lsa yoqing.\n\n"
           if isinstance(DELETED_HISTORY, PostgresMessageHistory) and DELETED_HISTORY.cipher.enabled else
           "Matn va media identifikatorlari shifrlanmagan holda saqlanadi; faqat ishonchingiz bo‘lsa yoqing.\n\n")
        + ("✅ Tashqi baza ulangan: tarix server restartidan keyin ham qoladi.\n\n" if isinstance(DELETED_HISTORY, PostgresMessageHistory) else
           "⚠️ Doimiy baza hali ulanmagan: restartda tarix yo‘qoladi, 24 soat kafolatlanmaydi.\n\n") +
        "Telegram o‘chirish hodisasini yuborsa, oldindan eslab qolingan matnni shu bot chatida ko‘rishingiz mumkin. "
        "Bot rejim yoqilishidan oldingi yoki botga kelmagan xabarlarni tiklamaydi. "
        "Butun chat o‘chirilganda hodisa kelishi kafolatlanmaydi; kim o‘chirganini API bildirmaydi.\n\n"
        "O‘chirsangiz, serverdagi vaqtinchalik nusxalar ham tozalanadi. Bot allaqachon sizga yuborgan "
        "matnlar Telegram bot chattingizda qoladi.")
    await api(session, "sendMessage", {
        "chat_id": owner, "text": "Xabarlarni vaqtincha eslab turishga rozimisiz?",
        "reply_markup": {"inline_keyboard": [[
            {"text": "✅ Roziman, yoqish", "callback_data": "history:on"},
            {"text": "⏸ O‘chirish", "callback_data": "history:off"},
        ], [{"text": "📖 O‘chirilganlarni ko‘rish", "callback_data": "history:list:0"}],
        [{"text": "🧹 Vaqtinchalik xotirani tozalash", "callback_data": "history:clear"}]]},
    })


async def send_deleted_list(session: aiohttp.ClientSession, owner: int, page: int = 0) -> None:
    records = DELETED_HISTORY.deleted(owner)
    page_size = 10
    page = max(0, min(page, max(0, (len(records) - 1) // page_size)))
    selected = records[page * page_size:page * page_size + page_size]
    if not selected:
        await send_text(session, owner, "Hozircha vaqtinchalik xotirada o‘chirilgan xabar yo‘q.")
        return
    lines = ["📝 <b>O‘chirilgan xabarlar</b>", f"{page * page_size + 1}–{page * page_size + len(selected)} / {len(records)}", ""]
    for index, item in enumerate(selected, page * page_size + 1):
        preview = item["text"][:110] or "[Matn yo‘q]"
        if item.get("media"):
            preview = "📎 " + item["media"]["kind"] + " · " + preview
        lines.append(f"<b>{index}. {html.escape(item['sender'])}</b> — {html.escape(preview)}")
    buttons = [[{"text": "📨 Shu 10 ta xabarni yuborish", "callback_data": f"history:batch:{page}"}],
               [{"text": "📨 Barcha o‘chirilganlarni yuborish", "callback_data": "history:all"}]]
    navigation = []
    if page:
        navigation.append({"text": "⬅️ Oldingi 10 ta", "callback_data": f"history:list:{page - 1}"})
    if (page + 1) * page_size < len(records):
        navigation.append({"text": "Keyingi 10 ta ➡️", "callback_data": f"history:list:{page + 1}"})
    if navigation:
        buttons.append(navigation)
    await api(session, "sendMessage", {
        "chat_id": owner, "text": "\n".join(lines), "parse_mode": "HTML",
        "disable_web_page_preview": True, "reply_markup": {"inline_keyboard": buttons},
    })


async def send_deleted_item(session: aiohttp.ClientSession, owner: int, item: dict[str, Any]) -> None:
    media = item.get("media")
    body = item.get("text") or "[Matn yo‘q]"
    heading = f"📝 <b>{html.escape(item['sender'])}</b>\n"
    try:
        if media:
            field = media["kind"]
            await api(session, MEDIA_METHODS[field], {
                "chat_id": owner, field: media["file_id"],
                "caption": (heading + html.escape(body))[:1000],
                "parse_mode": "HTML", "protect_content": True,
            })
        else:
            for offset in range(0, len(body), 3000):
                await api(session, "sendMessage", {
                    "chat_id": owner,
                    "text": heading + "<pre>" + html.escape(body[offset:offset + 3000]) + "</pre>",
                    "parse_mode": "HTML", "protect_content": True,
                    "disable_web_page_preview": True,
                })
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        await send_text(session, owner, "⚠️ Xabardagi mediani qayta yuborib bo‘lmadi; Telegram faylga ruxsat bermadi.")


async def send_deleted_chats(session: aiohttp.ClientSession, owner: int, page: int = 0) -> None:
    grouped: dict[int, list[dict[str, Any]]] = {}
    for item in DELETED_HISTORY.deleted(owner):
        grouped.setdefault(int(item["chat_id"]), []).append(item)
    chats = list(grouped.items())
    if not chats:
        await send_text(session, owner, "Hozircha tanlash uchun o‘chirilgan chat yo‘q.")
        return
    page_size = 10
    page = max(0, min(page, max(0, (len(chats) - 1) // page_size)))
    selected = chats[page * page_size:page * page_size + page_size]
    rows = []
    for chat_id, items in selected:
        latest = items[0]
        label = html.escape(latest["sender"][:30])
        rows.append([{"text": f"💬 {label} · {len(items)} ta xabar", "callback_data": f"history:chat:{chat_id}"}])
    nav = []
    if page:
        nav.append({"text": "⬅️ Oldingi", "callback_data": f"history:chats:{page - 1}"})
    if (page + 1) * page_size < len(chats):
        nav.append({"text": "Keyingi ➡️", "callback_data": f"history:chats:{page + 1}"})
    if nav:
        rows.append(nav)
    await api(session, "sendMessage", {
        "chat_id": owner, "text": "💬 <b>Qaysi chatdan o‘chirilgan xabarlarni ko‘rmoqchisiz?</b>",
        "parse_mode": "HTML", "reply_markup": {"inline_keyboard": rows},
    })


async def send_all_deleted(session: aiohttp.ClientSession, owner: int, chat_id: int | None = None) -> None:
    records = DELETED_HISTORY.deleted(owner)
    if chat_id is not None:
        records = [item for item in records if int(item["chat_id"]) == chat_id]
    if not records:
        await send_text(session, owner, "Hozircha ko‘rsatadigan o‘chirilgan xabar yo‘q.")
        return
    await send_text(session, owner, f"📨 {len(records)} ta o‘chirilgan xabar yuborilyapti…")
    text_parts: list[str] = []
    size = 0

    async def flush_text() -> None:
        nonlocal text_parts, size
        if text_parts:
            await api(session, "sendMessage", {
                "chat_id": owner, "text": "\n\n────────────\n\n".join(text_parts),
                "parse_mode": "HTML", "protect_content": True,
                "disable_web_page_preview": True,
            })
            text_parts, size = [], 0

    for index, item in enumerate(records, 1):
        media = item.get("media")
        if media:
            await flush_text()
            await send_deleted_item(session, owner, item)
            continue
        body = item.get("text") or "[Matn yo‘q]"
        part = f"<b>{index}. {html.escape(item['sender'])}</b>\n<pre>{html.escape(body)}</pre>"
        if size + len(part) > 3500:
            await flush_text()
        text_parts.append(part)
        size += len(part)
    await flush_text()


async def handle_history_callback(session: aiohttp.ClientSession, store: Store, query: dict[str, Any]) -> None:
    owner = int(query["from"]["id"])
    data = str(query.get("data") or "")
    await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
    if data == "history:on":
        if not store.active_connection_id(owner):
            await send_text(session, owner, "Avval botni Telegram Business orqali shu akkauntingizga ulang.")
            return
        store.set_history(owner, True)
        await send_text(session, owner, "✅ Rejim yoqildi: matn va oddiy media 24 soatgacha, oxirgi 1000 ta xabar doirasida. Saqlash holati rejim menyusida ko‘rsatilgan.")
    elif data in {"history:off", "history:clear"}:
        if data == "history:off":
            store.set_history(owner, False)
        DELETED_HISTORY.clear(owner)
        await send_text(session, owner, "🧹 Serverdagi vaqtinchalik xotira tozalandi." + (" Rejim o‘chirildi." if data == "history:off" else ""))
    elif not store.history_enabled(owner):
        await send_text(session, owner, "Bu rejim o‘chiq. Pastdagi O‘chirilgan xabarlar bo‘limidan yoqing.")
    elif data.startswith("history:list:"):
        try:
            page = int(data.rsplit(":", 1)[1])
        except ValueError:
            page = 0
        await send_deleted_list(session, owner, page)
    elif data.startswith("history:chats:"):
        try:
            page = int(data.rsplit(":", 1)[1])
        except ValueError:
            page = 0
        await send_deleted_chats(session, owner, page)
    elif data.startswith("history:chat:"):
        try:
            chat_id = int(data.rsplit(":", 1)[1])
        except ValueError:
            chat_id = 0
        if not any(int(item["chat_id"]) == chat_id for item in DELETED_HISTORY.deleted(owner)):
            await send_text(session, owner, "Bu chatda ko‘rsatadigan o‘chirilgan xabar topilmadi.")
            return
        await send_all_deleted(session, owner, chat_id)
    elif data == "history:all":
        await send_deleted_chats(session, owner)
    elif data.startswith("history:batch:"):
        try:
            page = int(data.rsplit(":", 1)[1])
        except ValueError:
            page = 0
        if page < 0:
            page = 0
        records = DELETED_HISTORY.deleted(owner)
        for item in records[page * 10:page * 10 + 10]:
            await send_deleted_item(session, owner, item)
    elif data.startswith("history:view:"):
        item = DELETED_HISTORY.detail(owner, data[len("history:view:"):])
        if item is None:
            await send_text(session, owner, "Bu xabar xotirada yo‘q yoki saqlash muddati tugagan.")
            return
        await send_deleted_item(session, owner, item)


async def handle_business_deletions(session: aiohttp.ClientSession, store: Store, event: dict[str, Any]) -> None:
    connection_id = event["business_connection_id"]
    connection = store.connection(connection_id)
    if connection is None:
        info = await api(session, "getBusinessConnection", {"business_connection_id": connection_id})
        store.save_connection(info)
        connection = store.connection(connection_id)
    if not connection:
        return
    owner_chat, owner = connection
    if not await business_subscription_allowed(session, owner, owner_chat):
        return
    if not store.history_enabled(owner):
        return
    found, missing = DELETED_HISTORY.mark_deleted(owner, connection_id, event["chat"]["id"], event["message_ids"])
    if not (found or missing) or not DELETION_NOTICE_LIMITER.allow(("deletion", owner)):
        return
    text = f"🗑 Suhbatda xabarlar o‘chirildi.\n\nBot oldindan eslab qolgan: {found} ta."
    if missing:
        text += f"\nNusxasi topilmadi: {missing} ta."
        text += "\nBu xabar botga ulanishingizdan yoki tarix yoqilishidan oldin yuborilgan, siz yuborgan, muddati tugagan yoxud saqlash limitidan chiqqan bo‘lishi mumkin. Bu xotira to‘ldi degani emas."
    text += "\n\nKim o‘chirganini Telegram bildirmaydi."
    await api(session, "sendMessage", {
        "chat_id": owner_chat, "text": text,
        "reply_markup": {"inline_keyboard": [[{"text": "💬 Chatni tanlab, xabarlarni ko‘rish", "callback_data": "history:chats:0"}]]},
    })


def delete_mode_content(store: Store, owner_user_id: int) -> tuple[str, dict[str, Any]]:
    enabled = store.auto_delete_enabled(owner_user_id)
    status = "🟢 YOQILGAN" if enabled else "⚪ O‘CHIRILGAN"
    text = (
        f"🗑 <b>Zararli xabarlarni avtomatik o‘chirish: {status}</b>\n\n"
        "Yoqilganda bot ruxsat berilgan shaxsiy chatlardan kelgan APK/dastur fayllarini "
        "va barcha havolali xabarlarni o‘chiradi, so‘ng sizga xabar beradi. "
        "Oddiy, qisqartirilgan va matn ichiga yashirilgan havolalar ham o‘chiriladi.\n\n"
        "Ishlashi uchun Telegram Business’da botga <b>barcha xabarlarni o‘chirish</b> "
        "huquqini bering. APK faylni antivirus kabi tekshirmaydi."
    )
    keyboard = {"inline_keyboard": [[
        {"text": "✅ Yoqish", "callback_data": "delete_mode:on"},
        {"text": "⏸ O‘chirish", "callback_data": "delete_mode:off"},
    ]]}
    return text, keyboard


async def send_delete_mode_menu(
    session: aiohttp.ClientSession, store: Store, chat_id: int,
) -> None:
    text, keyboard = delete_mode_content(store, chat_id)
    await send_text(session, chat_id, "🗑 <b>Avto o‘chirish sozlamasi</b>")
    allowed, permission_text = await check_delete_permission(session, store, chat_id)
    text += "\n\n" + permission_text
    await api(session, "sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "reply_markup": keyboard,
        "disable_web_page_preview": True,
    })


async def check_delete_permission(
    session: aiohttp.ClientSession, store: Store, owner_user_id: int,
) -> tuple[bool, str]:
    connection_id = store.active_connection_id(owner_user_id)
    if not connection_id:
        return False, "🔌 Botga Telegram Business ulanishi kelmagan. Botni akkauntingizga ulang yoki qayta ulang."
    try:
        connection = await api(session, "getBusinessConnection", {"business_connection_id": connection_id})
        store.save_connection(connection)
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("O‘chirish ruxsatini tekshira olmadim: %s", exc)
        return False, "⚠️ Ulanish ruxsatini tekshirib bo‘lmadi. Telegram Business’da botni qayta ulang."
    if not connection.get("is_enabled"):
        return False, "🔌 Telegram Business ulanishi o‘chirilgan. Botni qayta ulang."
    if not (connection.get("rights") or {}).get("can_delete_all_messages"):
        return False, (
            "🔴 Telegram’da <b>Barcha xabarlarni o‘chirish / Delete all messages</b> ruxsati yo‘q. "
            "Sozlamalar → Telegram Business → Chatbots → Qalqon AI bo‘limida shu ruxsatni yoqing "
            "va saqlang. Faqat bot yuborgan xabarlarni o‘chirish ruxsati yetmaydi."
        )
    return True, "🟢 Telegram’dagi barcha xabarlarni o‘chirish ruxsati mavjud."


def outgoing_warning_content(store: Store, owner_user_id: int) -> tuple[str, dict[str, Any]]:
    enabled = store.outgoing_warning_enabled(owner_user_id)
    status = "🟢 YOQILGAN" if enabled else "⚪ O‘CHIRILGAN"
    text = (
        f"⚠️ <b>Yuborilgan xabar ogohlantirishi: {status}</b>\n\n"
        "Yoqilganda akkauntingizdan APK yoki aniq shubhali havola yuborilsa, bot uning ostiga "
        "oluvchiga siz tanlagan ogohlantirishni yozishga urinadi. Oddiy xabarlarga javob qo‘shilmaydi.\n\n"
        "Buning uchun Telegram Business’da <b>Javob berish</b> huquqi kerak. Telegram ayrim chatlarda "
        "javobni cheklashi mumkin; bunday holatda ogohlantirish yetib bormasligi mumkin."
    )
    keyboard = {"inline_keyboard": [[
        {"text": "✅ Yoqish", "callback_data": "outgoing_warning:on"},
        {"text": "⏸ O‘chirish", "callback_data": "outgoing_warning:off"},
    ]]}
    return text, keyboard


async def send_outgoing_warning_menu(
    session: aiohttp.ClientSession, store: Store, chat_id: int,
) -> None:
    text, keyboard = outgoing_warning_content(store, chat_id)
    await send_text(session, chat_id, "⚠️ <b>Yuborilgan xabar ogohlantirishi</b>")
    await api(session, "sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "reply_markup": keyboard,
        "disable_web_page_preview": True,
    })


async def handle_status(session: aiohttp.ClientSession, chat_id: int) -> None:
    try:
        info = await api(session, "getWebhookInfo")
        webhook_url = str(info.get("url") or "")
        pending = int(info.get("pending_update_count", 0))
        if webhook_url:
            mode = "Webhook sozlangan"
        else:
            mode = "Webhook yo‘q (lokal polling rejimi bo‘lishi mumkin)"
        lines = ["🛡 <b>Qalqon AI holati</b>", f"Server: ✅ ishlayapti", f"Qabul qilish: {mode}"]
        lines.append(f"Navbatdagi yangilanishlar: {pending}")
        try:
            started, business = DELETED_HISTORY.bot_user_counts()
            lines.extend(["", f"👥 /start bosganlar: {started}", f"🔗 Business akkauntlar: {business}"])
        except TelegramTemporaryError:
            lines.extend(["", "👥 Foydalanuvchilar statistikasi bazada vaqtincha mavjud emas."])
        last_error = str(info.get("last_error_message") or "").strip()
        last_error_date = int(info.get("last_error_date") or 0)
        # Telegram retains historical errors after delivery recovers. The status
        # request itself can still be pending while this response is generated.
        if last_error and pending > 1 and 0 <= time.time() - last_error_date < 300:
            lines.append("⚠️ Xabarlarni qabul qilishda vaqtinchalik kechikish bor. Telegram qayta yuboradi.")
        await send_text(session, chat_id, "\n".join(lines))
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("Webhook holatini olishda xato: %s", exc)
        await send_text(session, chat_id, "Holatni tekshirib bo‘lmadi. Birozdan keyin /status ni qayta yuboring.")


def security_report_rows(store: Store, owner: int) -> list[tuple[Any, ...]]:
    return store.security_events(owner, time.time() - 7 * 86400)


async def send_security_report(
    session: aiohttp.ClientSession, store: Store, owner: int, by_chat: bool = False,
) -> None:
    try:
        events = security_report_rows(store, owner)
    except TelegramTemporaryError:
        await send_text(session, owner, "⚠️ Hisobot bazasiga hozir ulanib bo‘lmadi. Birozdan keyin qayta urinib ko‘ring.")
        return
    if not events:
        await send_text(session, owner, "📊 <b>So‘nggi 7 kun</b>\n\nHozircha qayd etilgan xavf hodisasi yo‘q.")
        return

    actions = Counter(str(row[3]) for row in events)
    categories = Counter(str(row[2]) for row in events)
    if by_chat:
        chats: Counter[tuple[int, str]] = Counter()
        for row in events:
            chats[(int(row[0]), str(row[1]))] += 1
        lines = ["💬 <b>Hodisalar chatlar bo‘yicha · 7 kun</b>", ""]
        for (chat_id, label), count in chats.most_common(10):
            lines.append(f"• {html.escape(label[:96])} — {count} ta")
    else:
        lines = [
            "📊 <b>Xavfsizlik hisoboti · 7 kun</b>",
            f"Jami xavf hodisasi: <b>{len(events)}</b>",
            f"Avtomatik o‘chirilgan: <b>{actions['auto_deleted']}</b>",
            f"Ogohlantirish yuborilgan: <b>{actions['alerted']}</b>",
            f"Akkauntingizdan ogohlantirish: <b>{actions['outgoing_warning']}</b>",
            "",
            "<b>Hodisa turlari:</b>",
        ]
        lines.extend(f"• {html.escape(category)} — {count}" for category, count in categories.most_common())
        lines.extend(["", f"Chatlar soni: <b>{len({int(row[0]) for row in events})}</b>"])
    await api(session, "sendMessage", {
        "chat_id": owner,
        "text": "\n".join(lines),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": {"inline_keyboard": [[{"text": "🛡 Xavfsizlik markaziga qaytish", "callback_data": "center:home"}]]},
    })


async def send_security_center(
    session: aiohttp.ClientSession, store: Store, owner: int,
) -> None:
    connection_id = store.active_connection_id(owner)
    if not connection_id:
        connection_status = "🔴 Telegram Business ulanmagan"
    else:
        try:
            info = await api(session, "getBusinessConnection", {"business_connection_id": connection_id})
            store.save_connection(info)
            connection_status = "🟢 Telegram Business ulangan" if info.get("is_enabled") else "🔴 Telegram Business ulanishi o‘chiq"
        except TelegramAPIError as exc:
            if isinstance(exc, TelegramTemporaryError):
                raise
            connection_status = "⚠️ Ulanish holatini tekshirib bo‘lmadi"
    try:
        event_count = len(security_report_rows(store, owner))
    except TelegramTemporaryError:
        event_count = None
    report_status = "tekshirib bo‘lmadi" if event_count is None else f"{event_count} ta"
    history = "🟢 yoqilgan" if store.history_enabled(owner) else "⚪ o‘chiq"
    text = (
        "🛡 <b>Xavfsizlik markazi</b>\n\n"
        f"Ulanish: {connection_status}\n"
        f"Avto o‘chirish: {'🟢 yoqilgan' if store.auto_delete_enabled(owner) else '⚪ o‘chiq'}\n"
        f"Yuborilgan xabar ogohlantirishi: {'🟢 yoqilgan' if store.outgoing_warning_enabled(owner) else '⚪ o‘chiq'}\n"
        f"O‘chirilgan xabarlar tarixi: {history}\n"
        f"So‘nggi 7 kundagi hodisalar: {report_status}\n\n"
        f"Fishing domenlari bazasi: {THREAT_INTEL.status()}\n"
        f"APK xesh tekshiruvi: {'🟢 VirusTotal yoqilgan' if HASH_REPUTATION.api_key else '⚪ VirusTotal ulanmagan'}\n\n"
        "Hisobotda xabar matni, fayl yoki to‘liq havola saqlanmaydi. Faqat hodisa turi va chat bo‘yicha hisob yuritiladi."
    )
    await api(session, "sendMessage", {
        "chat_id": owner,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": {"inline_keyboard": [
            [{"text": "📊 7 kunlik hisobot", "callback_data": "center:report"},
             {"text": "💬 Chatlar bo‘yicha", "callback_data": "center:chats"}],
            [{"text": "🗑 Avto o‘chirish", "callback_data": "center:delete"},
             {"text": "⚠️ Yuborilgan xabar", "callback_data": "center:outgoing"}],
            [{"text": "📝 O‘chirilgan xabarlar", "callback_data": "center:history"}],
        ]},
    })


async def handle_security_center_callback(
    session: aiohttp.ClientSession, store: Store, query: dict[str, Any],
) -> None:
    owner = int(query["from"]["id"])
    data = str(query.get("data") or "")
    await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
    if data == "center:home":
        await send_security_center(session, store, owner)
    elif data == "center:report":
        await send_security_report(session, store, owner)
    elif data == "center:chats":
        await send_security_report(session, store, owner, by_chat=True)
    elif data == "center:delete":
        await send_delete_mode_menu(session, store, owner)
    elif data == "center:outgoing":
        await send_outgoing_warning_menu(session, store, owner)
    elif data == "center:history":
        await send_history_menu(session, store, owner)


async def handle_command(session: aiohttp.ClientSession, message: dict[str, Any]) -> None:
    chat_id = int(message["chat"]["id"])
    text = str(message.get("text") or "").strip()
    command = text.split(maxsplit=1)[0].split("@", 1)[0].lower() if text else ""
    if command == "/start":
        payload = text.split(maxsplit=1)[1].strip() if " " in text else ""
        if payload.startswith("trust_") and payload[6:].lstrip("-").isdigit():
            if await handle_trust_start(session, chat_id, int(payload[6:])):
                return
        await handle_start(session, chat_id)
    elif command in {"/app", "/ilova"}:
        keyboard = app_keyboard(user_lang(chat_id))
        if keyboard:
            await api(session, "sendMessage", {"chat_id": chat_id, "text": "🛡 Qalqon · Mini App", "reply_markup": keyboard})
        else:
            await send_text(session, chat_id, "Ilova faqat server (webhook) rejimida ishlaydi.")
    elif command in {"/ishonchli", "/trusted"}:
        await handle_trusted_links_command(session, chat_id, text.split(maxsplit=1)[1] if " " in text else "")
    elif command in {"/lang", "/til", "/language"}:
        await api(session, "sendMessage", {"chat_id": chat_id, "text": i18n.t("pick_language", "uz"), "reply_markup": i18n.picker()})
    elif command == "/protect":
        await send_text(session, chat_id, "🖼 Himoyali yuborish funksiyasi olib tashlandi.")
    elif command == "/id":
        await send_text(session, chat_id, f"🆔 Telegram ID raqamingiz: <code>{chat_id}</code>")
    elif command == "/status":
        await handle_status(session, chat_id)
    elif command == "/tips":
        await send_text(session, chat_id,
            "🔐 <b>Xavfsizlik maslahatlari</b>\n\n"
            "• Telegram login kodi va parolingizni hech kimga bermang.\n"
            "• Tanish bo‘lmagan odam yuborgan APK’ni o‘rnatmang.\n"
            "• Havola domenini tekshirmasdan ochmang va kod kiritmang.\n"
            "• Ikki bosqichli tasdiqlashni Telegram sozlamalarida yoqing.\n\n"
            "Ogohlantirish xavfni bildiruvchi belgi; bot faylni antivirus kabi tahlil qilmaydi.")
    elif command in {"/help", "/start_help"}:
        await send_text(session, chat_id,
            "🛡 <b>Qalqon AI</b>\n\n"
            "Pastdagi tugmalar orqali bot holatini ko‘ring, xavfsizlik maslahatlarini oling, botni qo‘lda tekshiring yoki uning ishlashini bilib oling.\n\n"
            "Bot ruxsat berilgan shaxsiy chatlardagi havola, APK va firibgarlikka o‘xshash iboralarni belgilaydi. "
            "Yuborilgan xabar ogohlantirishi va avto o‘chirish rejimlarini tugmalardan yoqib/o‘chirish mumkin. "
            "Avtomatik kuzatuv faylni yuklab olmaydi. Qo‘lda yuborilgan APK’ni rozilik bilan chuqur tekshirish mumkin; bu to‘liq antivirus emas.")
    else:
        await send_text(session, chat_id, "🛡 Kerakli bo‘limni pastdagi menyudan tanlang.")



GUIDE_SETUP_HASH = "3e477f911e270b3d678e88f7f662742035a6e6b1f6bc7294748a67f6ea529c60"

def guide_record(store: Store, value: dict | None = None) -> dict:
    if isinstance(DELETED_HISTORY, PostgresMessageHistory):
        DELETED_HISTORY._execute([("CREATE TABLE IF NOT EXISTS qalqon_bot_assets (name TEXT PRIMARY KEY, payload TEXT NOT NULL)", ())])
        if value is not None:
            DELETED_HISTORY._execute([("INSERT INTO qalqon_bot_assets(name,payload) VALUES(%s,%s) ON CONFLICT(name) DO UPDATE SET payload=excluded.payload", ("video_guide", json.dumps(value)))])
        rows = DELETED_HISTORY._execute([("SELECT payload FROM qalqon_bot_assets WHERE name=%s", ("video_guide",))])
    else:
        if value is not None:
            store.db.execute("INSERT INTO state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", ("video_guide", json.dumps(value)))
            store.db.commit()
        rows = store.db.execute("SELECT value FROM state WHERE key=?", ("video_guide",)).fetchall()
    return json.loads(rows[0][0]) if rows else {}

async def send_video_guide(session, store, owner):
    record = guide_record(store)
    if not record.get("file_id"):
        await send_text(session, owner, "🎬 Video qo‘llanma tayyorlanmoqda. Hozircha ℹ️ /help orqali yozma qo‘llanmani oching.")
        return
    await api(session, "sendVideo", {"chat_id": owner, "video": record["file_id"], "supports_streaming": True,
        "caption": "🛡 Qalqon AI — video qo‘llanma\n\nBotni ulash va undan foydalanishni videoda ko‘ring.",
        "protect_content": True, "reply_markup": MENU_LAUNCHER})

async def accept_video_guide(session, store, message):
    caption = str(message.get("caption") or "")
    if not caption.startswith("/setguide "):
        return False
    owner = int(message["chat"]["id"])
    supplied = caption.split(maxsplit=1)[1].strip()
    if not secrets.compare_digest(hashlib.sha256(supplied.encode()).hexdigest(), GUIDE_SETUP_HASH):
        await send_text(session, owner, "Qo‘llanmani o‘zgartirishga ruxsat yo‘q.")
        return True
    record = guide_record(store)
    if record.get("owner") not in (None, owner):
        await send_text(session, owner, "Qo‘llanmani faqat uning administratori yangilashi mumkin.")
        return True
    video = message.get("video")
    if not isinstance(video, dict) or not video.get("file_id"):
        await send_text(session, owner, "Videoni video shaklida yuboring va izohiga sozlash kodini yozing.")
        return True
    guide_record(store, {"owner": owner, "file_id": video["file_id"]})
    # Remove setup caption containing the one-time setup credential from the chat.
    try:
        await api(session, "deleteMessage", {"chat_id": owner, "message_id": message["message_id"]})
    except TelegramAPIError:
        pass
    await send_text(session, owner, "✅ Video qo‘llanma saqlandi. Endi barcha foydalanuvchilar 🎬 Video qo‘llanma tugmasidan ko‘ra oladi.")
    await send_video_guide(session, store, owner)
    return True


async def handle_keyboard_button(
    session: aiohttp.ClientSession, store: Store, message: dict[str, Any],
) -> bool:
    text = str(message.get("text") or "").strip()
    text = i18n.RU_TO_UZ.get(text, text)
    text = {'🔐 Xavfsizlik maslahatlari': '🔐 Maslahatlar', '🔎 Xabarni tekshirish': '🔎 Xabar tekshirish', 'ℹ️ Qanday ishlaydi': 'ℹ️ Qo‘llanma', '🗑 Avto o‘chirish sozlamasi': '🗑 Avto o‘chirish', '⚠️ Yuborilgan xabar ogohlantirishi': '⚠️ Chiquvchi ogohlantirish', '🔬 APK tekshirish · 100 MB': '🔬 APK · 100 MB'}.get(text, text)
    chat_id = int(message["chat"]["id"])
    if text == i18n.BUTTON_LANGUAGE:
        await api(session, "sendMessage", {"chat_id": chat_id, "text": i18n.t("pick_language", "uz"), "reply_markup": i18n.picker()})
        return True
    if text == LEGACY_PROTECTED_SEND:
        await send_text(session, chat_id, "🖼 Himoyali yuborish funksiyasi olib tashlandi.")
        return True
    elif text == "✖️ Menyuni yopish":
        await api(session, "sendMessage", {"chat_id": chat_id, "text": "Menyu yopildi.", "reply_markup": {"remove_keyboard": True}})
        await send_text(session, chat_id, "Kerak bo‘lsa menyuni qayta oching.")
        return True
    if text == BUTTON_STATUS:
        await handle_status(session, chat_id)
    elif text == BUTTON_TIPS:
        await send_text(session, chat_id,
            "🔐 <b>Xavfsizlik maslahatlari</b>\n\n"
            "• Telegram login kodi va parolingizni hech kimga bermang.\n"
            "• Tanish bo‘lmagan odam yuborgan APK’ni o‘rnatmang.\n"
            "• Havola domenini tekshirmasdan ochmang va kod kiritmang.\n"
            "• Ikki bosqichli tasdiqlashni Telegram sozlamalarida yoqing.\n\n"
            "Ogohlantirish xavf belgisi borligini bildiradi; bot faylni antivirus kabi tahlil qilmaydi.")
    elif text in {BUTTON_HELP, "ℹ️ Qo‘llanma"}:
        await send_video_guide(session, store, chat_id)
    elif text == BUTTON_SCAN:
        await send_text(session, chat_id,
            "🔎 <b>Qo‘lda tekshirish</b>\n\n"
            "Shubhali xabarni shu botga forward qiling yoki havola, xabar matni yoxud APK faylini yuboring.\n\n"
            "Havola domeni xavf bazasi va mahalliy belgilar bilan tekshiriladi; sayt ochilmaydi. 20 MB gacha APK’ni botga yuboring.")
    elif text == BUTTON_APK_UPLOAD:
        await send_text(session, chat_id, "100 MB yuklash bo‘limi olib tashlandi. 20 MB gacha APK faylini bevosita botga yuboring.")
    elif text == BUTTON_DELETE_MODE:
        await send_delete_mode_menu(session, store, chat_id)
    elif text == BUTTON_OUTGOING_WARNING:
        await send_outgoing_warning_menu(session, store, chat_id)
    elif text == BUTTON_HISTORY:
        await send_history_menu(session, store, chat_id)
    elif text == BUTTON_SECURITY_CENTER:
        await send_security_center(session, store, chat_id)
    else:
        return False
    return True


def is_manual_scan_input(message: dict[str, Any]) -> bool:
    if message.get("document") or urls_from_message(message):
        return True
    body = f"{message.get('text') or ''} {message.get('caption') or ''}".lower()
    return any(phrase in body for phrase in SUSPICIOUS_PHRASES)


async def handle_manual_scan(session: aiohttp.ClientSession, message: dict[str, Any]) -> None:
    if (message.get("chat") or {}).get("type") != "private":
        return
    if not is_manual_scan_input(message):
        await send_text(session, int(message["chat"]["id"]), "🛡 Kerakli bo‘limni pastdagi menyudan tanlang.")
        return
    result = analyze(message)
    chat_id = int(message["chat"]["id"])
    if result:
        await send_text(session, chat_id, "🔎 <b>Xabarni tekshirish natijasi</b>")
        await api(session, "sendMessage", {
            "chat_id": chat_id,
            "text": "🔎 <b>Qo‘lda tekshiruv natijasi</b>\n\n" + alert_message(result, user_lang(chat_id)),
            "parse_mode": "HTML",
            "reply_markup": alert_keyboard(result, user_lang(chat_id)),
            "disable_web_page_preview": True,
        })
    else:
        await send_text(session, chat_id,
            "✅ Belgilangan xavf alomatlari topilmadi. Bu xabar yoki fayl mutlaqo xavfsiz degani emas: "
            "bot havolalarni ochmaydi va fayllarni antivirus kabi tekshirmaydi.")
    await offer_apk_inspection(session, message)


async def offer_apk_inspection(session: aiohttp.ClientSession, message: dict[str, Any]) -> None:
    document = message.get("document") or {}
    if not (str(document.get("file_name") or "").lower().endswith(".apk") or document.get("mime_type") == "application/vnd.android.package-archive"):
        return
    if any(message.get(key) for key in ("has_protected_content", "paid_media", "ttl_seconds", "self_destruct_time")):
        return
    owner = int(message["chat"]["id"])
    file_id = document.get("file_id")
    if not isinstance(file_id, str) or not 0 < len(file_id) <= 512:
        return
    size = document.get("file_size", 0)
    if type(size) is not int or size < 0 or size > MAX_APK_BYTES:
        await send_text(session, owner, "🔬 Tekshirish uchun 20 MB gacha APK faylini yuboring.")
        return
    now = time.monotonic()
    for token in [token for token, item in APK_REQUESTS.items() if item["expires"] <= now or item["owner"] == owner]:
        del APK_REQUESTS[token]
    token = secrets.token_urlsafe(12)
    APK_REQUESTS[token] = {"owner": owner, "file_id": file_id, "name": str(document.get("file_name") or "ilova.apk")[:128], "expires": now + 900}
    while len(APK_REQUESTS) > 100:
        APK_REQUESTS.popitem(last=False)
    await api(session, "sendMessage", {
        "chat_id": owner,
        "text": "🔬 <b>APK’ni chuqur tekshirish</b>\n\nRozilik bersangiz, bot shu faylni Telegram’dan vaqtincha xotiraga oladi, ruxsatlarini va SHA-256 xeshini tekshiradi. Fayl ishga tushirilmaydi va server diskiga saqlanmaydi. VirusTotal ulangan bo‘lsa, faqat xesh yuboriladi — fayl yuborilmaydi.\n\nTugma 15 daqiqa amal qiladi. Ruxsatlar tahlili virus yo‘qligini kafolatlamaydi.",
        "parse_mode": "HTML",
        "reply_markup": {"inline_keyboard": [[{"text": "✅ Roziman — APK’ni tekshirish", "callback_data": f"apk:scan:{token}"}]]},
    })



async def scan_antivirus(source) -> dict[str, str]:
    """Scan without executing/extracting the sample; only a local clamd socket is used."""
    socket_path = os.environ.get("CLAMAV_SOCKET", "").strip()
    if not socket_path:
        return {"status": "disabled", "detail": "Antivirus dvigateli ulanmagan; fayl antivirusda tekshirilmadi."}
    writer = None
    original = source.tell()
    try:
        async with asyncio.timeout(120):
            reader, writer = await asyncio.open_unix_connection(socket_path, limit=8192)
            # Check database age before trusting a clean verdict.
            writer.write(b"zVERSION\0")
            await writer.drain()
            version = (await reader.readuntil(b"\0")).decode("utf-8", "replace").rstrip("\0")
            writer.close()
            await writer.wait_closed()
            writer = None
            try:
                from datetime import datetime
                stamp = version.split("/", 2)[2].strip()
                updated = datetime.strptime(stamp, "%a %b %d %H:%M:%S %Y").timestamp()
                if not -86400 < time.time() - updated < 7 * 86400:
                    return {"status": "stale", "detail": "Antivirus bazasi eskirgan yoki sanasi noto‘g‘ri. To‘liq tekshiruv tasdiqlanmadi."}
            except (IndexError, ValueError, OverflowError):
                return {"status": "unavailable", "detail": "Antivirus bazasining yangiligini tekshirib bo‘lmadi."}
            reader, writer = await asyncio.open_unix_connection(socket_path, limit=8192)
            writer.write(b"zINSTREAM\0")
            source.seek(0)
            total = 0
            while True:
                chunk = await asyncio.to_thread(source.read, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    return {"status": "limit", "detail": "Fayl antivirus tekshiruv hajmi limitidan katta."}
                writer.write(struct.pack("!I", len(chunk)) + chunk)
                await writer.drain()
            writer.write(struct.pack("!I", 0))
            await writer.drain()
            result = (await reader.readuntil(b"\0")).decode("utf-8", "replace").rstrip("\0")
            if result == "stream: OK":
                return {"status": "clean", "detail": "ClamAV tekshiruvida ma’lum zararli belgi topilmadi. Bu xavfsizlik kafolati emas."}
            if result.startswith("stream: ") and result.endswith(" FOUND"):
                signature = result[len("stream: "):-len(" FOUND")][:250]
                if signature.startswith("Heuristics.Limits.Exceeded"):
                    return {"status": "limit", "detail": "Arxiv yoki faylni to‘liq tekshirish limiti oshdi; natija to‘liq emas."}
                return {"status": "infected", "detail": "Xavf aniqlandi: " + signature + ". Faylni o‘rnatmang yoki ochmang."}
            return {"status": "unavailable", "detail": "Antivirus tekshiruvni yakunlay olmadi. Fayl xavfsiz deb hisoblanmaydi."}
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        return {"status": "unavailable", "detail": "Antivirus xizmati javob bermadi; tekshiruv tugamadi."}
    finally:
        source.seek(original)
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

async def run_apk_inspection(session: aiohttp.ClientSession, owner: int, request: dict[str, Any]) -> None:
    try:
        async with APK_SCAN_SEMAPHORE:
            metadata = await api(session, "getFile", {"file_id": request["file_id"]})
            if not isinstance(metadata, dict):
                raise ValueError("Telegram fayl ma’lumoti mavjud emas")
            path = str(metadata.get("file_path") or "")
            size = metadata.get("file_size", 0)
            if not re.fullmatch(r"[A-Za-z0-9_.\-/]{1,512}", path) or path.startswith("/") or ".." in path.split("/"):
                raise ValueError("Fayl manzilini tekshirib bo‘lmadi")
            if type(size) is not int or size < 0 or size > MAX_APK_BYTES:
                raise ValueError("Fayl hajmi 20 MB dan katta")
            data = bytearray()
            async with session.get(
                f"https://api.telegram.org/file/bot{BOT_TOKEN}/{path}",
                allow_redirects=False, timeout=aiohttp.ClientTimeout(total=45),
            ) as response:
                if response.status != 200:
                    raise ValueError("Telegram’dan faylni olib bo‘lmadi")
                async for chunk in response.content.iter_chunked(65536):
                    data.extend(chunk)
                    if len(data) > MAX_APK_BYTES:
                        raise ValueError("Fayl hajmi 20 MB dan katta")
            report = await asyncio.to_thread(inspect_apk, bytes(data))
            antivirus = await scan_antivirus(io.BytesIO(data))
            data.clear()
            await send_apk_report(session, owner, request["name"], report, antivirus)
    except (aiohttp.ClientError, asyncio.TimeoutError, TelegramAPIError, ValueError, OSError) as exc:
        # Network exception text may contain a token-bearing Telegram URL.
        log.warning("APK inspection could not finish (%s)", type(exc).__name__)
        try:
            await send_text(session, owner, "⚠️ APK tekshiruvini tugatib bo‘lmadi. Fayl 20 MB dan kichik bo‘lsin; uni botga qayta yuborib urinib ko‘ring.")
        except TelegramAPIError:
            pass


async def send_apk_report(session: aiohttp.ClientSession, owner: int, name: str, report: dict[str, Any], antivirus: dict[str, str] | None = None) -> None:
    reputation = await HASH_REPUTATION.lookup(session, report["sha256"])
    antivirus = antivirus or {"status": "disabled", "detail": "Antivirus dvigateli ulanmagan; fayl antivirusda tekshirilmadi."}
    badge = "🚨" if antivirus["status"] == "infected" else "🔬"
    lines = [f"{badge} <b>APK xavfsizlik tekshiruvi</b>", html.escape(name), "",
             "<b>Antivirus dvigateli:</b>", html.escape(antivirus["detail"]), ""]
    if report["manifest_read"]:
        lines.append("<b>Kuchli ruxsatlar:</b>")
        lines.extend("• " + RISK_PERMISSIONS[p] for p in report["permissions"])
        if not report["permissions"]:
            lines.append("Tekshirilgan kuchli ruxsatlar topilmadi.")
        lines.append("Bu ruxsatlar foydali ilovalarda ham bo‘lishi mumkin; ular virus ekanini isbotlamaydi.")
    else:
        lines.append("⚠️ APK manifestini o‘qib bo‘lmadi. Fayl buzilgan, boshqa turda yoki qo‘llab-quvvatlanmaydigan bo‘lishi mumkin.")
    lines.append("")
    if reputation["status"] == "found":
        lines.append(f"<b>VirusTotal hisoboti:</b> {reputation['malicious']} zararli, {reputation['suspicious']} shubhali belgi.")
        if not reputation["malicious"] and not reputation["suspicious"]:
            lines.append("Bazadagi tekshiruvda zararli belgi topilmagan. Bu xavfsizlik kafolati emas.")
        else:
            lines.append("⚠️ Ushbu faylni o‘rnatmang; bazada xavf belgilari bor.")
    else:
        status_text = {"disabled": "Virus bazasi ulanmagan. Hozir faqat mahalliy ruxsatlar tahlili bajarildi.",
                       "not_found": "Bu fayl xeshi VirusTotal bazasida topilmadi. Xavfsiz deb hisoblamang.",
                       "rate_limited": "VirusTotal tekshiruvi limiti tugagan. Mahalliy tahlil bajarildi.",
                       "unavailable": "VirusTotal hozir javob bermadi. Mahalliy tahlil bajarildi."}
        lines.append("⚠️ " + status_text[reputation["status"]])
    lines.extend(["", "SHA-256:", "<code>" + report["sha256"] + "</code>", "", "Fayl ishga tushirilmadi va tashqi skanerga yuklanmadi."])
    await send_text(session, owner, "\n".join(lines))


async def handle_apk_callback(session: aiohttp.ClientSession, query: dict[str, Any]) -> None:
    owner = int(query["from"]["id"])
    token = str(query.get("data") or "").removeprefix("apk:scan:")
    request = APK_REQUESTS.get(token)
    if not request or request["owner"] != owner or request["expires"] <= time.monotonic():
        await api(session, "answerCallbackQuery", {"callback_query_id": query["id"], "text": "So‘rov eskirgan. APK’ni botga qayta yuboring.", "show_alert": True})
        return
    if len(APK_SCAN_JOBS) >= 4 or not APK_SCAN_LIMITER.allow(("apk", owner)):
        await api(session, "answerCallbackQuery", {"callback_query_id": query["id"], "text": "Tekshiruv band yoki limit tugagan. Bir soatda 3 ta APK tekshiriladi.", "show_alert": True})
        return
    APK_REQUESTS.pop(token)
    await api(session, "answerCallbackQuery", {"callback_query_id": query["id"], "text": "Tekshiruv boshlandi. Natija shu chatga keladi."})
    task = asyncio.create_task(run_apk_inspection(session, owner, request))
    APK_SCAN_JOBS.add(task)
    task.add_done_callback(APK_SCAN_JOBS.discard)


def group_moderation_reason(message: dict[str, Any], policy: tuple[str, set[str]] = ("all", set())) -> str:
    document = message.get("document") or {}
    file_name = str(document.get("file_name") or "").lower()
    mime = str(document.get("mime_type") or "").lower()
    if file_name.endswith(".apk") or mime == "application/vnd.android.package-archive":
        return "APK fayl"
    if file_name.endswith(EXECUTABLE_SUFFIXES) or mime in {
        "application/x-msdownload", "application/x-executable", "application/java-archive",
    }:
        return "ishga tushiriladigan fayl"
    mode, trusted = policy
    links = [url for url in urls_from_message(message) if not group_rules.is_trusted(host_from_url(url), trusted)]
    if links and mode == "all":
        return "havola"
    if links and mode == "suspicious" and any(inspect_url(url)[0] >= 35 for url in links):
        return "shubhali havola"
    body = f"{message.get('text') or ''} {message.get('caption') or ''}".lower()
    if any(phrase in body for phrase in GROUP_SCAM_PHRASES):
        return "firibgarlikka o‘xshash matn"
    return ""


def group_sender_html(message: dict[str, Any]) -> str:
    sender = message.get("from") or {}
    username = str(sender.get("username") or "").strip()
    if username:
        return f"@{html.escape(username)}"
    sender_id = sender.get("id")
    name = " ".join(part for part in (sender.get("first_name"), sender.get("last_name")) if part)
    if sender_id and name:
        return f'<a href="tg://user?id={int(sender_id)}">{html.escape(name)}</a>'
    sender_chat = message.get("sender_chat") or {}
    if sender_chat.get("title"):
        return html.escape(str(sender_chat["title"]))
    return "Guruh a’zosi"


async def is_group_admin(session: aiohttp.ClientSession, message: dict[str, Any]) -> bool:
    chat_id = (message.get("chat") or {}).get("id")
    if (message.get("sender_chat") or {}).get("id") == chat_id:
        return True  # anonymous admin posting as the group
    user_id = (message.get("from") or {}).get("id")
    if not isinstance(chat_id, int) or not isinstance(user_id, int):
        return False
    cached = GROUP_RULES.cached_admin(chat_id, user_id) if GROUP_RULES else None
    if cached is not None:
        return cached
    try:
        member = await api(session, "getChatMember", {"chat_id": chat_id, "user_id": user_id})
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        return False
    admin = isinstance(member, dict) and member.get("status") in {"creator", "administrator"}
    if GROUP_RULES:
        GROUP_RULES.remember_admin(chat_id, user_id, admin)
    return admin


async def handle_group_command(session: aiohttp.ClientSession, message: dict[str, Any]) -> bool:
    text = str(message.get("text") or "").strip()
    command = text.split(maxsplit=1)[0].split("@", 1)[0].lower() if text else ""
    if command not in group_rules.COMMANDS:
        return False
    chat_id = int(message["chat"]["id"])
    if GROUP_RULES is None:
        reply = "Guruh sozlamalari hozircha mavjud emas."
    elif not await is_group_admin(session, message):
        reply = "Bu sozlamani faqat guruh adminlari o‘zgartiradi."
    else:
        reply = group_rules.apply_command(GROUP_RULES, chat_id, text)
    await api(session, "sendMessage", {"chat_id": chat_id, "text": reply, "parse_mode": "HTML",
                                       "disable_web_page_preview": True,
                                       "reply_parameters": {"message_id": message["message_id"], "allow_sending_without_reply": True}})
    return True


async def moderate_group_message(session: aiohttp.ClientSession, message: dict[str, Any]) -> None:
    chat = message.get("chat") or {}
    chat_id = chat.get("id")
    message_id = message.get("message_id")
    if not chat_id or not message_id:
        return
    if GROUP_RULES is not None:
        GROUP_RULES.remember_group(int(chat_id), str(chat.get("title") or ""))
    if await handle_group_command(session, message):
        return
    policy = GROUP_RULES.get(chat_id) if GROUP_RULES else ("all", set())
    reason = group_moderation_reason(message, policy)
    if not reason:
        return
    # Admins may post links and announcements, but APK/executables are removed even
    # from admins: a hijacked admin account is a common way to spread malware.
    if reason not in {"APK fayl", "ishga tushiriladigan fayl"} and await is_group_admin(session, message):
        return
    try:
        await api(session, "deleteMessage", {"chat_id": chat_id, "message_id": message_id})
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("Guruhdagi xabarni o‘chira olmadim (chat=%s, message=%s): %s", chat_id, message_id, exc)
        return
    notice = (
        f"🛡 <b>Xabar o‘chirildi.</b>\n"
        f"{group_sender_html(message)} guruhga {html.escape(reason)} yubordi."
    )
    try:
        await api(session, "sendMessage", {
            "chat_id": chat_id,
            "text": notice,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        })
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("Guruhga moderatsiya xabarini yubora olmadim (chat=%s): %s", chat_id, exc)


GUARDIAN_TEXT = {
    "disconnected": {
        "uz": "⚠️ <b>Qalqon ogohlantirishi</b>\n\n{name} sizni ishonchli kontakt qilib tanlagan edi.\nUning akkauntidan Qalqon himoyasi uzildi. Agar bu o‘zi bo‘lmasa, akkaunti buzilgan bo‘lishi mumkin — u bilan boshqa yo‘l bilan bog‘laning.",
        "ru": "⚠️ <b>Предупреждение Qalqon</b>\n\n{name} указал(а) вас доверенным контактом.\nЗащита Qalqon на его аккаунте отключилась. Если это сделал не он — аккаунт могли взломать. Свяжитесь с ним другим способом.",
    },
    "outgoing": {
        "uz": "⚠️ <b>Qalqon ogohlantirishi</b>\n\n{name} akkauntidan shubhali havola yoki APK yuborilyapti. Akkaunti buzilgan bo‘lishi mumkin. Unga darhol bildiring va undan kelgan havolalarga ishonmang.",
        "ru": "⚠️ <b>Предупреждение Qalqon</b>\n\nС аккаунта {name} рассылаются подозрительные ссылки или APK. Возможно, аккаунт взломан. Сообщите ему и не доверяйте ссылкам от него.",
    },
}


async def notify_guardians(session: aiohttp.ClientSession, owner_user_id: int, owner_name: str, kind: str) -> None:
    """Alert the owner's confirmed trusted contact (not the owner: a hijacker deletes their copy)."""
    if SAFETY is None or not GUARDIAN_LIMITER.allow((kind, owner_user_id)):
        return
    name = html.escape((owner_name or "Qalqon foydalanuvchisi")[:64])
    for contact in SAFETY.active_guardians(owner_user_id):
        if contact == owner_user_id:
            continue
        text = GUARDIAN_TEXT[kind][user_lang(contact)].format(name=name)
        try:
            await api(session, "sendMessage", {"chat_id": contact, "text": text, "parse_mode": "HTML",
                                               "disable_web_page_preview": True})
        except TelegramAPIError as exc:
            if isinstance(exc, TelegramTemporaryError):
                raise
            log.warning("Ishonchli kontaktga ogohlantirish yuborilmadi: %s", exc)


async def group_admins(session: aiohttp.ClientSession, chat_id: int) -> list[dict[str, Any]]:
    cached = GROUP_ADMIN_CACHE.get(chat_id)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    admins = await api(session, "getChatAdministrators", {"chat_id": chat_id})
    users = [a["user"] for a in admins if isinstance(a, dict) and isinstance(a.get("user"), dict) and not a["user"].get("is_bot")]
    if len(GROUP_ADMIN_CACHE) > 2000:
        GROUP_ADMIN_CACHE.clear()
    GROUP_ADMIN_CACHE[chat_id] = (time.monotonic() + 300, users)
    return users


async def check_member_impersonation(session: aiohttp.ClientSession, event: dict[str, Any]) -> None:
    """Warn a group when a joining member copies an admin's visible name."""
    chat = event.get("chat") or {}
    chat_id = chat.get("id")
    if chat.get("type") not in {"group", "supergroup"} or not isinstance(chat_id, int):
        return
    old_status = (event.get("old_chat_member") or {}).get("status")
    new = event.get("new_chat_member") or {}
    member = new.get("user") or {}
    if new.get("status") not in {"member", "restricted"} or old_status not in {None, "", "left", "kicked"}:
        return
    if not isinstance(member.get("id"), int) or member.get("is_bot"):
        return
    try:
        admins = await group_admins(session, chat_id)
        impersonated = safety.impersonation_match(member, admins)
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        return
    if not impersonated or not IMPERSONATION_LIMITER.allow(("impersonation", chat_id)):
        return
    joined = ("@" + member["username"]) if member.get("username") else " ".join(p for p in (member.get("first_name"), member.get("last_name")) if p)
    notice = (
        "🛡 <b>Ehtiyot bo‘ling: o‘xshatilgan profil</b>\n\n"
        f"Yangi a’zo {html.escape(joined or 'Guruh a’zosi')} admin {html.escape(impersonated)} nomiga o‘xshatib olgan. "
        "Administratorlar shaxsiy xabarda pul yoki kod so‘ramaydi. Tekshirmasdan ishonmang."
    )
    try:
        await api(session, "sendMessage", {"chat_id": chat_id, "text": notice, "parse_mode": "HTML", "disable_web_page_preview": True})
        log.info("Guruhda o‘xshatilgan profil haqida ogohlantirildi")
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("O‘xshatilgan profil ogohlantirishi yuborilmadi: %s", exc)


async def warn_recipient_about_suspicious_outgoing(
    session: aiohttp.ClientSession, owner_chat_id: int, message: dict[str, Any], connection_id: str,
    result: dict[str, Any],
) -> None:
    """Reply under a risky message sent from the connected business account."""
    chat_id = (message.get("chat") or {}).get("id")
    message_id = message.get("message_id")
    if not chat_id or not message_id:
        return

    text = (
        "⚠️ <b>Ogohlantirish:</b> Bu APK yoki havolani ochmang. "
        "Men yubormagan bo‘lishim mumkin — akkauntimga begona kirgan bo‘lishi ehtimol."
    )
    try:
        await api(session, "sendMessage", {
            "business_connection_id": connection_id,
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
            "reply_parameters": {
                "message_id": message_id,
                "allow_sending_without_reply": True,
            },
        })
        log.info("Shubhali outgoing xabarga Business ogohlantirishi javob qilindi")
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("Shubhali Business xabar ostiga ogohlantirish yuborilmadi: %s", exc)
        try:
            await send_text(
                session,
                owner_chat_id,
                "⚠️ Telegram bu chatda ogohlantirishni yuborishga ruxsat bermadi. "
                "Telegram Business sozlamalarida <b>Javob berish</b> huquqini tekshiring; ayrim chatlarda bu funksiya cheklangan.",
            )
        except TelegramAPIError as notify_exc:
            if isinstance(notify_exc, TelegramTemporaryError):
                raise
            log.warning("Ogohlantirish yuborilmagani haqida egaga xabar berilmadi: %s", notify_exc)


async def delete_incoming_business_message(
    session: aiohttp.ClientSession, owner_chat_id: int, connection_id: str,
    message: dict[str, Any], reason: str,
) -> bool:
    chat_id = (message.get("chat") or {}).get("id")
    message_id = message.get("message_id")
    if not chat_id or not message_id:
        return False
    try:
        await api(session, "deleteBusinessMessages", {
            "business_connection_id": connection_id,
            "message_ids": [message_id],
        })
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("Business xabarini o‘chira olmadim: %s", exc)
        try:
            await send_text(
                session,
                owner_chat_id,
                "⚠️ APK/dastur fayli yoki havola aniqlandi, lekin Telegram xabarni o‘chirishga ruxsat bermadi. "
                "Telegram Business → Chatbots → Qalqon AI bo‘limida "
                "<b>barcha xabarlarni o‘chirish</b> huquqini yoqing.",
            )
        except TelegramAPIError as notify_exc:
            if isinstance(notify_exc, TelegramTemporaryError):
                raise
            log.warning("O‘chirish huquqi haqida egaga xabar yuborilmadi: %s", notify_exc)
        return False

    sender = message.get("from") or {}
    sender_name = " ".join(part for part in (sender.get("first_name"), sender.get("last_name")) if part)
    username = str(sender.get("username") or "").strip()
    sender_label = f"@{html.escape(username)}" if username else html.escape(sender_name or "Noma’lum foydalanuvchi")
    try:
        await send_text(
            session,
            owner_chat_id,
            "🗑 <b>Xabar o‘chirildi.</b>\n\n"
            f"Yuboruvchi: {sender_label}\nAniqlangan: {html.escape(reason)}\n\n"
            "APK yoki havolani bot ochmadi va faylni yuklab olmadi.",
        )
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("O‘chirilgan xabar haqida egaga xabar yuborilmadi: %s", exc)
    log.info("Xavfli Business xabari o‘chirildi (%s)", reason)
    return True


def observe_user_ids(update: dict[str, Any]) -> None:
    """Feed every user id this update shows into the account-age frontier."""
    if STRANGER is None:
        return
    for field in ("message", "edited_message", "callback_query", "business_message", "chat_join_request"):
        sender = (update.get(field) or {}).get("from") or {}
        if isinstance(sender.get("id"), int) and not sender.get("is_bot"):
            STRANGER.observe(sender["id"])
    member = ((update.get("chat_member") or {}).get("new_chat_member") or {}).get("user") or {}
    if isinstance(member.get("id"), int) and not member.get("is_bot"):
        STRANGER.observe(member["id"])


def stranger_alert_text(sender: dict[str, Any], reasons: list[tuple[str, str]], lang: str) -> str:
    name = html.escape(stranger.display_name(sender) or "—")
    if sender.get("username"):
        name += " · @" + html.escape(str(sender["username"])[:64])
    lines = [i18n.t("stranger_title", lang), name, "", i18n.t("stranger_signs", lang)]
    for kind, value in reasons:
        text = i18n.t("stranger_" + kind, lang)
        lines.append("• " + text.format(days=html.escape(value), other=html.escape(value[:64]), old=html.escape(value[:64])))
    lines += ["", i18n.t("stranger_advice", lang)]
    return "\n".join(lines)


async def warn_about_stranger(
    session: aiohttp.ClientSession, store: Store, owner_chat_id: int, owner_user_id: int,
    connection_id: str, message: dict[str, Any],
) -> None:
    if STRANGER is None or not STRANGER.enabled(owner_user_id):
        return
    sender = message.get("from") or {}
    reasons = STRANGER.check(owner_user_id, sender)
    if not reasons:
        return
    lang = user_lang(owner_chat_id)
    await api(session, "sendMessage", {
        "chat_id": owner_chat_id, "parse_mode": "HTML", "disable_web_page_preview": True,
        "text": stranger_alert_text(sender, reasons, lang),
        "reply_markup": {"inline_keyboard": [[{"text": i18n.t("stranger_off_btn", lang), "callback_data": "stranger:off"}]]},
    })
    store.record_security_event(
        owner_user_id, connection_id, int(message["chat"]["id"]), security_chat_label(message),
        "Shubhali akkaunt", "alerted", 50,
    )


async def process_update(session: aiohttp.ClientSession, store: Store, update: dict[str, Any]) -> None:
    observe_user_ids(update)
    for field in ("message", "callback_query"):
        sender = (update.get(field) or {}).get("from") or {}
        if isinstance(sender.get("id"), int):
            LANGUAGES.hint(sender["id"], sender.get("language_code"))
    private = update.get("message")
    if isinstance(private, dict) and (private.get("chat") or {}).get("type") == "private":
        label = str(private.get("text") or "").strip()
        if label in i18n.RU_TO_UZ:  # Russian menu buttons route like their Uzbek originals
            update = {**update, "message": {**private, "text": i18n.RU_TO_UZ[label]}}
    membership = update.get("my_chat_member") or {}
    group = membership.get("chat") or {}
    if GROUP_RULES is not None and group.get("type") in {"group", "supergroup"} and isinstance(group.get("id"), int):
        if (membership.get("new_chat_member") or {}).get("status") in {"left", "kicked"}:
            GROUP_RULES.forget_group(group["id"])
        else:
            GROUP_RULES.remember_group(group["id"], str(group.get("title") or ""))
    if "chat_member" in update:
        await check_member_impersonation(session, update["chat_member"])
        return
    backend = DELETED_HISTORY if isinstance(DELETED_HISTORY, PostgresMessageHistory) else None

    async def recovery_api(method: str, payload: dict[str, Any]) -> Any:
        if method == "__pdf__":
            await send_secret_document(session, payload["chat_id"], payload["filename"],
                                       payload["title"], payload["secret"], payload["info"])
            return {}
        return await api(session, method, payload)

    if await channel_recovery.handle(update, recovery_api, backend._execute if backend else None):
        return
    if "deleted_business_messages" in update:
        await handle_business_deletions(session, store, update["deleted_business_messages"])
        return
    message = update.get("message") or update.get("edited_message")
    if message:
        chat_type = (message.get("chat") or {}).get("type")
        if chat_type in {"group", "supergroup"}:
            await moderate_group_message(session, message)
            return
        if chat_type == "private" and message.get("users_shared"):
            if await handle_shared_trusted_contact(session, message):
                return
        if chat_type == "private" and await accept_video_guide(session, store, message):
            return
        text = str(message.get("text") or "")
        if chat_type == "private" and text.startswith("✖️ ") and text[2:].strip() in {"Bekor qilish", "Отмена"}:
            await api(session, "sendMessage", {"chat_id": int(message["chat"]["id"]), "text": "✖️", "reply_markup": {"remove_keyboard": True}})
            await api(session, "sendMessage", menu_payload(int(message["chat"]["id"])))
            return
        sender = message.get("from") or {}
        if chat_type == "private" and sender.get("id"):
            DELETED_HISTORY.record_bot_user(int(sender["id"]), started=text.split(maxsplit=1)[0].split("@", 1)[0] == "/start")
        command = text.split(maxsplit=1)[0].split("@", 1)[0].lower() if text else ""
        menu_commands = {
            "/scan": BUTTON_SCAN, "/history": BUTTON_HISTORY,
            "/security": BUTTON_SECURITY_CENTER, "/autodelete": BUTTON_DELETE_MODE,
            "/warning": BUTTON_OUTGOING_WARNING, "/guide": BUTTON_HELP,
        }
        if command == "/menu":
            await api(session, "sendMessage", menu_payload(int(message["chat"]["id"])))
        elif command in menu_commands:
            await handle_keyboard_button(session, store, dict(message, text=menu_commands[command]))
        elif text.startswith("/"):
            await handle_command(session, message)
        else:
            handled = await handle_keyboard_button(session, store, message)
            if not handled:
                await handle_manual_scan(session, message)
        return

    if "business_connection" in update:
        connection_id = update["business_connection"]["id"]
        info = await api(session, "getBusinessConnection", {"business_connection_id": connection_id})
        if not isinstance(info, dict) or info.get("id") != connection_id:
            raise TelegramAPIError("Business ulanishini tasdiqlab bo‘lmadi")
        store.save_connection(info)
        business_user_id = int((info.get("user") or {}).get("id", 0))
        if business_user_id:
            DELETED_HISTORY.record_bot_user(business_user_id, business=bool(info.get("is_enabled")))
        if not info.get("is_enabled"):
            DELETED_HISTORY.clear(int((info.get("user") or {}).get("id", 0)))
            if business_user_id:
                owner_name = " ".join(p for p in ((info.get("user") or {}).get("first_name"), (info.get("user") or {}).get("last_name")) if p)
                await notify_guardians(session, business_user_id, owner_name, "disconnected")
        log.info("Business ulanish holati yangilandi")
        return

    if "callback_query" in update:
        query = update["callback_query"]
        data = query.get("data", "")
        if data == "guide:watch":
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
            await send_video_guide(session, store, int(query["from"]["id"]))
            return
        if data in {i18n.PICK_UZ, i18n.PICK_RU}:
            owner = int(query["from"]["id"])
            chosen = data.split(":", 1)[1]
            LANGUAGES.set(owner, chosen)
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"], "text": i18n.t("language_set", chosen)[:190]})
            await api(session, "sendMessage", {**menu_payload(owner), "text": i18n.t("language_set", chosen)})
            return
        if data in {weekly_report.OFF, weekly_report.ON}:
            owner = int(query["from"]["id"])
            enabled = data == weekly_report.ON
            if isinstance(DELETED_HISTORY, PostgresMessageHistory):
                weekly_report.set_enabled(DELETED_HISTORY, owner, enabled)
                notice = "Haftalik hisobot yoqildi." if enabled else "Haftalik hisobot o‘chirildi."
            else:
                notice = "Hisobot sozlamasi hozircha mavjud emas."
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"], "text": notice})
            message = query.get("message") or {}
            if message.get("message_id"):
                button = ({"text": "🔕 Haftalik hisobotni o‘chirish", "callback_data": weekly_report.OFF} if enabled
                          else {"text": "🔔 Haftalik hisobotni yoqish", "callback_data": weekly_report.ON})
                await api(session, "editMessageReplyMarkup", {"chat_id": owner, "message_id": message["message_id"],
                                                              "reply_markup": {"inline_keyboard": [[button]]}})
            return
        if data.startswith("tl:") and TRUSTED_LINKS is not None:
            owner = int(query["from"]["id"])
            lang = user_lang(owner)
            try:
                domain = TRUSTED_LINKS.add(owner, data[3:])
                notice = i18n.t("tl_added", lang).format(domain=domain)
            except trusted_links.InvalidDomain as exc:
                notice = i18n.t("tl_err_" + exc.code, lang)
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"], "text": notice[:190]})
            return
        if data == "stranger:off" and STRANGER is not None:
            owner = int(query["from"]["id"])
            STRANGER.set_enabled(owner, False)
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
            await api(session, "sendMessage", {"chat_id": owner, "text": i18n.t("stranger_off_done", user_lang(owner))})
            return
        if data == "menu:open":
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
            await api(session, "sendMessage", menu_payload(int(query["from"]["id"])))
            return
        if data.startswith(("trust:accept:", "trust:decline:")) and SAFETY is not None:
            contact = int(query["from"]["id"])
            try:
                owner = int(data.rsplit(":", 1)[1])
            except ValueError:
                owner = 0
            accept = data.startswith("trust:accept:")
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
            if accept and SAFETY.activate_trusted(owner, contact):
                await send_text(session, contact, "✅ Siz ishonchli kontakt bo‘ldingiz. Akkauntga xavf tahdidi bo‘lsa, sizga xabar beramiz.")
                try:
                    await api(session, "sendMessage", {"chat_id": owner, "text": "✅ Ishonchli kontakt tasdiqladi. Endi akkauntingizga xavf bo‘lsa, unga xabar boradi."})
                except TelegramAPIError as exc:
                    if isinstance(exc, TelegramTemporaryError):
                        raise
            else:
                entry = SAFETY.trusted(owner)
                if entry and entry["contact"] == contact and entry["status"] != safety.TRUST_ACTIVE:
                    SAFETY.clear_trusted(owner)
                    try:
                        await api(session, "sendMessage", {"chat_id": owner, "text": "Ishonchli kontakt taklifni rad etdi. Boshqa kontakt tanlashingiz mumkin."})
                    except TelegramAPIError as exc:
                        if isinstance(exc, TelegramTemporaryError):
                            raise
                await send_text(session, contact, "Bekor qilindi.")
            return
        if data.startswith("apk:scan:"):
            await handle_apk_callback(session, query)
            return
        if data.startswith("center:"):
            await handle_security_center_callback(session, store, query)
            return
        if data.startswith("history:"):
            await handle_history_callback(session, store, query)
            return
        if data.startswith(("photo_test:", "unknown_sender:", "trust_sender:")):
            await api(session, "answerCallbackQuery", {
                "callback_query_id": query["id"], "text": "Bu bo‘lim olib tashlangan.",
            })
            await send_text(session, int(query["from"]["id"]), "🛡 Menyu yangilandi. Kerakli bo‘limni pastdan tanlang.")
            return
        toggle_setting = None
        if data in {"delete_mode:on", "delete_mode:off"}:
            toggle_setting = "delete_mode"
        elif data in {"outgoing_warning:on", "outgoing_warning:off"}:
            toggle_setting = "outgoing_warning"
        if toggle_setting:
            callback_message = query.get("message") or {}
            callback_chat = callback_message.get("chat") or {}
            callback_user_id = int((query.get("from") or {}).get("id", 0))
            callback_chat_id = int(callback_chat.get("id", 0))
            if (
                callback_chat.get("type") != "private"
                or callback_user_id != callback_chat_id
            ):
                await api(session, "answerCallbackQuery", {
                    "callback_query_id": query["id"],
                    "text": "Sozlama faqat shaxsiy bot chatida o‘zgartiriladi.",
                    "show_alert": True,
                })
                return
            enabled = data == "delete_mode:on"
            if toggle_setting == "outgoing_warning":
                enabled = data == "outgoing_warning:on"
                store.set_outgoing_warning(callback_user_id, enabled)
                text, keyboard = outgoing_warning_content(store, callback_user_id)
            else:
                if enabled:
                    allowed, permission_text = await check_delete_permission(session, store, callback_user_id)
                    if not allowed:
                        await api(session, "answerCallbackQuery", {
                            "callback_query_id": query["id"],
                            "text": "O‘chirish ruxsati yo‘q yoki ulanish tekshirilmadi. Bot yuborgan ko‘rsatmani o‘qing.",
                            "show_alert": True,
                        })
                        await send_text(session, callback_chat_id, permission_text)
                        return
                store.set_auto_delete(callback_user_id, enabled)
                text, keyboard = delete_mode_content(store, callback_user_id)
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
            try:
                await api(session, "editMessageText", {
                    "chat_id": callback_chat_id,
                    "message_id": callback_message.get("message_id"),
                    "text": text,
                    "parse_mode": "HTML",
                    "reply_markup": keyboard,
                    "disable_web_page_preview": True,
                })
            except TelegramAPIError as exc:
                if isinstance(exc, TelegramTemporaryError):
                    raise
                log.warning("Himoya sozlamasi xabarini yangilay olmadim: %s", exc)
            await send_text(
                session, callback_chat_id,
                "✅ Sozlama yoqildi." if enabled else "⏸ Sozlama o‘chirildi.",
            )
            return
        await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
        if data.startswith("why:"):
            explanation = (
                "APK belgisi fayl Android ilovasi ekanini bildiradi, uning ichida zararli kod borligini bot tasdiqlamagan. "
                "Havola eslatmasi xabarda link borligini bildiradi. Bot linkni ochmaydi; qisqartirilgan, IP yoki soxta domenga o‘xshash belgilar bo‘lsa alohida ko‘rsatadi."
            )
            await api(session, "sendMessage", {"chat_id": query["message"]["chat"]["id"], "text": explanation})
        elif data == "tips":
            await api(session, "sendMessage", {
                "chat_id": query["message"]["chat"]["id"],
                "text": "Telegram login kodini hech kimga bermang. Noma’lum APK’ni o‘rnatmang. Havolani tekshirish uchun uni brauzerda ochmang — avval domen nomini sinchiklab ko‘ring.",
            })
        return

    message = update.get("business_message") or update.get("edited_business_message")
    if not message:
        return
    connection_id = message.get("business_connection_id")
    if not connection_id:
        return
    connection = store.connection(str(connection_id))
    if connection is None:
        try:
            info = await api(session, "getBusinessConnection", {"business_connection_id": connection_id})
            store.save_connection(info)
            connection = store.connection(str(connection_id))
        except TelegramAPIError as exc:
            if isinstance(exc, TelegramTemporaryError):
                raise
            log.warning("Business ulanish ma'lumotini olish imkoni bo‘lmadi: %s", exc)
            return
    if connection is None:
        return
    owner_chat_id, owner_user_id = connection
    if not await business_subscription_allowed(session, owner_user_id, owner_chat_id):
        return

    # Business updates include incoming and outgoing messages. Warn the recipient
    # under risky messages sent from the owner's account; alert the owner about
    # risky incoming messages. Ignore messages generated by this bot to avoid loops.
    if (message.get("chat") or {}).get("type") != "private":
        return
    sender_id = (message.get("from") or {}).get("id")
    if message.get("sender_business_bot"):
        return

    if sender_id and sender_id != owner_user_id and store.history_enabled(owner_user_id):
        DELETED_HISTORY.remember(owner_user_id, str(connection_id), message)
    if sender_id and sender_id != owner_user_id and "business_message" in update:
        await warn_about_stranger(session, store, owner_chat_id, owner_user_id, str(connection_id), message)

    result = analyze(message, TRUSTED_LINKS.predicate(owner_user_id) if TRUSTED_LINKS is not None else None)
    if not result:
        return
    if sender_id == owner_user_id:
        warning_reason = business_outgoing_warning_reason(message, result)
        if store.outgoing_warning_enabled(owner_user_id) and warning_reason:
            await warn_recipient_about_suspicious_outgoing(
                session, owner_chat_id, message, str(connection_id), result
            )
            store.record_security_event(
                owner_user_id, str(connection_id), int(message["chat"]["id"]),
                security_chat_label(message), security_event_category(message, result),
                "outgoing_warning", int(result.get("score", 0)),
            )
            sender = message.get("from") or {}
            owner_name = " ".join(p for p in (sender.get("first_name"), sender.get("last_name")) if p)
            await notify_guardians(session, owner_user_id, owner_name, "outgoing")
        return

    if store.auto_delete_enabled(owner_user_id):
        reason = business_deletion_reason(message, result)
        if reason and await delete_incoming_business_message(
            session, owner_chat_id, str(connection_id), message, reason,
        ):
            if store.history_enabled(owner_user_id):
                DELETED_HISTORY.mark_deleted(owner_user_id, str(connection_id), message["chat"]["id"], [message["message_id"]], automatic=True)
            store.record_security_event(
                owner_user_id, str(connection_id), int(message["chat"]["id"]),
                security_chat_label(message), security_event_category(message, result),
                "auto_deleted", int(result.get("score", 0)),
            )
            return

    await api(session, "sendMessage", {
        "chat_id": owner_chat_id,
        "text": alert_message(result, user_lang(owner_chat_id)),
        "parse_mode": "HTML",
        "reply_markup": alert_keyboard(result, user_lang(owner_chat_id)),
        "disable_web_page_preview": True,
    })
    store.record_security_event(
        owner_user_id, str(connection_id), int(message["chat"]["id"]),
        security_chat_label(message), security_event_category(message, result),
        "alerted", int(result.get("score", 0)),
    )
    log.info("Xavfsizlik ogohlantirishi yuborildi (%s)", result["level"])


def validate_update(update: Any) -> None:
    """Validate the consumed Telegram fields before any API call or state mutation."""
    def integer(value: Any, positive: bool = False) -> bool:
        return type(value) is int and abs(value) < 2**63 and (value > 0 if positive else value != 0)

    def obj(value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError("Invalid object")
        return value

    def string(value: Any, limit: int) -> None:
        if not isinstance(value, str) or len(value) > limit:
            raise ValueError("Invalid string")

    def user(value: Any) -> None:
        value = obj(value)
        if not integer(value.get("id"), True):
            raise ValueError("Invalid user")
        for name in ("first_name", "last_name", "username"):
            if name in value:
                string(value[name], 1024)

    update = obj(update)
    if type(update.get("update_id")) is not int or not 0 <= update["update_id"] < 2**63:
        raise ValueError("Invalid update id")
    # Bound nested structures even for optional fields we do not consume.
    pending = [(update, 0)]
    nodes = 0
    while pending:
        value, depth = pending.pop()
        nodes += 1
        if nodes > 20000 or depth > 24:
            raise ValueError("Update too complex")
        if isinstance(value, dict):
            pending.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            if len(value) > 1024:
                raise ValueError("List too large")
            pending.extend((child, depth + 1) for child in value)
    kinds = [key for key in ALLOWED_UPDATES if key in update]
    if len(kinds) > 1:
        raise ValueError("Multiple update kinds")
    if not kinds:
        return  # Acknowledge unused Telegram update kinds without acting on them.
    kind = kinds[0]
    value = obj(update[kind])
    if kind in {"chat_join_request", "my_chat_member"}:
        user(value.get("from"))
        chat = obj(value.get("chat"))
        if not integer(chat.get("id")) or chat.get("type") not in {"channel", "supergroup", "group"}:
            raise ValueError("Invalid membership chat")
        return
    if kind == "business_connection":
        string(value.get("id"), 256)
        return  # Routing and ownership are fetched from Telegram, not this payload.
    if kind == "deleted_business_messages":
        string(value.get("business_connection_id"), 256)
        chat = obj(value.get("chat"))
        if not integer(chat.get("id")) or chat.get("type") != "private":
            raise ValueError("Invalid deleted chat")
        ids = value.get("message_ids")
        if not isinstance(ids, list) or any(not integer(item, True) for item in ids):
            raise ValueError("Invalid deleted message ids")
        return
    if kind == "callback_query":
        string(value.get("id"), 256)
        user(value.get("from"))
        if "data" in value:
            string(value["data"], 64)
        if "message" not in value:
            return
        value = obj(value["message"])
    chat = obj(value.get("chat"))
    if not integer(chat.get("id")) or chat.get("type") not in {"private", "group", "supergroup", "channel"}:
        raise ValueError("Invalid chat")
    if not integer(value.get("message_id"), True):
        raise ValueError("Invalid message")
    if "from" in value:
        user(value["from"])
    if kind in {"business_message", "edited_business_message"}:
        string(value.get("business_connection_id"), 256)
        user(value.get("from"))
    for key in ("text", "caption"):
        if key in value:
            string(value[key], 65536)
    for key in ("entities", "caption_entities"):
        if key not in value:
            continue
        if not isinstance(value[key], list):
            raise ValueError("Invalid entities")
        for entity in value[key]:
            entity = obj(entity)
            string(entity.get("type"), 64)
            for field in ("offset", "length"):
                if type(entity.get(field)) is not int or not 0 <= entity[field] <= 131072:
                    raise ValueError("Invalid entity span")
            if "url" in entity:
                string(entity["url"], 8192)
    for key in ("document", "contact", "sender_chat", "sender_business_bot"):
        if key in value:
            obj(value[key])
    if "photo" in value:
        if not isinstance(value["photo"], list):
            raise ValueError("Invalid photos")
        for photo in value["photo"]:
            photo = obj(photo)
            if "file_id" in photo:
                string(photo["file_id"], 1024)
    for key, fields in (("document", ("file_name", "mime_type")), ("contact", ("phone_number",))):
        for field in fields:
            if field in value.get(key, {}):
                string(value[key][field], 1024)


async def process_authenticated_update(
    session: aiohttp.ClientSession, store: Store, update: dict[str, Any],
) -> None:
    validate_update(update)
    update_id = update["update_id"]
    if store.update_processed(update_id):
        return
    message = update.get("message") or update.get("edited_message")
    if message and message["chat"]["type"] == "private":
        actor = (message.get("from") or {}).get("id")
        if actor != message["chat"]["id"]:
            store.mark_update_processed(update_id)
            return
        if not PRIVATE_LIMITER.allow(("private", actor)):
            store.mark_update_processed(update_id)
            return
    query = update.get("callback_query")
    if query:
        actor = query["from"]["id"]
        callback_chat = (query.get("message") or {}).get("chat") or {}
        if callback_chat.get("type") != "private" or callback_chat.get("id") != actor:
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"]})
            store.mark_update_processed(update_id)
            return
        if not PRIVATE_LIMITER.allow(("callback", actor)):
            store.mark_update_processed(update_id)
            return
    private_owner = int(message["chat"]["id"]) if message and message["chat"]["type"] == "private" else None
    if query:
        private_owner = int(query["from"]["id"])
    privacy_action = query and query.get("data") in {"history:off", "history:clear"}
    if private_owner and not privacy_action:
        recheck = query and query.get("data") == "subscription:check"
        if recheck:
            await api(session, "answerCallbackQuery", {"callback_query_id": query["id"], "text": "Obuna tekshirilmoqda…"})
        state = await subscription_state(session, private_owner, force=True)
        if state != "member":
            if query and not recheck:
                await api(session, "answerCallbackQuery", {"callback_query_id": query["id"], "text": "Avval kanal obunasini tasdiqlang."})
            await send_subscription_prompt(session, private_owner, state)
            store.mark_update_processed(update_id)
            return
        if recheck:
            await handle_start(session, private_owner)
            store.mark_update_processed(update_id)
            return
    await process_update(session, store, update)
    store.mark_update_processed(update_id)


async def run_polling(session: aiohttp.ClientSession, store: Store) -> None:
    # Local development mode. Render free uses webhooks below.
    await api(session, "deleteWebhook", {"drop_pending_updates": False})
    offset = store.offset()
    while True:
        try:
            DELETED_HISTORY.prune()
            payload: dict[str, Any] = {"timeout": POLL_TIMEOUT, "allowed_updates": ALLOWED_UPDATES}
            if offset is not None:
                payload["offset"] = offset
            updates = await api(session, "getUpdates", payload)
            for update in updates:
                try:
                    await process_authenticated_update(session, store, update)
                except TelegramTemporaryError:
                    raise
                except (TelegramAPIError, KeyError, TypeError, ValueError) as exc:
                    log.warning("Yangilanishni qayta ishlashda xato: %s", exc)
                offset = int(update["update_id"]) + 1
                store.set_offset(offset)
        except asyncio.CancelledError:
            raise
        except (aiohttp.ClientError, asyncio.TimeoutError, TelegramAPIError) as exc:
            log.warning("Telegram bilan aloqa uzildi; qayta uriniladi: %s", exc)
            await asyncio.sleep(3)


def update_lock_key(update: dict[str, Any]) -> str:
    """Serialization key for an update: its business connection, chat or sender."""
    for field in ALLOWED_UPDATES:
        item = update.get(field)
        if not isinstance(item, dict):
            continue
        if field == "business_connection" and item.get("id"):
            return f"b:{item['id']}"
        if item.get("business_connection_id"):
            return f"b:{item['business_connection_id']}"
        chat = item.get("chat") or (item.get("message") or {}).get("chat") or {}
        if isinstance(chat, dict) and isinstance(chat.get("id"), int):
            return f"c:{chat['id']}"
        sender = item.get("from") or item.get("user") or {}
        if isinstance(sender, dict) and isinstance(sender.get("id"), int):
            return f"c:{sender['id']}"
    return "global"


TASHKENT_OFFSET = 5 * 3600
EVENT_CATEGORY_KEYS = {"APK": "apk", "Havola": "link", "Shubhali matn": "text", "Shubhali akkaunt": "stranger"}
SCAN_LEVEL_KEYS = {"YUQORI XAVF": "high", "SHUBHALI": "mid", "HAVOLA ESLATMASI": "link"}


async def telegram_image(session: aiohttp.ClientSession, file_id: str, limit: int = 5 * 1024 * 1024) -> tuple[bytes, str]:
    """Download a small photo/sticker preview and return it only if it really is an image."""
    meta = await api(session, "getFile", {"file_id": file_id})
    path = str(meta.get("file_path") or "")
    if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", path) or int(meta.get("file_size") or 0) > limit:
        raise web.HTTPNotFound()
    try:
        async with session.get(f"https://api.telegram.org/file/bot{BOT_TOKEN}/{path}", allow_redirects=False,
                               timeout=aiohttp.ClientTimeout(total=15)) as response:
            if response.status != 200:
                raise web.HTTPNotFound()
            data = bytearray()
            async for chunk in response.content.iter_chunked(65536):
                data.extend(chunk)
                if len(data) > limit:
                    raise web.HTTPNotFound()
    except (aiohttp.ClientError, asyncio.TimeoutError):
        raise TelegramTemporaryError("media download failed") from None
    if data.startswith(b"\xff\xd8\xff"):
        return bytes(data), "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return bytes(data), "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return bytes(data), "image/webp"
    raise web.HTTPNotFound()


class MiniAppBackend:
    """Owner-scoped operations behind the Mini App API (see webapp.py)."""

    def __init__(self, session: aiohttp.ClientSession, store: Store) -> None:
        self.session, self.store = session, store
        self.channel_url = REQUIRED_CHANNEL_URL
        self.media_slots = asyncio.Semaphore(4)
        self.admin_slots = asyncio.Semaphore(5)
        self.connections: dict[int, tuple[float, dict[str, Any]]] = {}
        self.avatars: dict[int, tuple[float, tuple[bytes, str] | None]] = {}

    # language -------------------------------------------------------------
    def hint_language(self, owner: int, code: Any) -> None:
        LANGUAGES.hint(owner, code)

    def language(self, owner: int) -> str:
        return user_lang(owner)

    def set_language(self, owner: int, lang: str) -> None:
        LANGUAGES.set(owner, lang)

    async def subscription(self, owner: int) -> str:
        return await subscription_state(self.session, owner)

    # state ----------------------------------------------------------------
    def _durable(self) -> Any:
        return DELETED_HISTORY if isinstance(DELETED_HISTORY, PostgresMessageHistory) else None

    async def connection(self, owner: int) -> dict[str, Any]:
        cached = self.connections.get(owner)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        connection_id = self.store.active_connection_id(owner)
        result: dict[str, Any] = {"connected": False, "rights": {"delete": False, "reply": False}, "checked": True}
        if connection_id:
            try:
                info = await api(self.session, "getBusinessConnection", {"business_connection_id": connection_id})
                self.store.save_connection(info)
                rights = info.get("rights") or {}
                result = {"connected": bool(info.get("is_enabled")), "checked": True, "rights": {
                    "delete": bool(rights.get("can_delete_all_messages")),
                    "reply": bool(rights.get("can_reply", info.get("can_reply"))),
                }}
            except TelegramAPIError as exc:
                if isinstance(exc, TelegramTemporaryError):
                    raise
                result = {"connected": True, "checked": False, "rights": {"delete": False, "reply": False}}
        if len(self.connections) > 5000:
            self.connections.clear()
        self.connections[owner] = (time.monotonic() + 30, result)
        return result

    def _events(self, owner: int, days: int) -> list[tuple[Any, ...]] | None:
        try:
            return list(self.store.security_events(owner, time.time() - days * 86400))
        except TelegramTemporaryError:
            return None

    def _sources(self) -> dict[str, Any]:
        fresh = bool(THREAT_INTEL.hosts) and time.time() - THREAT_INTEL.updated_at <= 7 * 86400
        return {"phishing": {"ready": fresh, "domains": len(THREAT_INTEL.hosts) if fresh else 0,
                             "stale": fresh and time.time() - THREAT_INTEL.updated_at > 86400},
                "virustotal": bool(HASH_REPUTATION.api_key)}

    async def state(self, owner: int) -> dict[str, Any]:
        connection = await self.connection(owner)
        durable = self._durable()
        weekly = None
        if durable is not None:
            try:
                weekly = weekly_report.is_enabled(durable, owner)
            except TelegramTemporaryError:
                weekly = None
        events = self._events(owner, 7)
        stats = None
        recent: list[dict[str, Any]] = []
        if events is not None:
            actions = Counter(str(row[3]) for row in events)
            stats = {"total": len(events), "deleted": actions["auto_deleted"], "alerted": actions["alerted"],
                     "outgoing": actions["outgoing_warning"]}
            recent = [{"label": str(row[1])[:96], "category": EVENT_CATEGORY_KEYS.get(str(row[2]), "text"),
                       "action": str(row[3]), "at": int(float(row[5]))} for row in events[:5]]
        return {
            "connected": connection["connected"], "rights": connection["rights"], "rights_checked": connection["checked"],
            "settings": {"auto": self.store.auto_delete_enabled(owner), "warning": self.store.outgoing_warning_enabled(owner),
                         "history": self.store.history_enabled(owner), "weekly": weekly,
                         "stranger": STRANGER.enabled(owner) if STRANGER is not None else False},
            "history_durable": durable is not None, "stats": stats, "recent": recent, "sources": self._sources(),
            "bot_username": BOT_USERNAME,
        }

    async def set_setting(self, owner: int, key: str, enabled: bool) -> None:
        if key == "auto":
            self.store.set_auto_delete(owner, enabled)
        elif key == "warning":
            self.store.set_outgoing_warning(owner, enabled)
        elif key == "stranger":
            if STRANGER is None:
                raise webapp.NotConnected("database")
            STRANGER.set_enabled(owner, enabled)
        elif key == "history":
            if enabled and not self.store.active_connection_id(owner):
                raise webapp.NotConnected("business")
            self.store.set_history(owner, enabled)
            if not enabled:
                DELETED_HISTORY.clear(owner)
        elif key == "weekly":
            durable = self._durable()
            if durable is None:
                raise webapp.NotConnected("database")
            weekly_report.set_enabled(durable, owner, enabled)
        else:
            raise ValueError("setting")

    # history --------------------------------------------------------------
    async def history(self, owner: int) -> dict[str, Any]:
        if not self.store.history_enabled(owner):
            return {"enabled": False, "durable": self._durable() is not None, "chats": []}
        chats: dict[int, dict[str, Any]] = {}
        for item in DELETED_HISTORY.deleted(owner):
            media = item.get("media") or {}
            kind = media.get("kind")
            chat = chats.setdefault(int(item["chat_id"]), {"id": str(item["chat_id"]), "name": str(item["sender"])[:128],
                                                            "auto": False, "last": 0, "messages": []})
            text = str(item.get("text") or "")
            if kind and text == f"[{kind}]":
                text = ""
            chat["messages"].append({
                "text": text[:4096], "kind": kind, "emoji": media.get("emoji") if kind == "sticker" else None,
                "preview": item["token"] if kind in {"photo", "sticker"} else None,
                "sent": item.get("sent_at"), "deleted": item.get("deleted_at"), "automatic": bool(item.get("automatic")),
            })
            chat["auto"] = chat["auto"] or bool(item.get("automatic"))
            chat["last"] = max(chat["last"], int(item.get("deleted_at") or item.get("sent_at") or 0))
        ordered = sorted(chats.values(), key=lambda chat: chat["last"], reverse=True)
        for chat in ordered:
            chat["messages"].sort(key=lambda message: message["sent"] or message["deleted"] or 0)
        return {"enabled": True, "durable": self._durable() is not None, "chats": ordered}

    async def clear_history(self, owner: int) -> None:
        DELETED_HISTORY.clear(owner)

    async def media(self, owner: int, token: str) -> tuple[bytes, str]:
        if not self.store.history_enabled(owner):
            raise web.HTTPNotFound()
        item = DELETED_HISTORY.detail(owner, token)
        media = (item or {}).get("media") or {}
        if media.get("kind") not in {"photo", "sticker"}:
            raise web.HTTPNotFound()
        async with self.media_slots:
            try:
                return await telegram_image(self.session, media.get("preview") or media["file_id"])
            except TelegramAPIError as exc:
                if isinstance(exc, TelegramTemporaryError):
                    raise
                raise web.HTTPNotFound() from None

    async def avatar(self, owner: int, chat_id: int) -> tuple[bytes, str]:
        """Profile photo of a person in the owner's deleted-message history (private chats only)."""
        if not self.store.history_enabled(owner) or not any(
                int(item["chat_id"]) == chat_id for item in DELETED_HISTORY.deleted(owner)):
            raise web.HTTPNotFound()
        cached = self.avatars.get(chat_id)
        if cached and cached[0] > time.monotonic():
            if cached[1] is None:
                raise web.HTTPNotFound()
            return cached[1]
        image = None
        async with self.media_slots:
            try:
                photos = await api(self.session, "getUserProfilePhotos", {"user_id": chat_id, "limit": 1})
                sizes = ((photos or {}).get("photos") or [[]])[0]
                small = [size for size in sizes if size.get("file_id") and size.get("width", 0) <= 320]
                if small or sizes:
                    image = await telegram_image(self.session, (small or sizes)[-1]["file_id"], limit=512 * 1024)
            except web.HTTPNotFound:
                image = None
            except TelegramAPIError as exc:
                if isinstance(exc, TelegramTemporaryError):
                    raise
                image = None  # hidden by privacy settings, deleted account, or unknown user
        if len(self.avatars) > 1000:
            self.avatars.clear()
        self.avatars[chat_id] = (time.monotonic() + (3600 if image else 900), image)
        if image is None:
            raise web.HTTPNotFound()
        return image

    # report & scan --------------------------------------------------------
    async def report(self, owner: int, days: int) -> dict[str, Any]:
        events = self._events(owner, days)
        if events is None:
            raise TelegramTemporaryError("report storage unavailable")
        today = int((time.time() + TASHKENT_OFFSET) // 86400)
        counts = [0] * days
        for row in events:
            index = days - 1 - (today - int((float(row[5]) + TASHKENT_OFFSET) // 86400))
            if 0 <= index < days:
                counts[index] += 1
        actions = Counter(str(row[3]) for row in events)
        categories = Counter(EVENT_CATEGORY_KEYS.get(str(row[2]), "text") for row in events)
        chats: Counter[str] = Counter(str(row[1])[:96] for row in events)
        return {
            "days": days, "first_day": (today - days + 1) * 86400 - TASHKENT_OFFSET, "counts": counts,
            "total": len(events), "deleted": actions["auto_deleted"], "alerted": actions["alerted"],
            "outgoing": actions["outgoing_warning"],
            "categories": [{"key": key, "count": count} for key, count in categories.most_common()],
            "chats": [{"name": name, "count": count} for name, count in chats.most_common(5)],
            "sources": self._sources(),
        }

    async def scan(self, owner: int, text: str) -> dict[str, Any]:
        lang = user_lang(owner)
        result = analyze({"text": text, "from": {}})
        if not result:
            return {"level": "none", "score": 0, "hosts": [], "reasons": []}
        return {
            "level": SCAN_LEVEL_KEYS.get(result["level"], "mid"), "score": int(result["score"]),
            "hosts": [link["host"][:253] for link in result["links"][:3] if link.get("host")],
            "reasons": [i18n.reason(reason, lang)[:256] for reason in result["reasons"][:6]],
            "phishing_ready": self._sources()["phishing"]["ready"],
        }

    # channel / group recovery ----------------------------------------------
    def _recovery_db(self) -> Any:
        durable = self._durable()
        if durable is None:
            raise webapp.NotConnected("database")
        return durable._execute

    async def _recovery_call(self, owner: int, work: Any) -> dict[str, Any]:
        db = self._recovery_db()
        db(channel_recovery.SCHEMA)
        try:
            return await work(lambda method, payload: api(self.session, method, payload), db)
        except channel_recovery.RecoveryError as exc:
            raise webapp.UserError(i18n.recovery_text(str(exc), user_lang(owner))) from None
        except TelegramAPIError as exc:
            if isinstance(exc, TelegramTemporaryError):
                raise
            log.warning("Mini App recovery: Telegram refused (%s)", type(exc).__name__)
            raise webapp.UserError(i18n.recovery_text(
                "Telegram amalni bajarmadi. Bot kanal yoki guruhda admin ekanini va admin qo‘shish huquqini tekshiring.",
                user_lang(owner))) from None

    async def recovery_list(self, owner: int) -> dict[str, Any]:
        durable = self._durable()
        if durable is None:
            return {"available": False, "chats": []}
        durable._execute(channel_recovery.SCHEMA)
        return {"available": True, "chats": channel_recovery.list_chats(durable._execute, owner)}

    async def recovery_connect(self, owner: int, chat: str, mode: str) -> dict[str, Any]:
        async def work(call: Any, db: Any) -> dict[str, Any]:
            result = await channel_recovery.connect(call, db, owner, channel_recovery.parse_chat_ref(chat), mode)
            db([("DELETE FROM qalqon_recovery_dialog WHERE owner=%s", (owner,))])
            return {"chat": result["chat"], "title": result["title"], "code": result["code"]}
        return await self._recovery_call(owner, work)

    async def recovery_restore(self, owner: int, chat: int, code: str) -> dict[str, Any]:
        async def work(call: Any, db: Any) -> dict[str, Any]:
            return await channel_recovery.restore(call, db, owner, chat, code)
        return await self._recovery_call(owner, work)

    async def recovery_backup(self, owner: int, chat: int, create: bool) -> dict[str, Any]:
        async def work(call: Any, db: Any) -> dict[str, Any]:
            if create:
                return {"key": await channel_recovery.create_backup(call, db, owner, chat)}
            await channel_recovery.revoke_backup(call, db, owner, chat)
            return {"ok": True}
        return await self._recovery_call(owner, work)

    async def recovery_use_backup(self, owner: int, key: str) -> dict[str, Any]:
        async def work(call: Any, db: Any) -> dict[str, Any]:
            result = await channel_recovery.use_backup(call, db, owner, key)
            return {"status": result["status"], "invite": result.get("invite")}
        return await self._recovery_call(owner, work)

    async def recovery_picker(self, owner: int) -> dict[str, Any]:
        """Continue in the bot chat, where Telegram's native channel/group picker is available."""
        db = self._recovery_db()
        channel_recovery.start_chat_picker(db, owner)
        await api(self.session, "sendMessage", {"chat_id": owner, "text": channel_recovery.PICKER_TEXT,
                                                "reply_markup": channel_recovery.PICKER_KEYBOARD})
        return {"ok": True}

    async def recovery_pdf(self, owner: int, kind: str, title: str, secret: str) -> dict[str, Any]:
        """Send the just-shown recovery code or backup key to the owner's chat as a PDF."""
        if kind not in {"code", "key"} or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", secret):
            raise ValueError("pdf")
        lang = user_lang(owner)
        head = i18n.t("pdf_key_title" if kind == "key" else "pdf_code_title", lang)
        clean = re.sub(r"[^\w .’'-]", "", str(title))[:60]
        info = [i18n.t("pdf_for", lang) + " " + clean] if clean else []
        info += [i18n.t("pdf_warn_key" if kind == "key" else "pdf_warn_code", lang), i18n.t("pdf_save", lang)]
        try:
            await send_secret_document(self.session, owner, f"qalqon-{kind}.pdf", head, secret, info)
        except TelegramAPIError as exc:
            if isinstance(exc, TelegramTemporaryError):
                raise
            raise webapp.UserError(i18n.t("pdf_failed", lang)) from None
        return {"ok": True}

    # groups ---------------------------------------------------------------
    async def _is_admin(self, chat_id: int, owner: int, fresh: bool = False) -> bool | None:
        if GROUP_RULES is None:
            return False
        if not fresh:
            cached = GROUP_RULES.cached_admin(chat_id, owner)
            if cached is not None:
                return cached
        async with self.admin_slots:
            try:
                member = await api(self.session, "getChatMember", {"chat_id": chat_id, "user_id": owner})
            except TelegramAPIError as exc:
                if isinstance(exc, TelegramTemporaryError):
                    raise
                return None  # bot is no longer in that group, or it does not exist
        admin = isinstance(member, dict) and member.get("status") in {"creator", "administrator"}
        GROUP_RULES.remember_admin(chat_id, owner, admin)
        return admin

    async def groups(self, owner: int) -> list[dict[str, Any]]:
        if GROUP_RULES is None:
            return []
        known = GROUP_RULES.known_groups(100)
        checks = await asyncio.gather(*(self._is_admin(chat_id, owner) for chat_id, _ in known))
        result = []
        for (chat_id, title), admin in zip(known, checks):
            if admin:
                mode, domains = GROUP_RULES.get(chat_id)
                result.append({"chat_id": chat_id, "title": title, "mode": mode, "trusted": sorted(domains)[:50]})
        return result

    async def set_group_mode(self, owner: int, chat_id: int, mode: str) -> bool:
        if GROUP_RULES is None or not await self._is_admin(chat_id, owner, fresh=True):
            return False
        _, domains = GROUP_RULES.get(chat_id)
        GROUP_RULES.save(chat_id, mode, domains)
        return True

    # security checkup -----------------------------------------------------
    async def checkup(self, owner: int) -> dict[str, Any]:
        connection = await self.connection(owner)
        rights = connection["rights"]
        recovery = await self.recovery_list(owner)
        has_backup = any(c["enabled"] and c["backup"] for c in recovery["chats"])
        self_items = SAFETY.checkup(owner) if SAFETY else {k: False for k in safety.CHECKUP_SELF}
        items = [
            {"key": "connected", "kind": "auto", "done": connection["connected"]},
            {"key": "delete", "kind": "auto", "done": bool(rights.get("delete"))},
            {"key": "reply", "kind": "auto", "done": bool(rights.get("reply"))},
            {"key": "backup", "kind": "auto", "done": has_backup},
            {"key": "twofa", "kind": "self", "done": self_items["twofa"]},
            {"key": "email", "kind": "self", "done": self_items["email"]},
            {"key": "sessions", "kind": "self", "done": self_items["sessions"]},
        ]
        done = sum(1 for it in items if it["done"])
        return {"items": items, "score": round(done / len(items) * 100), "done": done, "total": len(items)}

    async def set_checkup(self, owner: int, item: str, done: bool) -> dict[str, Any]:
        if SAFETY is None or item not in safety.CHECKUP_SELF:
            raise ValueError("checkup")
        SAFETY.set_checkup(owner, item, done)
        return await self.checkup(owner)

    # trusted contact ------------------------------------------------------
    async def trusted(self, owner: int) -> dict[str, Any]:
        entry = SAFETY.trusted(owner) if SAFETY else None
        if not entry:
            return {"has": False}
        name = ""
        try:
            info = await api(self.session, "getChat", {"chat_id": entry["contact"]})
            name = " ".join(p for p in (info.get("first_name"), info.get("last_name")) if p) or ("@" + info["username"] if info.get("username") else "")
        except TelegramAPIError as exc:
            if isinstance(exc, TelegramTemporaryError):
                raise
        return {"has": True, "contact": entry["contact"], "status": entry["status"], "name": name or str(entry["contact"])}

    async def set_trusted(self, owner: int, contact: int) -> dict[str, Any]:
        if SAFETY is None:
            raise webapp.NotConnected("database")
        status = await offer_trusted(self.session, owner, contact)
        if status == "database":
            raise webapp.NotConnected("database")
        if status == "self":
            raise webapp.UserError(i18n.t("trust_self", user_lang(owner)))
        result = await self.trusted(owner)
        result["delivered"] = status == "sent"
        return result

    async def trusted_picker(self, owner: int) -> dict[str, Any]:
        """Open Telegram's native contact chooser in the bot chat (no manual ID needed)."""
        lang = user_lang(owner)
        await api(self.session, "sendMessage", {
            "chat_id": owner, "text": i18n.t("trust_pick_text", lang),
            "reply_markup": {"keyboard": [[{
                "text": "👥 " + i18n.t("trust_pick_button", lang),
                "request_users": {"request_id": TRUST_REQUEST_ID, "user_is_bot": False, "max_quantity": 1,
                                  "request_name": True, "request_username": True},
            }], ["✖️ " + i18n.t("cancel_kb", lang)]], "resize_keyboard": True, "one_time_keyboard": True},
        })
        return {"ok": True}

    async def clear_trusted(self, owner: int) -> dict[str, Any]:
        if SAFETY is not None:
            SAFETY.clear_trusted(owner)
        return {"has": False}

    async def links(self, owner: int) -> dict[str, Any]:
        if TRUSTED_LINKS is None:
            raise webapp.NotConnected("database")
        return {"domains": TRUSTED_LINKS.domains(owner), "suggested": list(trusted_links.SUGGESTED),
                "max": trusted_links.MAX_DOMAINS}

    async def links_action(self, owner: int, action: str, domain: Any) -> dict[str, Any]:
        if TRUSTED_LINKS is None:
            raise webapp.NotConnected("database")
        try:
            if action == "add":
                TRUSTED_LINKS.add(owner, domain)
            elif action == "remove":
                TRUSTED_LINKS.remove(owner, domain)
            else:
                raise ValueError("action")
        except trusted_links.InvalidDomain as exc:
            raise webapp.UserError(i18n.t("tl_err_" + exc.code, self.language(owner))) from None
        return await self.links(owner)


async def deliver_trust_confirmation(session: aiohttp.ClientSession, owner: int, contact: int) -> bool:
    """Send the accept/decline prompt to the contact. True if delivered, False if they have not started the bot."""
    lang = user_lang(owner)
    try:
        await api(session, "sendMessage", {
            "chat_id": contact, "text": i18n.t("trust_invite", lang), "parse_mode": "HTML",
            "reply_markup": {"inline_keyboard": [[
                {"text": "✅ " + i18n.t("trust_accept", lang), "callback_data": f"trust:accept:{owner}"},
                {"text": "✖️ " + i18n.t("trust_decline", lang), "callback_data": f"trust:decline:{owner}"},
            ]]},
        })
        return True
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        return False  # the contact has not started the bot yet


def trust_invite_link(owner: int) -> str:
    base = BOT_USERNAME or "Qalqonn_bot"
    return f"https://t.me/{base}?start=trust_{owner}"


async def send_trust_share_link(session: aiohttp.ClientSession, owner: int, contact_name: str = "") -> None:
    """Give the owner a forwardable link so an un-started contact can confirm."""
    lang = user_lang(owner)
    link = trust_invite_link(owner)
    text = i18n.t("trust_share", lang).format(name=html.escape(contact_name[:48]) if contact_name else "")
    share = "https://t.me/share/url?url=" + quote(link, safe="") + "&text=" + quote(i18n.t("trust_share_fwd", lang), safe="")
    await api(session, "sendMessage", {
        "chat_id": owner, "text": text + "\n\n" + link, "parse_mode": "HTML", "disable_web_page_preview": True,
        "reply_markup": {"inline_keyboard": [[{"text": "📨 " + i18n.t("trust_share_btn", lang), "url": share}]]},
    })


async def offer_trusted(session: aiohttp.ClientSession, owner: int, contact: int, contact_name: str = "") -> str:
    """Store a pending trusted contact and try to reach them. Returns sent | shared | self | database."""
    if SAFETY is None:
        return "database"
    if contact == owner or contact <= 0:
        return "self"
    SAFETY.set_trusted(owner, contact, safety.TRUST_PENDING)
    if await deliver_trust_confirmation(session, owner, contact):
        return "sent"
    await send_trust_share_link(session, owner, contact_name)
    return "shared"


async def handle_trust_start(session: aiohttp.ClientSession, starter: int, owner: int) -> bool:
    """A contact opened the t.me/bot?start=trust_<owner> link: deliver the confirmation to them."""
    if SAFETY is None or starter == owner:
        return False
    entry = SAFETY.trusted(owner)
    if not entry or entry["status"] != safety.TRUST_PENDING:
        await send_text(session, starter, i18n.t("trust_link_stale", user_lang(starter)))
        return True
    SAFETY.set_trusted(owner, starter, safety.TRUST_PENDING)
    await deliver_trust_confirmation(session, owner, starter)
    return True


async def handle_shared_trusted_contact(session: aiohttp.ClientSession, message: dict[str, Any]) -> bool:
    """A user picked a friend via the request_users keyboard; register them as trusted contact."""
    shared = message.get("users_shared") or {}
    if shared.get("request_id") != TRUST_REQUEST_ID:
        return False
    owner = int((message.get("from") or {}).get("id") or message["chat"]["id"])
    users = shared.get("users") or [{"user_id": uid} for uid in shared.get("user_ids", [])]
    picked = next((u for u in users if u.get("user_id")), None)
    contact = int(picked["user_id"]) if picked else 0
    name = " ".join(p for p in ((picked or {}).get("first_name"), (picked or {}).get("last_name")) if p) if picked else ""
    lang = user_lang(owner)
    status = await offer_trusted(session, owner, contact, name) if contact else "self"
    note = {"sent": i18n.t("trust_sent", lang), "self": i18n.t("trust_self", lang),
            "database": i18n.t("trust_self", lang), "shared": i18n.t("trust_shared_note", lang)}[status]
    await api(session, "sendMessage", {"chat_id": owner, "text": note, "reply_markup": {"remove_keyboard": True}})
    await api(session, "sendMessage", menu_payload(owner))
    return True



_DOCUMENT_TASKS: set[asyncio.Task] = set()


async def send_secret_document(session: aiohttp.ClientSession, chat_id: int, filename: str,
                               title: str, secret: str, info: list[str], ttl: int = 900) -> None:
    """Send the recovery code / backup key as a one-page PDF, then auto-delete the message."""
    pdf = secret_pdf.build_pdf(title, secret, info)
    form = aiohttp.FormData()
    form.add_field("chat_id", str(chat_id))
    form.add_field("caption", ("\U0001f512 " + title + "\n\n" + "\n".join(info))[:1000])
    form.add_field("document", pdf, filename=filename, content_type="application/pdf")
    try:
        async with session.post(f"{API_BASE}/sendDocument", data=form, allow_redirects=False) as response:
            data = json.loads(await response.read())
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
        raise TelegramTemporaryError(f"PDF yuborishda tarmoq xatosi ({type(exc).__name__})") from None
    if not data.get("ok"):
        raise TelegramAPIError(api_error_text(data))
    message_id = (data.get("result") or {}).get("message_id")
    if not message_id:
        return

    async def remove_later() -> None:
        await asyncio.sleep(ttl)
        try:
            await api(session, "deleteMessage", {"chat_id": chat_id, "message_id": message_id})
        except TelegramAPIError:
            log.warning("PDF maxfiy xabarini avtomatik o‘chirib bo‘lmadi")

    task = asyncio.create_task(remove_later())
    _DOCUMENT_TASKS.add(task)
    task.add_done_callback(_DOCUMENT_TASKS.discard)


def create_webhook_app(
    session: aiohttp.ClientSession, store: Store, secret: str,
) -> web.Application:
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", secret):
        raise ValueError("WEBHOOK_SECRET kamida 32 belgili tasodifiy maxfiy kalit bo‘lishi kerak")
    secret_bytes = secret.encode("ascii")
    # One lock per chat/connection: updates of the same user stay ordered,
    # but a slow update (APK scan, VirusTotal) no longer blocks everybody else.
    processing_locks: dict[str, list[Any]] = {}
    pending = 0

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError("Invalid JSON constant")

    async def health(_: web.Request) -> web.Response:
        return web.json_response({"ok": True})

    async def webhook(request: web.Request) -> web.Response:
        nonlocal pending
        headers = request.headers.getall("X-Telegram-Bot-Api-Secret-Token", [])
        supplied = headers[0] if len(headers) == 1 else ""
        if len(supplied) > 256 or not secrets.compare_digest(supplied.encode("utf-8"), secret_bytes):
            raise web.HTTPForbidden()
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType()
        if request.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise web.HTTPUnsupportedMediaType()
        if request.content_length is not None and request.content_length > MAX_WEBHOOK_BYTES:
            raise web.HTTPRequestEntityTooLarge(max_size=MAX_WEBHOOK_BYTES, actual_size=request.content_length)
        if pending >= MAX_PENDING_UPDATES:
            raise web.HTTPServiceUnavailable(headers={"Retry-After": "5"})
        pending += 1
        acquired = False
        try:
            try:
                raw = await asyncio.wait_for(request.read(), timeout=10)
                update = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
                validate_update(update)
            except (ValueError, TypeError, RecursionError, UnicodeError):
                raise web.HTTPBadRequest(text="Invalid update") from None
            lock_key = update_lock_key(update)
            entry = processing_locks.setdefault(lock_key, [asyncio.Lock(), 0])
            entry[1] += 1
            try:
                await asyncio.wait_for(entry[0].acquire(), timeout=55)
                acquired = True
                await process_authenticated_update(session, store, update)
            finally:
                if acquired:
                    entry[0].release()
                entry[1] -= 1
                if entry[1] == 0 and processing_locks.get(lock_key) is entry:
                    del processing_locks[lock_key]
        except asyncio.TimeoutError:
            raise web.HTTPServiceUnavailable(headers={"Retry-After": "5"}) from None
        except (TelegramTemporaryError, aiohttp.ClientError) as exc:
            # Rate limits, Telegram 5xx, network and database outages: let Telegram retry.
            log.warning("Webhook processing failed temporarily (%s): %s", type(exc).__name__, redact_secrets(str(exc))[:300])
            raise web.HTTPServiceUnavailable(text="Processing unavailable", headers={"Retry-After": "5"}) from None
        except (TelegramAPIError, KeyError, TypeError, ValueError) as exc:
            # Permanent failure (bot blocked, message already gone, malformed data).
            # Retrying the same update would stall this chat's queue forever, so acknowledge it.
            log.warning("Webhook update %s dropped after permanent error (%s): %s",
                        update.get("update_id"), type(exc).__name__, redact_secrets(str(exc))[:300])
            if isinstance(update.get("update_id"), int):
                store.mark_update_processed(update["update_id"])
        finally:
            pending -= 1
        return web.json_response({"ok": True})

    async def secure_response(request: web.Request, response: web.StreamResponse) -> None:
        response.headers.pop("Server", None)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        response.headers["Strict-Transport-Security"] = "max-age=31536000"

    app = web.Application(client_max_size=MAX_WEBHOOK_BYTES)
    app.on_response_prepare.append(secure_response)
    app.router.add_get("/", health)
    app.router.add_get("/healthz", health)
    app.router.add_post(WEBHOOK_PATH, webhook)
    webapp.register(app, MiniAppBackend(session, store), BOT_TOKEN, Path(__file__).with_name("webapp.html"))
    return app


async def run_webhook(session: aiohttp.ClientSession, store: Store) -> None:
    external_url = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
    secret = os.environ.get("WEBHOOK_SECRET", "").strip()
    parsed = urlsplit(external_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path:
        raise SystemExit("Webhook uchun RENDER_EXTERNAL_URL to‘g‘ri HTTPS manzil bo‘lishi kerak")
    app = create_webhook_app(session, store, secret)
    runner = web.AppRunner(
        app, access_log=None, auto_decompress=False, keepalive_timeout=15,
        max_line_size=8190, max_field_size=8190, max_headers=64,
    )
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", int(os.environ.get("PORT", "10000")))
    await site.start()
    await api(session, "setWebhook", {
        "url": f"{external_url}{WEBHOOK_PATH}",
        "secret_token": secret,
        "max_connections": 4,
        "allowed_updates": ALLOWED_UPDATES,
        "drop_pending_updates": False,
    })
    log.info("Webhook ishga tushdi: %s%s", external_url, WEBHOOK_PATH)
    global WEBAPP_URL
    WEBAPP_URL = external_url + webapp.PAGE_PATH
    MENU_LAUNCHER["inline_keyboard"].insert(0, [{"text": "🛡 Ilovani ochish · Открыть", "web_app": {"url": WEBAPP_URL}}])
    try:
        await api(session, "setChatMenuButton", {"menu_button": {"type": "web_app", "text": "Qalqon", "web_app": {"url": WEBAPP_URL}}})
        log.info("Mini App: %s", WEBAPP_URL)
    except TelegramAPIError as exc:
        if isinstance(exc, TelegramTemporaryError):
            raise
        log.warning("Mini App menyu tugmasini o‘rnatib bo‘lmadi: %s", exc)
    async def expire_history() -> None:
        while True:
            await asyncio.sleep(60)
            try:
                DELETED_HISTORY.prune()
            except TelegramTemporaryError:
                log.warning("Tarix bazasini tozalash vaqtincha kechiktirildi")
    expiry_task = asyncio.create_task(expire_history())
    try:
        await asyncio.Event().wait()
    finally:
        expiry_task.cancel()
        await asyncio.gather(expiry_task, return_exceptions=True)
        await runner.cleanup()


async def run() -> None:
    global DELETED_HISTORY, GROUP_RULES, LANGUAGES, SAFETY, STRANGER, TRUSTED_LINKS
    history_url = os.environ.get("HISTORY_DATABASE_URL", "").strip()
    if history_url:
        try:
            DELETED_HISTORY = PostgresMessageHistory(history_url)
            log.info("History storage: PostgreSQL connected; schema and cleanup verified; encryption %s", "on" if DELETED_HISTORY.cipher.enabled else "OFF")
        except TelegramTemporaryError:
            DELETED_HISTORY = TemporaryMessageHistory()
            log.error("History storage: PostgreSQL unavailable at startup; bot continues in RAM-only mode")
    else:
        log.warning("History storage: RAM only; HISTORY_DATABASE_URL is not configured")
    if not re.fullmatch(r"[0-9]{6,}:[A-Za-z0-9_-]{20,}", BOT_TOKEN):
        raise SystemExit("BOT_TOKEN topilmadi yoki formati noto‘g‘ri. Render maxfiy sozlamasini tekshiring.")
    store = Store(DB_PATH)
    durable = DELETED_HISTORY if isinstance(DELETED_HISTORY, PostgresMessageHistory) else None
    if durable is not None:
        try:
            store.attach_durable(durable)
        except TelegramTemporaryError:
            log.error("Business connections: PostgreSQL unavailable; local copy only until restart")
    try:
        LANGUAGES = i18n.Languages(store.db, durable)
    except TelegramTemporaryError:
        LANGUAGES = i18n.Languages(store.db)
        log.error("Languages: PostgreSQL unavailable; local copy only until restart")
    try:
        GROUP_RULES = group_rules.GroupRules(store.db, durable)
    except TelegramTemporaryError:
        GROUP_RULES = group_rules.GroupRules(store.db)
        log.error("Group rules: PostgreSQL unavailable; local copy only until restart")
    try:
        SAFETY = safety.Safety(store.db, durable)
    except TelegramTemporaryError:
        SAFETY = safety.Safety(store.db)
        log.error("Safety features: PostgreSQL unavailable; local copy only until restart")
    try:
        STRANGER = stranger.StrangerGuard(store.db, durable)
    except TelegramTemporaryError:
        STRANGER = stranger.StrangerGuard(store.db)
        log.error("Stranger warnings: PostgreSQL unavailable; local copy only until restart")
    try:
        TRUSTED_LINKS = trusted_links.TrustedLinks(store.db, durable)
    except TelegramTemporaryError:
        TRUSTED_LINKS = trusted_links.TrustedLinks(store.db)
        log.error("Trusted links: PostgreSQL unavailable; local copy only until restart")
    timeout = aiohttp.ClientTimeout(total=40, connect=15)
    connector = aiohttp.TCPConnector(limit=10, ttl_dns_cache=300)
    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
        me = await api(session, "getMe")
        log.info("Bot ishga tushdi: @%s", me.get("username", "unknown"))
        global BOT_USERNAME
        BOT_USERNAME = str(me.get("username") or "")
        log.info("APK scanners: VirusTotal hash lookup %s; ClamAV %s",
                 "configured" if os.environ.get("VIRUSTOTAL_API_KEY", "").strip() else "NOT configured",
                 "configured" if os.environ.get("CLAMAV_SOCKET", "").strip() else "NOT configured")
        SUBSCRIPTION_GATE.bot_id = int(me["id"])
        if SUBSCRIPTION_GATE.channel:
            ready = await SUBSCRIPTION_GATE.admin_ready(lambda method, payload: api(session, method, payload), force=True)
            log.info("Required channel subscription: %s; admin verification %s", SUBSCRIPTION_GATE.channel, "ready" if ready else "unavailable (add bot as channel administrator)")
        try:
            await api(session, "setMyCommands", {"commands": [
                {"command": "start", "description": "Botni boshlash"},
                {"command": "app", "description": "Qalqon ilovasini ochish"},
                {"command": "menu", "description": "Tugmalar menyusini ochish"},
                {"command": "scan", "description": "Xabar yoki APK tekshirish"},
                {"command": "status", "description": "Bot holati va foydalanuvchilar"},
                {"command": "history", "description": "O‘chirilgan xabarlar"},
                {"command": "security", "description": "Xavfsizlik markazi"},
                {"command": "autodelete", "description": "Avto o‘chirish sozlamasi"},
                {"command": "warning", "description": "Chiquvchi ogohlantirish"},
                {"command": "ishonchli", "description": "Ishonchli havolalar ro‘yxati"},
                {"command": "guide", "description": "Video qo‘llanma"},
                {"command": "tips", "description": "Xavfsizlik maslahatlari"},
                {"command": "lang", "description": "Til / Язык"},
            ]})
        except TelegramAPIError as exc:
            if isinstance(exc, TelegramTemporaryError):
                raise
            log.warning("Bot buyruqlar menyusini o‘rnatish imkoni bo‘lmadi: %s", exc)
        try:
            await api(session, "setChatMenuButton", {"menu_button": {"type": "commands"}})
        except TelegramAPIError:
            log.warning("Bot menyusini tiklash vaqtincha bajarilmadi")
        async def send_recovery_announcement():
            for attempt in range(5):
                try:
                    if not isinstance(DELETED_HISTORY, PostgresMessageHistory):
                        log.warning("Recovery announcement waiting for durable database")
                        return
                    await recovery_announcement.run(session, API_BASE, DELETED_HISTORY._execute)
                    return
                except TelegramTemporaryError:
                    log.warning("Recovery announcement database retry")
                    await asyncio.sleep(30)
        announcement_task = asyncio.create_task(send_recovery_announcement())
        reputation_task = asyncio.create_task(THREAT_INTEL.run(session))
        background = [reputation_task, announcement_task]
        alert_chat = os.environ.get("ALERT_CHAT_ID", "").strip()
        if re.fullmatch(r"-?[0-9]{5,20}", alert_chat):
            async def deliver_alerts() -> None:
                while True:
                    await asyncio.sleep(30)
                    text = ERROR_ALERTS.drain()
                    if text:
                        try:
                            await api(session, "sendMessage", {"chat_id": int(alert_chat), "text": text,
                                                               "disable_web_page_preview": True})
                        except TelegramAPIError:
                            pass  # never log here: it would feed the alert loop
            background.append(asyncio.create_task(deliver_alerts()))
            log.info("Error alerts: enabled")
        else:
            log.info("Error alerts: off (set ALERT_CHAT_ID to enable)")
        if durable is not None:
            background.append(asyncio.create_task(weekly_report.run(
                lambda method, payload: api(session, method, payload), durable,
                lambda owner: store.security_events(owner, time.time() - 7 * 86400))))
        try:
            if os.environ.get("RENDER_EXTERNAL_URL"):
                await run_webhook(session, store)
            else:
                await run_polling(session, store)
        finally:
            jobs = background + list(APK_SCAN_JOBS)
            for job in jobs:
                job.cancel()
            await asyncio.gather(*jobs, return_exceptions=True)


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        log.info("Bot to‘xtatildi")











