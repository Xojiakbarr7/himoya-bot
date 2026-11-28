"""Deleted-message history: RAM store and durable, encrypted PostgreSQL store."""
from __future__ import annotations

import json
import logging
import re
import secrets
import time
from collections import OrderedDict
from typing import Any

from common import TelegramTemporaryError
from history_crypto import HistoryCipher

log = logging.getLogger("telegram_himoya")


MEDIA_METHODS = {
    "photo": "sendPhoto", "video": "sendVideo", "voice": "sendVoice",
    "audio": "sendAudio", "document": "sendDocument", "animation": "sendAnimation",
    "video_note": "sendVideoNote", "sticker": "sendSticker",
}


def history_media(message: dict[str, Any]) -> dict[str, str] | None:
    # Do not retain protected, paid or disappearing media. No file download/bypass.
    if any(message.get(k) for k in ("has_protected_content", "paid_media", "ttl_seconds", "self_destruct_time")):
        return None
    for kind in ("animation", "photo", "video", "voice", "audio", "document", "video_note", "sticker"):
        value = message.get(kind)
        if kind == "photo" and isinstance(value, list):
            value = value[-1] if value else None
        if not isinstance(value, dict) or value.get("ttl_seconds"):
            continue
        file_id = value.get("file_id")
        if isinstance(file_id, str) and 0 < len(file_id) <= 512:
            media = {"kind": kind, "file_id": file_id}
            if kind == "sticker":
                thumb = (value.get("thumbnail") or {}).get("file_id")
                if isinstance(thumb, str):
                    media["preview"] = thumb
                media["emoji"] = value.get("emoji") or "🖼️"
            elif kind == "photo":
                sizes = [photo for photo in message["photo"] if photo.get("file_id") and photo.get("width", 0) <= 960]
                if sizes:
                    media["preview"] = sizes[-1]["file_id"]
            return media
    return None


class TemporaryMessageHistory:
    """Opt-in bounded snapshots. PostgreSQL backend is configured separately."""

    def __init__(self, ttl: float = 86400, per_owner: int = 1000, total: int = 20000) -> None:
        self.ttl, self.per_owner, self.total = ttl, per_owner, total
        self.items: OrderedDict[tuple[str, int, int], dict[str, Any]] = OrderedDict()

    def prune(self) -> None:
        now = time.monotonic()
        for key in [key for key, item in self.items.items() if item["expires"] <= now]:
            del self.items[key]

    def clear(self, owner: int) -> None:
        for key in [key for key, item in self.items.items() if item["owner"] == owner]:
            del self.items[key]

    def remember(self, owner: int, connection: str, message: dict[str, Any], ignored: bool = False) -> None:
        self.prune()
        key = (connection, int(message["chat"]["id"]), int(message["message_id"]))
        previous = self.items.pop(key, None)
        sender = message.get("from") or {}
        name = " ".join(str(sender.get(field) or "") for field in ("first_name", "last_name")).strip()
        name = ("@" + sender["username"]) if sender.get("username") else name or str(sender.get("id") or "Noma’lum")
        media = history_media(message) if not ignored else None
        text = message.get("text") or message.get("caption") or ("[" + media["kind"] + "]" if media else "[Bu turdagi xabar saqlanmaydi]")
        self.items[key] = {
            "sent_at": message.get("date"), "deleted_at": (previous or {}).get("deleted_at"),
            "owner": owner, "sender": name[:128], "text": "" if ignored else str(text)[:4096],
            "expires": time.monotonic() + self.ttl, "deleted": previous["deleted"] if previous else False, "ignored": ignored, "media": media,
            "token": previous["token"] if previous else secrets.token_urlsafe(12),
        }
        owner_keys = [key for key, item in self.items.items() if item["owner"] == owner]
        for key in owner_keys[:-self.per_owner]:
            del self.items[key]
        while len(self.items) > self.total:
            self.items.popitem(last=False)

    def mark_deleted(self, owner: int, connection: str, chat_id: int, message_ids: list[int], automatic=False) -> tuple[int, int]:
        self.prune()
        found = missing = 0
        for message_id in set(message_ids):
            item = self.items.get((connection, chat_id, message_id))
            if item is None or item["owner"] != owner:
                missing += 1
            elif not item["ignored"] and not item["deleted"]:
                item.update(deleted=True, deleted_at=int(time.time()), automatic=automatic)
                if automatic and (item.get("media") or {}).get("kind") not in {"photo", "sticker"}:
                    item["media"] = None
                item["expires"] = time.monotonic() + self.ttl
                found += 1
        return found, missing

    def deleted(self, owner: int) -> list[dict[str, Any]]:
        self.prune()
        return [dict(item, chat_id=key[1], connection=key[0])
                for key, item in reversed(self.items.items())
                if item["owner"] == owner and item["deleted"]]

    def detail(self, owner: int, token: str) -> dict[str, Any] | None:
        return next((item for item in self.deleted(owner) if item["token"] == token), None)

    def record_bot_user(self, user_id: int, started: bool = False, business: bool = False) -> None:
        return None

    def bot_user_counts(self) -> tuple[int, int]:
        return (0, 0)


class PostgresMessageHistory:
    """Durable, owner-scoped 24-hour history; all SQL values are bound parameters."""

    def __init__(self, url: str, cipher: HistoryCipher | None = None) -> None:
        import psycopg
        self.driver, self.url = psycopg, url
        self.cipher = cipher if cipher is not None else HistoryCipher.from_environment()
        self._execute([
            ("CREATE TABLE IF NOT EXISTS qalqon_history (connection TEXT NOT NULL, chat BIGINT NOT NULL, message BIGINT NOT NULL, owner BIGINT NOT NULL, expires DOUBLE PRECISION NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(connection,chat,message))", ()),
            ("CREATE INDEX IF NOT EXISTS qalqon_history_owner_age ON qalqon_history(owner,expires)", ()),
            ("CREATE TABLE IF NOT EXISTS qalqon_history_settings (owner BIGINT PRIMARY KEY, enabled INTEGER NOT NULL)", ()),
            ("CREATE TABLE IF NOT EXISTS qalqon_security_events (id BIGSERIAL PRIMARY KEY, owner BIGINT NOT NULL, connection TEXT NOT NULL, chat BIGINT NOT NULL, chat_label TEXT NOT NULL, category TEXT NOT NULL, action TEXT NOT NULL, score INTEGER NOT NULL, created_at DOUBLE PRECISION NOT NULL)", ()),
            ("CREATE INDEX IF NOT EXISTS qalqon_security_events_owner_age ON qalqon_security_events(owner,created_at)", ()),
            ("CREATE TABLE IF NOT EXISTS qalqon_bot_users (user_id BIGINT PRIMARY KEY, started INTEGER NOT NULL DEFAULT 0, business INTEGER NOT NULL DEFAULT 0)", ()),
        ])
        self.prune()
        # Apply the shorter retention window to existing records as well.
        self._execute([("UPDATE qalqon_history SET expires=%s WHERE expires>%s", (time.time() + 86400, time.time() + 86400))])

    def _execute(self, statements):
        try:
            with self.driver.connect(self.url, connect_timeout=30, sslmode="require") as connection:
                result = []
                for sql, values in statements:
                    cursor = connection.execute(sql, values)
                    result = cursor.fetchall() if cursor.description else []
                return result
        except self.driver.Error as exc:
            detail = str(exc).lower()
            reason = "database_error"
            for marker, category in (
                ("invalid connection option", "invalid_connection_string"),
                ("missing", "invalid_connection_string"),
                ("password authentication failed", "authentication_failed"),
                ("could not translate host", "hostname_resolution_failed"),
                ("name or service not known", "hostname_resolution_failed"),
                ("timeout", "connection_timeout"),
                ("unsupported startup parameter", "unsupported_startup_parameter"),
                ("permission denied", "database_permission_denied"),
                ("syntax error", "sql_syntax_error"),
                ("ssl", "tls_connection_error"),
            ):
                if marker in detail:
                    reason = category
                    break
            state = getattr(exc, "sqlstate", None)
            state = state if isinstance(state, str) and re.fullmatch(r"[A-Z0-9]{5}", state) else "none"
            log.error("History database failure: category=%s sqlstate=%s", reason, state)
            # Never leak credentials, SQL parameters or message bodies to logs.
            raise TelegramTemporaryError("Tarix bazasi vaqtincha mavjud emas") from None

    def _seal(self, owner: int, item: dict[str, Any]) -> str:
        return self.cipher.seal(owner, json.dumps(item))

    def _open(self, owner: int, payload: str) -> dict[str, Any] | None:
        text = self.cipher.open(owner, payload)
        return json.loads(text) if text is not None else None

    def record_bot_user(self, user_id: int, started: bool = False, business: bool = False) -> None:
        self._execute([("INSERT INTO qalqon_bot_users(user_id,started,business) VALUES(%s,%s,%s) ON CONFLICT(user_id) DO UPDATE SET started=GREATEST(qalqon_bot_users.started,excluded.started), business=GREATEST(qalqon_bot_users.business,excluded.business)", (int(user_id), int(started), int(business)))])

    def bot_user_counts(self) -> tuple[int, int]:
        rows=self._execute([("SELECT COUNT(*) FILTER (WHERE started=1), COUNT(*) FILTER (WHERE business=1) FROM qalqon_bot_users", ())])
        return (int(rows[0][0]), int(rows[0][1])) if rows else (0,0)

    def prune(self):
        now = time.time()
        self._execute([
            ("DELETE FROM qalqon_history WHERE expires<=%s", (now,)),
            ("DELETE FROM qalqon_security_events WHERE created_at<%s", (now - 30 * 86400,)),
        ])

    def clear(self, owner):
        self._execute([("DELETE FROM qalqon_history WHERE owner=%s", (owner,))])

    def enabled(self, owner):
        rows = self._execute([("SELECT enabled FROM qalqon_history_settings WHERE owner=%s", (owner,))])
        return bool(rows and rows[0][0])

    def set_enabled(self, owner, enabled):
        self._execute([("INSERT INTO qalqon_history_settings(owner,enabled) VALUES(%s,%s) ON CONFLICT(owner) DO UPDATE SET enabled=excluded.enabled", (owner, int(enabled)))])

    def remember(self, owner, connection, message, ignored=False):
        key = (connection, int(message["chat"]["id"]), int(message["message_id"]))
        old = self._execute([("SELECT payload FROM qalqon_history WHERE connection=%s AND chat=%s AND message=%s AND owner=%s AND expires>%s", (*key, owner, time.time()))])
        temporary = TemporaryMessageHistory()
        temporary.remember(owner, connection, message, ignored)
        item = temporary.items[key]
        if old:
            previous = self._open(owner, old[0][0]) or {"token": item["token"], "deleted": False}
            item.update(token=previous["token"], deleted=previous["deleted"], deleted_at=previous.get("deleted_at"), automatic=previous.get("automatic", False))
        item["expires"] = time.time() + 86400
        self._execute([
            ("INSERT INTO qalqon_history(connection,chat,message,owner,expires,payload) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(connection,chat,message) DO UPDATE SET owner=excluded.owner,expires=excluded.expires,payload=excluded.payload", (*key, owner, item["expires"], self._seal(owner, item))),
            ("DELETE FROM qalqon_history WHERE expires<=%s", (time.time(),)),
            ("DELETE FROM qalqon_history WHERE owner=%s AND (connection,chat,message) IN (SELECT connection,chat,message FROM qalqon_history WHERE owner=%s ORDER BY expires DESC OFFSET 1000)", (owner, owner)),
            ("DELETE FROM qalqon_history WHERE (connection,chat,message) IN (SELECT connection,chat,message FROM qalqon_history ORDER BY expires DESC OFFSET 20000)", ()),
        ])

    def mark_deleted(self, owner, connection, chat_id, message_ids, automatic=False):
        rows = self._execute([("SELECT message,payload FROM qalqon_history WHERE owner=%s AND connection=%s AND chat=%s AND expires>%s", (owner, connection, chat_id, time.time()))])
        records = {row[0]: item for row in rows if (item := self._open(owner, row[1])) is not None}
        found = missing = 0
        writes = []
        for message_id in set(message_ids):
            item = records.get(message_id)
            if item is None:
                missing += 1
            elif not item["ignored"] and not item["deleted"]:
                item.update(deleted=True, deleted_at=int(time.time()), automatic=automatic)
                if automatic and (item.get("media") or {}).get("kind") not in {"photo", "sticker"}:
                    item["media"] = None
                item["expires"] = time.time() + 86400
                found += 1
                writes.append(("UPDATE qalqon_history SET payload=%s,expires=%s WHERE owner=%s AND connection=%s AND chat=%s AND message=%s", (self._seal(owner, item), item["expires"], owner, connection, chat_id, message_id)))
        if writes:
            self._execute(writes)
        return found, missing

    def deleted(self, owner):
        rows = self._execute([("SELECT chat,connection,payload FROM qalqon_history WHERE owner=%s AND expires>%s ORDER BY expires DESC", (owner, time.time()))])
        return [dict(item, chat_id=row[0], connection=row[1])
                for row in rows if (item := self._open(owner, row[2])) is not None and item["deleted"]]

    def detail(self, owner, token):
        return next((item for item in self.deleted(owner) if item["token"] == token), None)

    def record_security_event(self, owner, connection, chat_id, chat_label, category, action, score):
        now = time.time()
        self._execute([
            ("INSERT INTO qalqon_security_events(owner,connection,chat,chat_label,category,action,score,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
             (owner, connection, chat_id, chat_label, category, action, score, now)),
            ("DELETE FROM qalqon_security_events WHERE created_at<%s", (now - 30 * 86400,)),
            ("DELETE FROM qalqon_security_events WHERE owner=%s AND id IN (SELECT id FROM qalqon_security_events WHERE owner=%s ORDER BY created_at DESC OFFSET 1000)", (owner, owner)),
        ])

    def security_events(self, owner, since):
        return self._execute([
            ("DELETE FROM qalqon_security_events WHERE created_at<%s", (time.time() - 30 * 86400,)),
            ("SELECT chat,chat_label,category,action,score,created_at FROM qalqon_security_events WHERE owner=%s AND created_at>=%s ORDER BY created_at DESC LIMIT 1000", (owner, since)),
        ])
