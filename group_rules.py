"""Per-group link policy: which links the bot removes and which domains are trusted.

Admins change it with group commands:
  /havola                  show the current policy
  /havola hammasi          remove every link except trusted domains (default)
  /havola shubhali         remove only links the risk check flags
  /havola ochiq            do not remove links (APK/executables are still removed)
  /ruxsat example.com      trust a domain (and its subdomains)
  /ruxsat_ochir example.com  stop trusting it
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
from typing import Any

from common import TelegramTemporaryError

log = logging.getLogger("telegram_himoya")

MODES = {"hammasi": "all", "shubhali": "suspicious", "ochiq": "off"}
MODE_LABELS = {"all": "hammasi (ruxsat etilganlardan tashqari barcha havolalar o‘chiriladi)",
               "suspicious": "shubhali (faqat xavfli deb topilgan havolalar o‘chiriladi)",
               "off": "ochiq (havolalar o‘chirilmaydi; APK va dasturlar baribir o‘chiriladi)"}
MAX_DOMAINS = 50
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
COMMANDS = ("/havola", "/ruxsat", "/ruxsat_ochir")


def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"^[a-z]+://", "", value).split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if value.startswith("www."):
        value = value[4:]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return value if DOMAIN_RE.fullmatch(value) else ""


def is_trusted(host: str, domains: set[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == domain or host.endswith("." + domain) for domain in domains)


class GroupRules:
    def __init__(self, db: sqlite3.Connection, durable: Any = None) -> None:
        self.db, self.durable = db, durable
        self.db.execute("CREATE TABLE IF NOT EXISTS group_rules (chat_id INTEGER PRIMARY KEY, mode TEXT NOT NULL, domains TEXT NOT NULL)")
        self.db.commit()
        if durable is not None:
            rows = durable._execute([
                ("CREATE TABLE IF NOT EXISTS qalqon_group_rules (chat_id BIGINT PRIMARY KEY, mode TEXT NOT NULL, domains TEXT NOT NULL)", ()),
                ("SELECT chat_id, mode, domains FROM qalqon_group_rules", ()),
            ])
            for chat_id, mode, domains in rows:
                self._write_local(int(chat_id), mode, domains)
        self._admins: dict[tuple[int, int], tuple[bool, float]] = {}

    def _write_local(self, chat_id: int, mode: str, domains: str) -> None:
        self.db.execute("INSERT INTO group_rules(chat_id,mode,domains) VALUES(?,?,?) ON CONFLICT(chat_id) DO UPDATE SET mode=excluded.mode, domains=excluded.domains",
                        (chat_id, mode, domains))
        self.db.commit()

    def get(self, chat_id: int) -> tuple[str, set[str]]:
        row = self.db.execute("SELECT mode, domains FROM group_rules WHERE chat_id=?", (int(chat_id),)).fetchone()
        if not row:
            return "all", set()
        return (row[0] if row[0] in MODE_LABELS else "all"), set(json.loads(row[1]))

    def save(self, chat_id: int, mode: str, domains: set[str]) -> None:
        payload = json.dumps(sorted(domains))
        self._write_local(int(chat_id), mode, payload)
        if self.durable is not None:
            try:
                self.durable._execute([("INSERT INTO qalqon_group_rules(chat_id,mode,domains) VALUES(%s,%s,%s) ON CONFLICT(chat_id) DO UPDATE SET mode=excluded.mode, domains=excluded.domains",
                                        (int(chat_id), mode, payload))])
            except TelegramTemporaryError:
                log.warning("Guruh qoidasi doimiy bazaga yozilmadi; lokal nusxa ishlatiladi")

    def cached_admin(self, chat_id: int, user_id: int) -> bool | None:
        entry = self._admins.get((chat_id, user_id))
        return entry[0] if entry and entry[1] > time.monotonic() else None

    def remember_admin(self, chat_id: int, user_id: int, is_admin: bool) -> None:
        if len(self._admins) > 5000:
            self._admins.clear()
        self._admins[(chat_id, user_id)] = (is_admin, time.monotonic() + 600)


def describe(mode: str, domains: set[str]) -> str:
    listed = ", ".join(sorted(domains)) if domains else "yo‘q"
    return (f"🛡 <b>Guruh havola sozlamasi</b>\n\nRejim: {MODE_LABELS[mode]}\nIshonchli domenlar: {listed}\n\n"
            "Faqat adminlar o‘zgartiradi:\n/havola hammasi | shubhali | ochiq\n/ruxsat example.com\n/ruxsat_ochir example.com\n\n"
            "Adminlarning xabarlari tekshirilmaydi.")


def apply_command(rules: GroupRules, chat_id: int, text: str) -> str:
    """Apply an admin command and return the reply (plain text for HTML parse mode)."""
    parts = text.split()
    command = parts[0].split("@", 1)[0].lower()
    mode, domains = rules.get(chat_id)
    argument = parts[1] if len(parts) > 1 else ""
    if command == "/havola":
        if not argument:
            return describe(mode, domains)
        new_mode = MODES.get(argument.lower())
        if not new_mode:
            return "Rejim noto‘g‘ri. /havola hammasi | shubhali | ochiq"
        rules.save(chat_id, new_mode, domains)
        return "✅ " + describe(new_mode, domains)
    domain = normalize_domain(argument)
    if not domain:
        return "Domenni to‘g‘ri yozing, masalan: /ruxsat example.com"
    if command == "/ruxsat":
        if domain not in domains and len(domains) >= MAX_DOMAINS:
            return f"Ko‘pi bilan {MAX_DOMAINS} ta ishonchli domen qo‘shish mumkin."
        domains.add(domain)
    else:
        domains.discard(domain)
    rules.save(chat_id, mode, domains)
    return "✅ " + describe(mode, domains)
