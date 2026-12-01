"""Three account-safety features shared by the bot chat and the Mini App.

1. Security checkup — a 0..100 readiness score. Some items the bot already knows
   (Business connection, rights, backup keys); the rest are self-reported by the
   owner (2FA, recovery email, checked active sessions) and stored here.
2. Trusted contact — the owner names another person who has started the bot. The
   contact confirms, and afterwards Qalqon alerts THEM (not only the owner) when
   the account looks compromised, because a hijacker can delete the owner's copy.
3. Look-alike (impersonation) detection — warns a group when a newcomer copies an
   admin's name or username. Pure functions; no storage.

Storage follows the group_rules pattern: a local sqlite table always, mirrored to
PostgreSQL when a durable backend is attached, so it also works in RAM-only mode.
"""
from __future__ import annotations

import logging
import sqlite3
import time
import unicodedata
from typing import Any

from common import TelegramTemporaryError

log = logging.getLogger("telegram_himoya")

CHECKUP_SELF = ("twofa", "email", "sessions")  # items only the owner can confirm
TRUST_PENDING, TRUST_ACTIVE = "pending", "active"

# Cyrillic / digit look-alikes folded onto Latin so "Аdmin" ~ "admin", "0" ~ "o".
_LOOKALIKE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "к": "k",
    "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
})


def normalize_name(value: Any) -> str:
    text = unicodedata.normalize("NFKC", str(value or "")).casefold().translate(_LOOKALIKE)
    return "".join(ch for ch in text if ch.isalnum())


def _edit_distance_le1(a: str, b: str) -> bool:
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    i = j = edits = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
            continue
        edits += 1
        if edits > 1:
            return False
        if len(a) > len(b):
            i += 1
        elif len(b) > len(a):
            j += 1
        else:
            i += 1
            j += 1
    return edits + (len(a) - i) + (len(b) - j) <= 1


def looks_like(candidate: str, target: str) -> bool:
    """True when a normalized candidate name plausibly impersonates target."""
    if len(candidate) < 3 or len(target) < 3:
        return False
    if candidate == target or _edit_distance_le1(candidate, target):
        return True
    shorter, longer = sorted((candidate, target), key=len)
    return len(shorter) >= 4 and shorter in longer


def _display_names(user: dict[str, Any]) -> list[str]:
    names = []
    full = normalize_name(" ".join(p for p in (user.get("first_name"), user.get("last_name")) if p))
    if full:
        names.append(full)
    uname = normalize_name(user.get("username"))
    if uname:
        names.append(uname)
    return names


def impersonation_match(member: dict[str, Any], admins: list[dict[str, Any]]) -> str | None:
    """If the member copies an admin's visible name, return that admin's label."""
    member_id = member.get("id")
    candidates = _display_names(member)
    if not candidates:
        return None
    for admin in admins:
        if admin.get("id") == member_id:
            return None  # the member IS this admin
    for admin in admins:
        targets = _display_names(admin)
        if any(looks_like(c, t) for c in candidates for t in targets):
            label = " ".join(p for p in (admin.get("first_name"), admin.get("last_name")) if p)
            return ("@" + admin["username"]) if admin.get("username") else (label or "admin")
    return None


class Safety:
    def __init__(self, db: sqlite3.Connection, durable: Any = None) -> None:
        self.db, self.durable = db, durable
        self.db.execute("CREATE TABLE IF NOT EXISTS qalqon_checkup (owner INTEGER NOT NULL, item TEXT NOT NULL, done INTEGER NOT NULL, PRIMARY KEY(owner,item))")
        self.db.execute("CREATE TABLE IF NOT EXISTS qalqon_trusted (owner INTEGER PRIMARY KEY, contact INTEGER NOT NULL, status TEXT NOT NULL)")
        self.db.commit()
        if durable is not None:
            rows = durable._execute([
                ("CREATE TABLE IF NOT EXISTS qalqon_checkup (owner BIGINT NOT NULL, item TEXT NOT NULL, done INTEGER NOT NULL, PRIMARY KEY(owner,item))", ()),
                ("CREATE TABLE IF NOT EXISTS qalqon_trusted (owner BIGINT PRIMARY KEY, contact BIGINT NOT NULL, status TEXT NOT NULL)", ()),
                ("SELECT owner,item,done FROM qalqon_checkup", ()),
            ])
            for owner, item, done in rows:
                self.db.execute("INSERT INTO qalqon_checkup(owner,item,done) VALUES(?,?,?) ON CONFLICT(owner,item) DO UPDATE SET done=excluded.done", (int(owner), str(item), int(done)))
            for owner, contact, status in durable._execute([("SELECT owner,contact,status FROM qalqon_trusted", ())]):
                self.db.execute("INSERT INTO qalqon_trusted(owner,contact,status) VALUES(?,?,?) ON CONFLICT(owner) DO UPDATE SET contact=excluded.contact,status=excluded.status", (int(owner), int(contact), str(status)))
            self.db.commit()

    def _mirror(self, statements: list[tuple[str, tuple]]) -> None:
        if self.durable is None:
            return
        try:
            self.durable._execute(statements)
        except TelegramTemporaryError:
            log.warning("Xavfsizlik sozlamasi doimiy bazaga yozilmadi; lokal nusxa ishlatiladi")

    # checkup ----------------------------------------------------------------
    def checkup(self, owner: int) -> dict[str, bool]:
        rows = self.db.execute("SELECT item,done FROM qalqon_checkup WHERE owner=?", (int(owner),)).fetchall()
        done = {str(item): bool(value) for item, value in rows}
        return {item: done.get(item, False) for item in CHECKUP_SELF}

    def set_checkup(self, owner: int, item: str, done: bool) -> None:
        if item not in CHECKUP_SELF:
            raise ValueError("unknown checkup item")
        self.db.execute("INSERT INTO qalqon_checkup(owner,item,done) VALUES(?,?,?) ON CONFLICT(owner,item) DO UPDATE SET done=excluded.done", (int(owner), item, int(done)))
        self.db.commit()
        self._mirror([("INSERT INTO qalqon_checkup(owner,item,done) VALUES(%s,%s,%s) ON CONFLICT(owner,item) DO UPDATE SET done=excluded.done", (int(owner), item, int(done)))])

    # trusted contact --------------------------------------------------------
    def trusted(self, owner: int) -> dict[str, Any] | None:
        row = self.db.execute("SELECT contact,status FROM qalqon_trusted WHERE owner=?", (int(owner),)).fetchone()
        return {"contact": int(row[0]), "status": str(row[1])} if row else None

    def set_trusted(self, owner: int, contact: int, status: str = TRUST_PENDING) -> None:
        self.db.execute("INSERT INTO qalqon_trusted(owner,contact,status) VALUES(?,?,?) ON CONFLICT(owner) DO UPDATE SET contact=excluded.contact,status=excluded.status", (int(owner), int(contact), status))
        self.db.commit()
        self._mirror([("INSERT INTO qalqon_trusted(owner,contact,status) VALUES(%s,%s,%s) ON CONFLICT(owner) DO UPDATE SET contact=excluded.contact,status=excluded.status", (int(owner), int(contact), status))])

    def activate_trusted(self, owner: int, contact: int) -> bool:
        row = self.db.execute("SELECT contact,status FROM qalqon_trusted WHERE owner=?", (int(owner),)).fetchone()
        if not row or int(row[0]) != int(contact):
            return False
        self.set_trusted(owner, contact, TRUST_ACTIVE)
        return True

    def clear_trusted(self, owner: int) -> None:
        self.db.execute("DELETE FROM qalqon_trusted WHERE owner=?", (int(owner),))
        self.db.commit()
        self._mirror([("DELETE FROM qalqon_trusted WHERE owner=%s", (int(owner),))])

    def active_guardians(self, owner: int) -> list[int]:
        """Contacts who should receive an alert about this owner's account."""
        entry = self.trusted(owner)
        return [entry["contact"]] if entry and entry["status"] == TRUST_ACTIVE else []
