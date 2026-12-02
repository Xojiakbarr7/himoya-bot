"""Warn the owner about messages from suspicious strangers (fake / fresh accounts).

The Bot API does not expose an account's registration date, contact status or name
history, so Qalqon combines signals it *can* observe through Telegram Business:

* new_account   - Telegram user ids grow roughly monotonically over time. The bot
                  records the highest user id it has seen each day (an "id frontier").
                  A sender whose id is above the frontier of N days ago registered
                  within roughly the last N days.
* impersonation - the sender's display name looks like (lookalike letters / one edit)
                  another person this owner already talks to, but it is a different
                  account ("Timur" vs. the real "Timur").
* name_changed  - the sender changed their name or @username since the bot last saw
                  them (scammers rename a stolen or fresh account before writing).
* first_contact - the first message from this person since Qalqon was connected.

A first contact alone is never reported (too noisy); it only strengthens a real
signal. Storage follows the Safety pattern: local sqlite, mirrored to PostgreSQL.
"""
from __future__ import annotations

import logging
import sqlite3
import time
from typing import Any

from common import TelegramTemporaryError
import safety

log = logging.getLogger("telegram_himoya")

DAY = 86400
AGE_WINDOWS = (7, 30)          # report "younger than ~N days", smallest window first
ALERT_COOLDOWN = DAY           # one alert per sender per owner per day
NEW_ACCOUNT, IMPERSONATION, NAME_CHANGED, FIRST_CONTACT = "new_account", "impersonation", "name_changed", "first_contact"


def display_name(user: dict[str, Any]) -> str:
    return " ".join(p for p in (user.get("first_name"), user.get("last_name")) if p).strip()[:128]


def _day(now: float) -> int:
    return int(now // DAY)


class StrangerGuard:
    def __init__(self, db: sqlite3.Connection, durable: Any = None) -> None:
        self.db, self.durable = db, durable
        self.db.execute("CREATE TABLE IF NOT EXISTS qalqon_id_frontier (day INTEGER PRIMARY KEY, max_id INTEGER NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS qalqon_contacts (owner INTEGER NOT NULL, user_id INTEGER NOT NULL, name TEXT NOT NULL, username TEXT NOT NULL, first_seen REAL NOT NULL, last_alert REAL NOT NULL DEFAULT 0, PRIMARY KEY(owner,user_id))")
        self.db.execute("CREATE TABLE IF NOT EXISTS qalqon_stranger_off (owner INTEGER PRIMARY KEY)")
        self.db.commit()
        if durable is not None:
            rows = durable._execute([
                ("CREATE TABLE IF NOT EXISTS qalqon_id_frontier (day BIGINT PRIMARY KEY, max_id BIGINT NOT NULL)", ()),
                ("CREATE TABLE IF NOT EXISTS qalqon_contacts (owner BIGINT NOT NULL, user_id BIGINT NOT NULL, name TEXT NOT NULL, username TEXT NOT NULL, first_seen DOUBLE PRECISION NOT NULL, last_alert DOUBLE PRECISION NOT NULL DEFAULT 0, PRIMARY KEY(owner,user_id))", ()),
                ("CREATE TABLE IF NOT EXISTS qalqon_stranger_off (owner BIGINT PRIMARY KEY)", ()),
                ("SELECT day,max_id FROM qalqon_id_frontier", ()),
            ])
            for day, max_id in rows:
                self.db.execute("INSERT INTO qalqon_id_frontier(day,max_id) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET max_id=MAX(max_id,excluded.max_id)", (int(day), int(max_id)))
            for owner, user_id, name, username, first_seen, last_alert in durable._execute([("SELECT owner,user_id,name,username,first_seen,last_alert FROM qalqon_contacts", ())]):
                self.db.execute("INSERT OR REPLACE INTO qalqon_contacts(owner,user_id,name,username,first_seen,last_alert) VALUES(?,?,?,?,?,?)", (int(owner), int(user_id), str(name), str(username), float(first_seen), float(last_alert)))
            for (owner,) in durable._execute([("SELECT owner FROM qalqon_stranger_off", ())]):
                self.db.execute("INSERT OR IGNORE INTO qalqon_stranger_off(owner) VALUES(?)", (int(owner),))
            self.db.commit()

    def _mirror(self, statements: list[tuple[str, tuple]]) -> None:
        if self.durable is None:
            return
        try:
            self.durable._execute(statements)
        except TelegramTemporaryError:
            log.warning("Notanish akkaunt ma’lumoti doimiy bazaga yozilmadi; lokal nusxa ishlatiladi")

    # setting (default ON: it only ever messages the owner) -------------------
    def enabled(self, owner: int) -> bool:
        return self.db.execute("SELECT 1 FROM qalqon_stranger_off WHERE owner=?", (int(owner),)).fetchone() is None

    def set_enabled(self, owner: int, on: bool) -> None:
        if on:
            self.db.execute("DELETE FROM qalqon_stranger_off WHERE owner=?", (int(owner),))
            stmt = ("DELETE FROM qalqon_stranger_off WHERE owner=%s", (int(owner),))
        else:
            self.db.execute("INSERT OR IGNORE INTO qalqon_stranger_off(owner) VALUES(?)", (int(owner),))
            stmt = ("INSERT INTO qalqon_stranger_off(owner) VALUES(%s) ON CONFLICT(owner) DO NOTHING", (int(owner),))
        self.db.commit()
        self._mirror([stmt])

    # id frontier ---------------------------------------------------------------
    def observe(self, user_id: Any, now: float | None = None) -> None:
        """Record a user id seen today. Cheap: writes only when today's max grows."""
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return
        if uid <= 0:
            return
        day = _day(time.time() if now is None else now)
        row = self.db.execute("SELECT max_id FROM qalqon_id_frontier WHERE day=?", (day,)).fetchone()
        if row and int(row[0]) >= uid:
            return
        self.db.execute("INSERT INTO qalqon_id_frontier(day,max_id) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET max_id=MAX(max_id,excluded.max_id)", (day, uid))
        self.db.commit()
        self._mirror([("INSERT INTO qalqon_id_frontier(day,max_id) VALUES(%s,%s) ON CONFLICT(day) DO UPDATE SET max_id=GREATEST(qalqon_id_frontier.max_id,excluded.max_id)", (day, uid))])

    def younger_than(self, user_id: int, now: float | None = None) -> int | None:
        """Smallest window N (days) such that the account looks newer than ~N days, else None.

        Walk the observed days oldest first, keeping the running maximum id. The last
        day on which that maximum was still below user_id is (approximately) a day
        before the account existed, so the account is younger than today minus that day.
        """
        today = _day(time.time() if now is None else now)
        newest_before, running = None, 0
        for day, max_id in self.db.execute("SELECT day,max_id FROM qalqon_id_frontier WHERE day<=? ORDER BY day", (today,)):
            running = max(running, int(max_id))
            if running >= int(user_id):
                break
            newest_before = int(day)
        if newest_before is None:
            return None
        age = today - newest_before
        return next((window for window in AGE_WINDOWS if age <= window), None)

    # the check -----------------------------------------------------------------
    def check(self, owner: int, user: dict[str, Any], now: float | None = None) -> list[tuple[str, str]]:
        """Update what we know about this sender and return alert reasons (empty = stay quiet)."""
        now = time.time() if now is None else now
        try:
            uid = int(user.get("id"))
        except (TypeError, ValueError):
            return []
        if user.get("is_bot") or uid == int(owner):
            return []
        name, username = display_name(user), str(user.get("username") or "")[:64]
        row = self.db.execute("SELECT name,username,last_alert FROM qalqon_contacts WHERE owner=? AND user_id=?", (int(owner), uid)).fetchone()
        reasons: list[tuple[str, str]] = []
        first = row is None
        if not first:
            old_name, old_username, last_alert = str(row[0]), str(row[1]), float(row[2])
            if old_name and name and safety.normalize_name(old_name) != safety.normalize_name(name):
                reasons.append((NAME_CHANGED, old_name))
            elif old_username and old_username.lower() != username.lower():
                reasons.append((NAME_CHANGED, "@" + old_username))
        else:
            last_alert = 0.0
        norm = safety.normalize_name(name)
        changed = first or bool(reasons)
        # Only a *fresh* identity (new chat or just renamed) is compared with the
        # owner's other contacts, so two long-standing friends called "Aziz" and
        # "Aziza" never trigger a warning.
        lookalike: tuple[str, bool] | None = None  # (other name, identical after normalising)
        if norm and changed:
            for _other_id, other_name in self.db.execute("SELECT user_id,name FROM qalqon_contacts WHERE owner=? AND user_id!=?", (int(owner), uid)):
                other = safety.normalize_name(other_name)
                if norm == other:
                    lookalike = (str(other_name), True)
                    break
                if lookalike is None and safety.looks_like(norm, other):
                    lookalike = (str(other_name), False)
        if changed:  # write only when something is new: no DB traffic per ordinary message
            self.db.execute("INSERT INTO qalqon_contacts(owner,user_id,name,username,first_seen,last_alert) VALUES(?,?,?,?,?,?) ON CONFLICT(owner,user_id) DO UPDATE SET name=excluded.name,username=excluded.username",
                            (int(owner), uid, name, username, now, last_alert))
            self.db.commit()
            self._mirror([("INSERT INTO qalqon_contacts(owner,user_id,name,username,first_seen,last_alert) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(owner,user_id) DO UPDATE SET name=excluded.name,username=excluded.username",
                           (int(owner), uid, name, username, now, last_alert))])
        age = self.younger_than(uid, now)
        if age is not None:
            reasons.append((NEW_ACCOUNT, str(age)))
        # An identical (or homoglyph) copy of a contact's name is reported on its own;
        # a near miss ("Aziz" / "Aziza") only together with a freshly created account.
        if lookalike and (lookalike[1] or age is not None):
            reasons.append((IMPERSONATION, lookalike[0]))
        kinds = {kind for kind, _ in reasons}
        serious = IMPERSONATION in kinds or NAME_CHANGED in kinds or (first and NEW_ACCOUNT in kinds)
        if not serious or now - last_alert < ALERT_COOLDOWN:
            return []
        if first:
            reasons.append((FIRST_CONTACT, ""))
        self.db.execute("UPDATE qalqon_contacts SET last_alert=? WHERE owner=? AND user_id=?", (now, int(owner), uid))
        self.db.commit()
        self._mirror([("UPDATE qalqon_contacts SET last_alert=%s WHERE owner=%s AND user_id=%s", (now, int(owner), uid))])
        return reasons
