"""Per-owner allowlist of trusted link domains (e.g. youtube.com, instagram.com).

A link whose host is a trusted domain or one of its subdomains is skipped by the
Business-chat checks: no "link" alert and no auto-deletion. Matching is exact on
label boundaries, so trusting instagram.com also covers www.instagram.com but never
instagram.com.evil.xyz or evil-instagram.com. Everything else in the message (APK
files, scam phrases, a text_link that disguises its real target, other links) is
still checked as before.

Storage follows the Safety pattern: local sqlite, mirrored to PostgreSQL.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import sqlite3
from typing import Any, Iterable
from urllib.parse import urlsplit

from common import TelegramTemporaryError

log = logging.getLogger("telegram_himoya")

MAX_DOMAINS = 50
SUGGESTED = ("youtube.com", "youtu.be", "instagram.com", "google.com", "wikipedia.org", "facebook.com", "tiktok.com")
# Domains that hide where a link really goes (or host anyone's content) can never be trusted wholesale.
NEVER_TRUST = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "tiny.cc", "shorturl.at", "soo.gd",
    "rebrand.ly", "ow.ly", "goo.gl", "clck.ru", "u.to", "vk.cc", "t.ly", "bitly.com",
}
# Registrable suffixes that are not a site of their own.
PUBLIC_SUFFIXES = {
    "com.uz", "co.uz", "org.uz", "net.uz", "gov.uz", "edu.uz", "co.uk", "org.uk", "com.ru", "com.tr",
    "com.br", "co.jp", "com.au", "github.io", "web.app", "pages.dev", "vercel.app", "netlify.app",
    "herokuapp.com", "blogspot.com", "appspot.com", "firebaseapp.com", "workers.dev",
}
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class InvalidDomain(ValueError):
    """The text cannot be trusted as a domain; .code says why (for the UI)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def normalize(value: Any) -> str:
    """'https://www.YouTube.com/watch?v=1' -> 'youtube.com'; raises InvalidDomain."""
    text = str(value or "").strip().lower()
    if not text or len(text) > 300:
        raise InvalidDomain("empty")
    if "://" not in text:
        text = "https://" + text
    try:
        host = (urlsplit(text).hostname or "").rstrip(".")
        host = host.encode("idna").decode("ascii") if host else ""
    except (ValueError, UnicodeError):
        raise InvalidDomain("invalid") from None
    if host.startswith("www."):
        host = host[4:]
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        raise InvalidDomain("ip")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.match(label) for label in labels) or labels[-1].isdigit():
        raise InvalidDomain("invalid")
    if host in NEVER_TRUST:
        raise InvalidDomain("shortener")
    if host in PUBLIC_SUFFIXES:
        raise InvalidDomain("suffix")
    return host


def matches(host: str, domains: Iterable[str]) -> bool:
    host = (host or "").lower().rstrip(".")
    return bool(host) and any(host == d or host.endswith("." + d) for d in domains)


class TrustedLinks:
    def __init__(self, db: sqlite3.Connection, durable: Any = None) -> None:
        self.db, self.durable = db, durable
        self.db.execute("CREATE TABLE IF NOT EXISTS qalqon_trusted_links (owner INTEGER NOT NULL, domain TEXT NOT NULL, PRIMARY KEY(owner,domain))")
        self.db.commit()
        if durable is not None:
            rows = durable._execute([
                ("CREATE TABLE IF NOT EXISTS qalqon_trusted_links (owner BIGINT NOT NULL, domain TEXT NOT NULL, PRIMARY KEY(owner,domain))", ()),
                ("SELECT owner,domain FROM qalqon_trusted_links", ()),
            ])
            for owner, domain in rows:
                self.db.execute("INSERT OR IGNORE INTO qalqon_trusted_links(owner,domain) VALUES(?,?)", (int(owner), str(domain)))
            self.db.commit()

    def _mirror(self, statement: tuple[str, tuple]) -> None:
        if self.durable is None:
            return
        try:
            self.durable._execute([statement])
        except TelegramTemporaryError:
            log.warning("Ishonchli havola doimiy bazaga yozilmadi; lokal nusxa ishlatiladi")

    def domains(self, owner: int) -> list[str]:
        return [str(r[0]) for r in self.db.execute("SELECT domain FROM qalqon_trusted_links WHERE owner=? ORDER BY domain", (int(owner),))]

    def add(self, owner: int, value: Any) -> str:
        domain = normalize(value)
        current = self.domains(owner)
        if domain in current:
            return domain
        if len(current) >= MAX_DOMAINS:
            raise InvalidDomain("limit")
        self.db.execute("INSERT OR IGNORE INTO qalqon_trusted_links(owner,domain) VALUES(?,?)", (int(owner), domain))
        self.db.commit()
        self._mirror(("INSERT INTO qalqon_trusted_links(owner,domain) VALUES(%s,%s) ON CONFLICT(owner,domain) DO NOTHING", (int(owner), domain)))
        return domain

    def remove(self, owner: int, value: Any) -> None:
        try:
            domain = normalize(value)
        except InvalidDomain:
            domain = str(value or "").strip().lower()
        self.db.execute("DELETE FROM qalqon_trusted_links WHERE owner=? AND domain=?", (int(owner), domain))
        self.db.commit()
        self._mirror(("DELETE FROM qalqon_trusted_links WHERE owner=%s AND domain=%s", (int(owner), domain)))

    def predicate(self, owner: int):
        domains = self.domains(owner)
        return (lambda host: matches(host, domains)) if domains else None
