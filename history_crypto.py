"""At-rest encryption for stored message history (AES-256-GCM).

The key comes from HISTORY_ENCRYPTION_KEY, or is derived from WEBHOOK_SECRET when that
is not set, so production gets encryption without any new configuration. Each record is
bound to its owner (associated data), so a row copied to another owner does not decrypt.
Plain JSON rows written before encryption was enabled are still readable and are
re-encrypted the next time they are written.
"""
from __future__ import annotations

import base64
import logging
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

log = logging.getLogger("telegram_himoya")
PREFIX = "v1:"


class HistoryCipher:
    def __init__(self, secret: str | None) -> None:
        self._aead = None
        if secret:
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"qalqon-history",
                       info=b"qalqon-history-v1").derive(secret.encode("utf-8"))
            self._aead = AESGCM(key)
        self._warned = False

    @classmethod
    def from_environment(cls) -> "HistoryCipher":
        secret = os.environ.get("HISTORY_ENCRYPTION_KEY", "").strip() or os.environ.get("WEBHOOK_SECRET", "").strip()
        if not secret:
            log.warning("History encryption: no key (HISTORY_ENCRYPTION_KEY / WEBHOOK_SECRET); stored as plain JSON")
        return cls(secret or None)

    @property
    def enabled(self) -> bool:
        return self._aead is not None

    def seal(self, owner: int, plaintext: str) -> str:
        if self._aead is None:
            return plaintext
        nonce = secrets.token_bytes(12)
        sealed = self._aead.encrypt(nonce, plaintext.encode("utf-8"), str(int(owner)).encode())
        return PREFIX + base64.b64encode(nonce + sealed).decode("ascii")

    def open(self, owner: int, payload: str) -> str | None:
        """Return the plaintext, or None when the row cannot be decrypted (key rotated)."""
        if not payload.startswith(PREFIX):
            return payload  # legacy plain JSON row
        if self._aead is None:
            return None
        try:
            raw = base64.b64decode(payload[len(PREFIX):], validate=True)
            return self._aead.decrypt(raw[:12], raw[12:], str(int(owner)).encode()).decode("utf-8")
        except (InvalidTag, ValueError):
            if not self._warned:
                log.warning("History encryption: a stored record could not be decrypted (key changed?); it is skipped")
                self._warned = True
            return None
