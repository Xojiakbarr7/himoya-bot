"""Send the bot owner a Telegram message when errors pile up.

Enabled by setting ALERT_CHAT_ID (the owner's Telegram user ID) on Render. An alert is
sent on any ERROR, or when WARNINGs reach WARNING_THRESHOLD within WINDOW seconds, and
at most once per COOLDOWN seconds. Log lines are already free of tokens and message text.
"""
from __future__ import annotations

import logging
import time
from collections import deque
from typing import Callable

WINDOW = 300
WARNING_THRESHOLD = 10
COOLDOWN = 900
MAX_LINES = 5


class ErrorAlerts(logging.Handler):
    def __init__(self, redact: Callable[[str], str], clock: Callable[[], float] = time.monotonic) -> None:
        super().__init__(level=logging.WARNING)
        self.redact, self.clock = redact, clock
        self.warnings: deque[float] = deque()
        self.lines: deque[str] = deque(maxlen=MAX_LINES)
        self.errors = 0
        self.suppressed = 0
        self.last_sent = float("-inf")

    def emit(self, record: logging.LogRecord) -> None:
        try:
            now = self.clock()
            line = self.redact(f"{record.levelname} {record.getMessage()}")[:300]
            self.lines.append(line)
            if record.levelno >= logging.ERROR:
                self.errors += 1
            self.warnings.append(now)
            while self.warnings and self.warnings[0] <= now - WINDOW:
                self.warnings.popleft()
        except Exception:  # a logging handler must never raise
            self.handleError(record)

    def drain(self) -> str | None:
        """Return an alert text when one is due, and reset the counters."""
        now = self.clock()
        while self.warnings and self.warnings[0] <= now - WINDOW:
            self.warnings.popleft()
        due = self.errors > 0 or len(self.warnings) >= WARNING_THRESHOLD
        if not due:
            return None
        if now - self.last_sent < COOLDOWN:
            self.suppressed += 1
            return None
        text = ("🚨 Qalqon bot: loglarda muammo\n\n"
                f"Xatolar: {self.errors}, so‘nggi 5 daqiqadagi ogohlantirishlar: {len(self.warnings)}\n\n"
                "So‘nggi yozuvlar:\n" + "\n".join(f"• {line}" for line in self.lines) +
                "\n\nTo‘liq loglar: Render → himoya-bot → Logs")
        self.errors, self.suppressed, self.last_sent = 0, 0, now
        self.warnings.clear()
        self.lines.clear()
        return text
