"""Shared primitives: Telegram error types and an in-memory rate limiter."""
from __future__ import annotations

import time
from collections import OrderedDict, deque


class TelegramAPIError(RuntimeError):
    pass


class TelegramTemporaryError(TelegramAPIError):
    """Transport/rate-limit failures must remain retryable by Telegram."""


class InteractionLimiter:
    """Bound memory and limit direct bot commands; never drop Business protection updates."""

    def __init__(self, capacity: int = 20, period: float = 60, max_keys: int = 10000) -> None:
        self.capacity, self.period, self.max_keys = capacity, period, max_keys
        self.entries: OrderedDict[tuple[str, int], deque[float]] = OrderedDict()

    def allow(self, key: tuple[str, int]) -> bool:
        now = time.monotonic()
        while self.entries and next(iter(self.entries.values()))[-1] <= now - self.period:
            self.entries.popitem(last=False)
        events = self.entries.pop(key, deque())
        while events and events[0] <= now - self.period:
            events.popleft()
        allowed = len(events) < self.capacity
        if allowed:
            events.append(now)
        self.entries[key] = events
        while len(self.entries) > self.max_keys:
            self.entries.popitem(last=False)
        return allowed
