"""Monday summary for Business users: what the bot blocked during the last 7 days.

Runs only with PostgreSQL (it needs the durable user list). Each owner gets at most one
report per ISO week, even across restarts, and can switch it off with a button.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
from collections import Counter
from typing import Any, Awaitable, Callable

from common import TelegramAPIError, TelegramTemporaryError

log = logging.getLogger("telegram_himoya")
TASHKENT = dt.timezone(dt.timedelta(hours=5))
SEND_WEEKDAY, SEND_HOUR = 0, 10  # Monday 10:00 Tashkent
OFF, ON = "weekly:off", "weekly:on"
SCHEMA = [
    ("CREATE TABLE IF NOT EXISTS qalqon_weekly_reports (week TEXT NOT NULL, owner BIGINT NOT NULL, PRIMARY KEY(week, owner))", ()),
    ("CREATE TABLE IF NOT EXISTS qalqon_weekly_optout (owner BIGINT PRIMARY KEY)", ()),
]


def week_key(now: dt.datetime) -> str | None:
    local = now.astimezone(TASHKENT)
    if local.weekday() != SEND_WEEKDAY or local.hour < SEND_HOUR:
        return None
    year, week, _ = local.isocalendar()
    return f"{year}-W{week:02d}"


def build_report(events: list[tuple[Any, ...]]) -> str:
    if not events:
        return ("📊 <b>Haftalik hisobot</b>\n\nO‘tgan 7 kunda shubhali xabar topilmadi. "
                "Qalqon chatlaringizni kuzatishda davom etyapti. 🛡")
    actions = Counter(str(row[3]) for row in events)
    categories = Counter(str(row[2]) for row in events)
    chats = len({int(row[0]) for row in events})
    lines = ["📊 <b>Haftalik hisobot · 7 kun</b>", "",
             f"🛡 Topilgan xavf: <b>{len(events)}</b> ta ({chats} ta chatda)"]
    if actions["auto_deleted"]:
        lines.append(f"🗑 Avtomatik o‘chirildi: <b>{actions['auto_deleted']}</b>")
    if actions["alerted"]:
        lines.append(f"⚠️ Ogohlantirildi: <b>{actions['alerted']}</b>")
    if actions["outgoing_warning"]:
        lines.append(f"📤 Akkauntingizdan ketgan xavfli xabar: <b>{actions['outgoing_warning']}</b>")
    lines += ["", "Turlari: " + ", ".join(f"{name} — {count}" for name, count in categories.most_common())]
    if not actions["auto_deleted"]:
        lines += ["", "💡 «🗑 Avto o‘chirish»ni yoqsangiz, bunday xabarlar o‘zi o‘chiriladi."]
    return "\n".join(lines)


async def send_due_reports(
    api: Callable[[str, dict[str, Any]], Awaitable[Any]], durable: Any,
    events_for: Callable[[int], list[tuple[Any, ...]]], now: dt.datetime,
) -> int:
    week = week_key(now)
    if week is None:
        return 0
    rows = durable._execute(SCHEMA + [(
        "SELECT user_id FROM qalqon_bot_users WHERE business=1 AND user_id NOT IN (SELECT owner FROM qalqon_weekly_optout)", ())])
    sent = 0
    for (owner,) in rows:
        claimed = durable._execute([(
            "INSERT INTO qalqon_weekly_reports(week, owner) VALUES(%s,%s) ON CONFLICT DO NOTHING RETURNING owner", (week, int(owner)))])
        if not claimed:
            continue
        try:
            await api("sendMessage", {
                "chat_id": int(owner), "text": build_report(events_for(int(owner))), "parse_mode": "HTML",
                "reply_markup": {"inline_keyboard": [[{"text": "🔕 Haftalik hisobotni o‘chirish", "callback_data": OFF}]]},
            })
            sent += 1
        except TelegramTemporaryError:
            durable._execute([("DELETE FROM qalqon_weekly_reports WHERE week=%s AND owner=%s", (week, int(owner)))])
            raise
        except TelegramAPIError:
            pass  # user blocked the bot; the claim stays so we do not retry every hour
        await asyncio.sleep(0.05)  # stay far below Telegram's broadcast limits
    return sent


def is_enabled(durable: Any, owner: int) -> bool:
    rows = durable._execute(SCHEMA + [("SELECT 1 FROM qalqon_weekly_optout WHERE owner=%s", (int(owner),))])
    return not rows


def set_enabled(durable: Any, owner: int, enabled: bool) -> None:
    sql = ("DELETE FROM qalqon_weekly_optout WHERE owner=%s" if enabled
           else "INSERT INTO qalqon_weekly_optout(owner) VALUES(%s) ON CONFLICT DO NOTHING")
    durable._execute(SCHEMA + [(sql, (int(owner),))])


async def run(api, durable, events_for) -> None:
    while True:
        try:
            sent = await send_due_reports(api, durable, events_for, dt.datetime.now(dt.timezone.utc))
            if sent:
                log.info("Weekly reports sent: %d", sent)
        except TelegramTemporaryError:
            log.warning("Weekly reports postponed (database or Telegram unavailable)")
        await asyncio.sleep(1800)
