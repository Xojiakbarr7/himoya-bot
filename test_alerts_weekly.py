"""Error alert batching and the weekly report job."""
import datetime as dt
import logging
import unittest
from unittest.mock import AsyncMock

import alerts
import weekly_report
from common import TelegramAPIError


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.handler = alerts.ErrorAlerts(lambda text: text.replace("SECRET", "[R]"), self.clock)
        self.log = logging.getLogger("alerts-test")
        self.log.propagate = False
        self.log.addHandler(self.handler)
        self.addCleanup(self.log.removeHandler, self.handler)

    def test_few_warnings_do_not_alert(self):
        for _ in range(3):
            self.log.warning("small")
        self.assertIsNone(self.handler.drain())

    def test_error_alerts_once_then_cooldown(self):
        self.log.error("db down SECRET")
        text = self.handler.drain()
        self.assertIn("db down [R]", text)
        self.assertNotIn("SECRET", text)
        self.log.error("again")
        self.assertIsNone(self.handler.drain())
        self.clock.now += alerts.COOLDOWN + 1
        self.assertIn("again", self.handler.drain())

    def test_warning_burst_alerts_but_old_warnings_expire(self):
        for _ in range(alerts.WARNING_THRESHOLD - 1):
            self.log.warning("w")
        self.clock.now += alerts.WINDOW + 1
        self.log.warning("w")
        self.assertIsNone(self.handler.drain())
        for _ in range(alerts.WARNING_THRESHOLD):
            self.log.warning("burst")
        self.assertIn("burst", self.handler.drain())


class FakeDurable:
    def __init__(self, users):
        self.users, self.claimed, self.optout = users, set(), set()

    def _execute(self, statements):
        result = []
        for sql, values in statements:
            if sql.startswith("SELECT user_id"):
                result = [(u,) for u in self.users if u not in self.optout]
            elif sql.startswith("INSERT INTO qalqon_weekly_reports"):
                result = [] if values in self.claimed else [(values[1],)]
                self.claimed.add(values)
            elif sql.startswith("DELETE FROM qalqon_weekly_reports"):
                self.claimed.discard(values)
            elif sql.startswith("INSERT INTO qalqon_weekly_optout"):
                self.optout.add(values[0])
            elif sql.startswith("DELETE FROM qalqon_weekly_optout"):
                self.optout.discard(values[0])
        return result


MONDAY_11 = dt.datetime(2026, 11, 30, 6, 0, tzinfo=dt.timezone.utc)  # 11:00 Tashkent


class WeeklyTests(unittest.IsolatedAsyncioTestCase):
    def test_schedule(self):
        self.assertEqual(weekly_report.week_key(MONDAY_11), "2026-W49")
        self.assertIsNone(weekly_report.week_key(MONDAY_11 - dt.timedelta(hours=2)))  # 09:00 local
        self.assertIsNone(weekly_report.week_key(MONDAY_11 + dt.timedelta(days=1)))

    def test_report_text(self):
        self.assertIn("topilmadi", weekly_report.build_report([]))
        text = weekly_report.build_report([(1, "A", "Havola", "auto_deleted", 90, 0), (2, "B", "APK", "alerted", 85, 0)])
        self.assertIn("<b>2</b> ta (2 ta chatda)", text)
        self.assertIn("Avtomatik o‘chirildi: <b>1</b>", text)

    async def test_sent_once_per_week_and_respects_optout(self):
        durable, api = FakeDurable([1, 2, 3]), AsyncMock(return_value={})
        weekly_report.set_enabled(durable, 3, False)
        self.assertEqual(await weekly_report.send_due_reports(api, durable, lambda owner: [], MONDAY_11), 2)
        self.assertEqual(await weekly_report.send_due_reports(api, durable, lambda owner: [], MONDAY_11), 0)
        self.assertEqual(sorted(call.args[1]["chat_id"] for call in api.await_args_list), [1, 2])

    async def test_blocked_user_is_skipped(self):
        durable = FakeDurable([1, 2])
        api = AsyncMock(side_effect=[TelegramAPIError("403 blocked"), {}])
        self.assertEqual(await weekly_report.send_due_reports(api, durable, lambda owner: [], MONDAY_11), 1)


if __name__ == "__main__":
    unittest.main()
