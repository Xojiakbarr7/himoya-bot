"""Suspicious-stranger warnings: id frontier, impersonation, renames, cooldown, wiring."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import main
import stranger

DAY = 86400
NOW = 1_800_000_000.0
OWNER = 10


def user(uid, first="Timur", last=None, username=None):
    u = {"id": uid, "first_name": first}
    if last:
        u["last_name"] = last
    if username:
        u["username"] = username
    return u


class StrangerGuardTests(unittest.TestCase):
    def setUp(self):
        self.g = stranger.StrangerGuard(sqlite3.connect(":memory:"))
        # frontier: 40 days ago the newest id was 7.0e9, 10 days ago 7.5e9
        self.g.observe(7_000_000_000, NOW - 40 * DAY)
        self.g.observe(7_500_000_000, NOW - 10 * DAY)

    def kinds(self, reasons):
        return [k for k, _ in reasons]

    def test_frontier_windows(self):
        self.assertEqual(self.g.younger_than(7_600_000_000, NOW), 30)   # above the newest id seen 10 days ago -> younger than ~30 days
        self.assertIsNone(self.g.younger_than(6_000_000_000, NOW))
        self.g.observe(7_700_000_000, NOW - 6 * DAY)
        self.assertEqual(self.g.younger_than(7_800_000_000, NOW), 7)
        self.g.observe(5, NOW)  # a smaller id never lowers today's maximum
        self.assertEqual(self.g.db.execute("SELECT COUNT(*) FROM qalqon_id_frontier").fetchone()[0], 4)

    def test_new_account_first_contact_alerts_once(self):
        r = self.g.check(OWNER, user(7_900_000_000), NOW)
        self.assertEqual(self.kinds(r), [stranger.NEW_ACCOUNT, stranger.FIRST_CONTACT])
        self.assertEqual(self.g.check(OWNER, user(7_900_000_000), NOW + 60), [])  # cooldown + no longer first

    def test_old_account_first_contact_is_quiet(self):
        self.assertEqual(self.g.check(OWNER, user(1_000_000, "Ali"), NOW), [])

    def test_exact_name_copy_of_a_contact_alerts_even_for_old_account(self):
        self.g.check(OWNER, user(1_000, "Timur"), NOW)            # the real friend
        r = self.g.check(OWNER, user(2_000, "Тimur"), NOW + 5)     # Cyrillic Т, old id
        self.assertIn(stranger.IMPERSONATION, self.kinds(r))
        self.assertIn((stranger.IMPERSONATION, "Timur"), r)

    def test_near_miss_names_need_a_fresh_account(self):
        self.g.check(OWNER, user(1_000, "Aziz"), NOW)
        self.assertEqual(self.g.check(OWNER, user(2_000, "Aziza"), NOW), [])   # two real friends
        r = self.g.check(OWNER, user(7_900_000_001, "Azizz"), NOW)
        self.assertIn(stranger.IMPERSONATION, self.kinds(r))

    def test_rename_alerts_with_old_name_and_respects_cooldown(self):
        self.g.check(OWNER, user(3_000, "Sardor"), NOW)
        r = self.g.check(OWNER, user(3_000, "Bank xodimi"), NOW + 100)
        self.assertEqual(r, [(stranger.NAME_CHANGED, "Sardor")])
        self.assertEqual(self.g.check(OWNER, user(3_000, "Boshqa nom"), NOW + 200), [])  # within 24h
        r = self.g.check(OWNER, user(3_000, "Yana boshqa"), NOW + DAY + 300)
        self.assertEqual(self.kinds(r), [stranger.NAME_CHANGED])

    def test_username_change_counts(self):
        self.g.check(OWNER, user(4_000, "Nodir", username="nodir_uz"), NOW)
        r = self.g.check(OWNER, user(4_000, "Nodir", username="nodir_support"), NOW + 10)
        self.assertEqual(r, [(stranger.NAME_CHANGED, "@nodir_uz")])

    def test_bots_and_owner_ignored_and_contacts_are_per_owner(self):
        self.assertEqual(self.g.check(OWNER, {**user(7_900_000_002), "is_bot": True}, NOW), [])
        self.assertEqual(self.g.check(OWNER, user(OWNER), NOW), [])
        self.g.check(OWNER, user(1_000, "Timur"), NOW)
        self.assertEqual(self.g.check(99, user(2_000, "Timur"), NOW), [])  # another owner has no "Timur"

    def test_setting_defaults_on_and_toggles(self):
        self.assertTrue(self.g.enabled(OWNER))
        self.g.set_enabled(OWNER, False)
        self.assertFalse(self.g.enabled(OWNER))
        self.g.set_enabled(OWNER, True)
        self.assertTrue(self.g.enabled(OWNER))

    def test_alert_text_escapes_names(self):
        text = main.stranger_alert_text(user(5, "<b>x</b>", username="a"), [(stranger.IMPERSONATION, "<i>T</i>"), (stranger.NEW_ACCOUNT, "7")], "uz")
        self.assertNotIn("<b>x</b>", text)
        self.assertIn("&lt;i&gt;T&lt;/i&gt;", text)
        self.assertIn("7 kundan", text)
        self.assertIn("подозрительн", main.stranger_alert_text(user(5), [(stranger.FIRST_CONTACT, "")], "ru"))


class StrangerWiringTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = main.Store(Path(self.temp.name) / "s.sqlite3")
        self.store.save_connection({"id": "c", "user": {"id": OWNER}, "user_chat_id": OWNER, "is_enabled": True})
        self.guard = stranger.StrangerGuard(self.store.db)
        self.api = AsyncMock(return_value={})
        self.patches = [patch.object(main, "api", self.api), patch.object(main, "STRANGER", self.guard),
                        patch.object(main, "SUBSCRIPTION_GATE", main.SubscriptionGate("")),
                        patch.object(main, "DELETED_HISTORY", main.TemporaryMessageHistory())]
        for p in self.patches:
            p.start()

    async def asyncTearDown(self):
        for p in self.patches:
            p.stop()
        self.store.db.close()
        self.temp.cleanup()

    def update(self, uid, name, text="Assalomu aleykum yaxshimisan", key="business_message"):
        return {"update_id": 1, key: {"message_id": 1, "business_connection_id": "c",
                                      "chat": {"id": uid, "type": "private"}, "from": user(uid, name), "text": text}}

    def sent(self):
        return [c.args[2] for c in self.api.await_args_list if c.args[1] == "sendMessage"]

    async def test_fake_copy_of_a_contact_warns_the_owner_with_off_button(self):
        await main.process_update(None, self.store, self.update(1_000, "Timur"))
        self.assertEqual(self.sent(), [])
        await main.process_update(None, self.store, self.update(2_000, "Timur"))
        [alert] = self.sent()
        self.assertEqual(alert["chat_id"], OWNER)
        self.assertIn("Timur", alert["text"])
        self.assertEqual(alert["reply_markup"]["inline_keyboard"][0][0]["callback_data"], "stranger:off")

    async def test_disabled_owner_and_outgoing_and_edits_stay_quiet(self):
        self.guard.set_enabled(OWNER, False)
        await main.process_update(None, self.store, self.update(1_000, "Timur"))
        await main.process_update(None, self.store, self.update(2_000, "Timur"))
        self.guard.set_enabled(OWNER, True)
        await main.process_update(None, self.store, self.update(3_000, "Timur", key="edited_business_message"))
        self.assertEqual(self.sent(), [])

    async def test_off_button_disables(self):
        await main.process_update(None, self.store, {"update_id": 2, "callback_query": {
            "id": "q", "from": {"id": OWNER}, "data": "stranger:off", "message": {"message_id": 5, "chat": {"id": OWNER}}}})
        self.assertFalse(self.guard.enabled(OWNER))

    async def test_every_update_feeds_the_frontier(self):
        await main.process_update(None, self.store, self.update(8_123_000_000, "Yangi"))
        row = self.guard.db.execute("SELECT MAX(max_id) FROM qalqon_id_frontier").fetchone()
        self.assertEqual(row[0], 8_123_000_000)


if __name__ == "__main__":
    unittest.main()
