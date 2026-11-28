"""Group link policy: trusted domains, modes, admin-only commands, admin exemption."""
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

import group_rules
import main


def group_message(text, sender=5, message_id=1, **extra):
    return {"message_id": message_id, "chat": {"id": -100, "type": "supergroup"}, "from": {"id": sender}, "text": text, **extra}


class PolicyTests(unittest.TestCase):
    def test_domain_normalization(self):
        self.assertEqual(group_rules.normalize_domain("https://WWW.Example.com/path"), "example.com")
        self.assertEqual(group_rules.normalize_domain("bad domain"), "")
        self.assertEqual(group_rules.normalize_domain("localhost"), "")

    def test_trusted_matches_subdomains_only(self):
        self.assertTrue(group_rules.is_trusted("m.youtube.com", {"youtube.com"}))
        self.assertFalse(group_rules.is_trusted("evilyoutube.com", {"youtube.com"}))

    def test_modes(self):
        safe = group_message("https://example.com")
        short = group_message("https://bit.ly/abc")
        self.assertEqual(main.group_moderation_reason(safe), "havola")
        self.assertEqual(main.group_moderation_reason(safe, ("all", {"example.com"})), "")
        self.assertEqual(main.group_moderation_reason(safe, ("suspicious", set())), "")
        self.assertEqual(main.group_moderation_reason(short, ("suspicious", set())), "shubhali havola")
        self.assertEqual(main.group_moderation_reason(short, ("off", set())), "")
        apk = group_message("", document={"file_name": "a.apk"})
        self.assertEqual(main.group_moderation_reason(apk, ("off", set())), "APK fayl")

    def test_rules_persist_and_mirror(self):
        db = sqlite3.connect(":memory:")
        durable = type("D", (), {"statements": [], "_execute": lambda self, st: self.statements.extend(st) or []})()
        rules = group_rules.GroupRules(db, durable)
        group_rules.apply_command(rules, -100, "/ruxsat youtube.com")
        group_rules.apply_command(rules, -100, "/havola shubhali")
        self.assertEqual(rules.get(-100), ("suspicious", {"youtube.com"}))
        self.assertTrue(any("qalqon_group_rules" in sql for sql, _ in durable.statements))
        group_rules.apply_command(rules, -100, "/ruxsat_ochir youtube.com")
        self.assertEqual(rules.get(-100), ("suspicious", set()))


class GroupFlowTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.rules = group_rules.GroupRules(sqlite3.connect(":memory:"))
        patcher = patch.object(main, "GROUP_RULES", self.rules)
        patcher.start()
        self.addCleanup(patcher.stop)

    def api_with_status(self, status):
        async def call(session, method, payload):
            return {"status": status} if method == "getChatMember" else {"message_id": 9}
        return AsyncMock(side_effect=call)

    async def test_non_admin_cannot_change_policy(self):
        api = self.api_with_status("member")
        with patch.object(main, "api", api):
            await main.moderate_group_message(None, group_message("/ruxsat evil.com"))
        self.assertEqual(self.rules.get(-100), ("all", set()))
        self.assertIn("faqat guruh adminlari", api.await_args.args[2]["text"])

    async def test_admin_changes_policy_and_command_is_not_deleted(self):
        api = self.api_with_status("administrator")
        with patch.object(main, "api", api):
            await main.moderate_group_message(None, group_message("/ruxsat example.com"))
        self.assertEqual(self.rules.get(-100), ("all", {"example.com"}))
        self.assertNotIn("deleteMessage", [c.args[1] for c in api.await_args_list])

    async def test_admin_links_allowed_but_admin_apk_still_removed(self):
        api = self.api_with_status("administrator")
        with patch.object(main, "api", api):
            await main.moderate_group_message(None, group_message("https://example.com", message_id=2))
            self.assertNotIn("deleteMessage", [c.args[1] for c in api.await_args_list])
            await main.moderate_group_message(None, group_message("", message_id=3, document={"file_name": "x.apk"}))
            self.assertIn("deleteMessage", [c.args[1] for c in api.await_args_list])

    async def test_member_link_removed_and_admin_lookup_cached(self):
        api = self.api_with_status("member")
        with patch.object(main, "api", api):
            await main.moderate_group_message(None, group_message("https://example.com", message_id=4))
            await main.moderate_group_message(None, group_message("https://example.org", message_id=5))
        methods = [c.args[1] for c in api.await_args_list]
        self.assertEqual(methods.count("deleteMessage"), 2)
        self.assertEqual(methods.count("getChatMember"), 1)


if __name__ == "__main__":
    unittest.main()
