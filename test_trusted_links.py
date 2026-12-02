"""Trusted link domains: strict matching, validation, and Business-chat wiring."""
import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import main
import trusted_links as tl
import webapp

OWNER = 10


class NormalizeAndMatchTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(tl.normalize("https://www.YouTube.com/watch?v=1"), "youtube.com")
        self.assertEqual(tl.normalize("instagram.com"), "instagram.com")
        self.assertEqual(tl.normalize("m.youtube.com/"), "m.youtube.com")
        self.assertEqual(tl.normalize("kun.uz"), "kun.uz")
        self.assertEqual(tl.normalize("пример.рф"), "xn--e1afmkfd.xn--p1ai")

    def test_rejects(self):
        for value, code in [("", "empty"), ("youtube", "invalid"), ("1.2.3.4", "ip"), ("bit.ly", "shortener"),
                            ("https://bit.ly/x", "shortener"), ("com.uz", "suffix"), ("github.io", "suffix"),
                            ("exa mple.com", "invalid"), ("-bad.com", "invalid")]:
            with self.assertRaises(tl.InvalidDomain) as ctx:
                tl.normalize(value)
            self.assertEqual(ctx.exception.code, code, value)

    def test_match_only_on_label_boundaries(self):
        d = ["youtube.com"]
        self.assertTrue(tl.matches("youtube.com", d))
        self.assertTrue(tl.matches("www.youtube.com", d))
        self.assertTrue(tl.matches("m.youtube.com", d))
        self.assertFalse(tl.matches("youtube.com.evil.xyz", d))
        self.assertFalse(tl.matches("evilyoutube.com", d))
        self.assertFalse(tl.matches("youtube.co", d))
        self.assertFalse(tl.matches("", d))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.links = tl.TrustedLinks(sqlite3.connect(":memory:"))

    def test_add_remove_dedupe_per_owner(self):
        self.assertEqual(self.links.add(OWNER, "https://www.youtube.com/x"), "youtube.com")
        self.links.add(OWNER, "youtube.com")
        self.links.add(OWNER, "instagram.com")
        self.assertEqual(self.links.domains(OWNER), ["instagram.com", "youtube.com"])
        self.assertEqual(self.links.domains(99), [])
        self.links.remove(OWNER, "www.youtube.com")
        self.assertEqual(self.links.domains(OWNER), ["instagram.com"])
        self.assertIsNone(self.links.predicate(99))
        self.assertTrue(self.links.predicate(OWNER)("www.instagram.com"))

    def test_limit(self):
        for i in range(tl.MAX_DOMAINS):
            self.links.add(OWNER, f"site{i}.com")
        with self.assertRaises(tl.InvalidDomain) as ctx:
            self.links.add(OWNER, "one-more.com")
        self.assertEqual(ctx.exception.code, "limit")


def msg(text, **extra):
    return {"message_id": 1, "chat": {"id": 20, "type": "private"}, "from": {"id": 20, "first_name": "Ali"}, "text": text, **extra}


class AnalyzeTests(unittest.TestCase):
    trusted = staticmethod(lambda host: tl.matches(host, ["youtube.com"]))

    def test_trusted_link_alone_is_quiet(self):
        self.assertIsNotNone(main.analyze(msg("https://www.youtube.com/watch?v=1")))
        self.assertIsNone(main.analyze(msg("https://www.youtube.com/watch?v=1"), self.trusted))

    def test_other_links_still_checked(self):
        r = main.analyze(msg("https://youtube.com/a va https://bit.ly/x"), self.trusted)
        self.assertEqual([l["host"] for l in r["links"]], ["bit.ly"])
        r = main.analyze(msg("https://youtube.com.evil.xyz/login"), self.trusted)
        self.assertEqual(len(r["links"]), 1)

    def test_scam_phrase_and_apk_still_flagged(self):
        r = main.analyze(msg("https://youtube.com/a sms kodni yuboring"), self.trusted)
        self.assertIsNotNone(r)
        self.assertEqual(r["links"], [])
        apk = main.analyze(msg("", document={"file_name": "video.apk"}), self.trusted)
        self.assertGreaterEqual(apk["score"], 70)

    def test_disguised_text_link_to_trusted_host_is_still_flagged(self):
        text = "https://kun.uz/news"
        m = msg(text, entities=[{"type": "text_link", "offset": 0, "length": len(text), "url": "https://youtube.com/x"}])
        r = main.analyze(m, self.trusted)
        self.assertTrue(r and r["links"])


class WiringTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = main.Store(Path(self.temp.name) / "s.sqlite3")
        self.store.save_connection({"id": "c", "user": {"id": OWNER}, "user_chat_id": OWNER, "is_enabled": True})
        self.links = tl.TrustedLinks(self.store.db)
        self.api = AsyncMock(return_value={})
        self.patches = [patch.object(main, "api", self.api), patch.object(main, "TRUSTED_LINKS", self.links),
                        patch.object(main, "STRANGER", None),
                        patch.object(main, "SUBSCRIPTION_GATE", main.SubscriptionGate("")),
                        patch.object(main, "DELETED_HISTORY", main.TemporaryMessageHistory())]
        for p in self.patches:
            p.start()

    async def asyncTearDown(self):
        for p in self.patches:
            p.stop()
        self.store.db.close()
        self.temp.cleanup()

    def methods(self):
        return [c.args[1] for c in self.api.await_args_list]

    async def business(self, text, uid=1):
        await main.process_update(None, self.store, {"update_id": uid, "business_message": {**msg(text), "message_id": uid, "business_connection_id": "c"}})

    async def test_auto_delete_spares_trusted_links_only(self):
        self.store.set_auto_delete(OWNER, True)
        self.links.add(OWNER, "youtube.com")
        await self.business("https://youtu.be/x https://www.youtube.com/watch?v=1", 1)  # youtu.be is a different domain
        self.assertIn("deleteBusinessMessages", self.methods())
        self.api.reset_mock()
        await self.business("https://www.youtube.com/watch?v=1", 2)
        self.assertEqual(self.methods(), [])

    async def test_plain_link_alert_offers_trust_button_and_callback_adds(self):
        await self.business("https://instagram.com/p/1")
        alert = next(c.args[2] for c in self.api.await_args_list if c.args[1] == "sendMessage")
        button = alert["reply_markup"]["inline_keyboard"][-1][0]
        self.assertEqual(button["callback_data"], "tl:instagram.com")
        await main.process_update(None, self.store, {"update_id": 9, "callback_query": {
            "id": "q", "from": {"id": OWNER}, "data": "tl:instagram.com", "message": {"message_id": 3, "chat": {"id": OWNER}}}})
        self.assertEqual(self.links.domains(OWNER), ["instagram.com"])

    async def test_risky_link_has_no_trust_button(self):
        await self.business("https://bit.ly/x")
        alert = next(c.args[2] for c in self.api.await_args_list if c.args[1] == "sendMessage")
        self.assertFalse(any(b["callback_data"].startswith("tl:") for row in alert["reply_markup"]["inline_keyboard"] for b in row))

    async def test_command_add_list_remove(self):
        await main.handle_command(None, {"chat": {"id": OWNER}, "text": "/ishonchli youtube.com"})
        self.assertEqual(self.links.domains(OWNER), ["youtube.com"])
        await main.handle_command(None, {"chat": {"id": OWNER}, "text": "/ishonchli bit.ly"})
        self.assertIn("Qisqartirilgan", self.api.await_args_list[-1].args[2]["text"])
        await main.handle_command(None, {"chat": {"id": OWNER}, "text": "/ishonchli -youtube.com"})
        self.assertEqual(self.links.domains(OWNER), [])

    async def test_mini_app_backend(self):
        backend = main.MiniAppBackend(session=None, store=self.store)
        r = await backend.links_action(OWNER, "add", "https://www.instagram.com/")
        self.assertEqual(r["domains"], ["instagram.com"])
        self.assertIn("youtube.com", r["suggested"])
        with self.assertRaises(webapp.UserError):
            await backend.links_action(OWNER, "add", "bit.ly")
        r = await backend.links_action(OWNER, "remove", "instagram.com")
        self.assertEqual(r["domains"], [])


if __name__ == "__main__":
    unittest.main()
