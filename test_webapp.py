"""Mini App: initData signature checks, API gatekeeping and owner-scoped backend data."""
import hashlib
import hmac
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from urllib.parse import urlencode

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

import main
import webapp

TOKEN = "123456:TEST_token_value_abcdefghijk"


def signed(user_id=42, auth_date=None, token=TOKEN, **extra):
    fields = {"auth_date": str(int(auth_date if auth_date is not None else time.time())),
              "query_id": "AAE", "user": json.dumps({"id": user_id, "first_name": "Ali", "language_code": "uz"}), **extra}
    check = "\n".join(f"{k}={v}" for k, v in sorted(fields.items()))
    secret = hmac.new(b"WebAppData", token.encode(), hashlib.sha256).digest()
    fields["hash"] = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    return urlencode(fields)


class InitDataTests(unittest.TestCase):
    def test_valid_data_returns_user(self):
        self.assertEqual(webapp.verify_init_data(signed(7), TOKEN)["id"], 7)

    def test_signed_extra_fields_are_part_of_the_check(self):
        self.assertEqual(webapp.verify_init_data(signed(7, signature="abc"), TOKEN)["id"], 7)

    def test_tampered_user_is_rejected(self):
        raw = signed(7).replace("%22id%22%3A+7", "%22id%22%3A+8")
        self.assertNotEqual(raw, signed(7))
        with self.assertRaises(webapp.InitDataError):
            webapp.verify_init_data(raw, TOKEN)

    def test_other_bot_token_is_rejected(self):
        with self.assertRaises(webapp.InitDataError):
            webapp.verify_init_data(signed(7, token="999:other_token_value_xxxxxxxxxx"), TOKEN)

    def test_expired_and_missing_data_are_rejected(self):
        for raw in (signed(7, auth_date=time.time() - 2 * 86400), "", "hash=abc", signed(7) + "&user=x"):
            with self.subTest(raw=raw[:30]), self.assertRaises(webapp.InitDataError):
                webapp.verify_init_data(raw, TOKEN)


class FakeBackend:
    channel_url = "https://t.me/qalqon_ai1"

    def __init__(self, subscription="member"):
        self.sub = subscription
        self.calls = []
        self.langs = {}

    def hint_language(self, owner, code):
        pass

    def language(self, owner):
        return self.langs.get(owner, "uz")

    def set_language(self, owner, lang):
        self.langs[owner] = lang

    async def subscription(self, owner):
        return self.sub

    async def state(self, owner):
        return {"connected": True, "settings": {"auto": False}}

    async def set_setting(self, owner, key, enabled):
        self.calls.append(("set", owner, key, enabled))
        if key == "weekly":
            raise webapp.NotConnected("database")

    async def history(self, owner):
        return {"enabled": True, "chats": [{"owner": owner}]}

    async def clear_history(self, owner):
        self.calls.append(("clear", owner))

    async def scan(self, owner, text):
        return {"level": "none", "owner": owner}

    async def report(self, owner, days):
        return {"days": days}

    async def groups(self, owner):
        return []

    async def set_group_mode(self, owner, chat_id, mode):
        return chat_id == 5

    async def media(self, owner, token):
        raise web.HTTPNotFound()

    async def recovery_list(self, owner):
        return {"available": True, "chats": [], "owner": owner}

    async def recovery_restore(self, owner, chat, code):
        if code != "right":
            raise webapp.UserError("Tiklash kodi noto‘g‘ri.")
        return {"status": "promoted", "owner": owner, "chat": chat}


class ApiTests(unittest.IsolatedAsyncioTestCase):
    async def client(self, backend):
        app = web.Application()
        page = Path(tempfile.mkdtemp()) / "page.html"
        page.write_text("<!doctype html><title>x</title>")
        webapp.register(app, backend, TOKEN, page)
        client = TestClient(TestServer(app))
        await client.start_server()
        self.addAsyncCleanup(client.close)
        return client

    async def test_page_has_frame_policy(self):
        client = await self.client(FakeBackend())
        response = await client.get("/app")
        self.assertEqual(response.status, 200)
        self.assertIn("frame-ancestors https://web.telegram.org", response.headers["Content-Security-Policy"])

    async def test_requests_without_valid_init_data_are_refused(self):
        client = await self.client(FakeBackend())
        for headers in ({}, {"X-Telegram-Init-Data": "hash=" + "0" * 64}):
            response = await client.get("/app/api/state", headers=headers)
            self.assertEqual(response.status, 401)

    async def test_owner_comes_only_from_signed_data(self):
        backend = FakeBackend()
        client = await self.client(backend)
        response = await client.post("/app/api/scan", json={"text": "salom", "owner": 1}, headers={"X-Telegram-Init-Data": signed(42)})
        self.assertEqual((await response.json())["owner"], 42)
        response = await client.get("/app/api/history", headers={"X-Telegram-Init-Data": signed(43)})
        self.assertEqual((await response.json())["chats"][0]["owner"], 43)

    async def test_channel_gate_blocks_data_but_not_privacy_actions(self):
        backend = FakeBackend("not_member")
        client = await self.client(backend)
        headers = {"X-Telegram-Init-Data": signed(42)}
        state = await (await client.get("/app/api/state", headers=headers)).json()
        self.assertEqual(state["subscription"], "not_member")
        self.assertNotIn("settings", state)
        self.assertEqual((await client.get("/app/api/history", headers=headers)).status, 403)
        self.assertEqual((await client.put("/app/api/settings", json={"key": "auto", "enabled": True}, headers=headers)).status, 403)
        self.assertEqual((await client.put("/app/api/settings", json={"key": "history", "enabled": False}, headers=headers)).status, 200)
        self.assertEqual((await client.delete("/app/api/history", headers=headers)).status, 200)
        self.assertIn(("clear", 42), backend.calls)

    async def test_invalid_input_is_rejected(self):
        client = await self.client(FakeBackend())
        headers = {"X-Telegram-Init-Data": signed(42)}
        for path, body in (("settings", {"key": "admin", "enabled": True}), ("settings", {"key": "auto", "enabled": "yes"}),
                           ("lang", {"lang": "en"}), ("groups", {"chat_id": "5", "mode": "all"})):
            response = await client.put("/app/api/" + path, json=body, headers=headers)
            self.assertEqual(response.status, 400, path)
        self.assertEqual((await client.post("/app/api/scan", json={"text": "x" * 5000}, headers=headers)).status, 400)
        self.assertEqual((await client.put("/app/api/groups", json={"chat_id": 6, "mode": "off"}, headers=headers)).status, 403)
        self.assertEqual((await client.put("/app/api/groups", json={"chat_id": 5, "mode": "off"}, headers=headers)).status, 200)

    async def test_recovery_works_without_channel_subscription(self):
        client = await self.client(FakeBackend("not_member"))
        headers = {"X-Telegram-Init-Data": signed(42)}
        self.assertEqual((await (await client.get("/app/api/recovery", headers=headers)).json())["owner"], 42)
        response = await client.post("/app/api/recovery", json={"action": "restore", "chat": -100, "code": "right"}, headers=headers)
        self.assertEqual((await response.json())["status"], "promoted")
        response = await client.post("/app/api/recovery", json={"action": "restore", "chat": -100, "code": "bad"}, headers=headers)
        self.assertEqual(response.status, 422)
        self.assertEqual((await response.json())["message"], "Tiklash kodi noto‘g‘ri.")
        for body in ({"action": "restore", "chat": "-100", "code": "x"}, {"action": "drop"}, {"action": "connect", "chat": "@a", "mode": "all"}):
            self.assertEqual((await client.post("/app/api/recovery", json=body, headers=headers)).status, 400)

    async def test_avatar_route_rejects_non_numeric_ids(self):
        client = await self.client(FakeBackend())
        response = await client.get("/app/api/avatar/-5", headers={"X-Telegram-Init-Data": signed(42)})
        self.assertEqual(response.status, 404)

    async def test_missing_storage_is_reported_as_not_connected(self):
        client = await self.client(FakeBackend())
        response = await client.put("/app/api/settings", json={"key": "weekly", "enabled": True},
                                    headers={"X-Telegram-Init-Data": signed(42)})
        self.assertEqual(response.status, 409)
        self.assertEqual((await response.json())["message"], "database")


class BackendTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = main.Store(Path(self.directory.name) / "state.sqlite")
        self.history = main.TemporaryMessageHistory()
        patcher = patch.object(main, "DELETED_HISTORY", self.history)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.backend = main.MiniAppBackend(session=None, store=self.store)

    def tearDown(self):
        self.store.db.close()
        self.directory.cleanup()

    async def test_scan_reports_level_and_translated_reasons(self):
        result = await self.backend.scan(42, "Akkauntingiz blok! Kodni yubor: http://192.168.1.5/login")
        self.assertIn(result["level"], {"high", "mid"})
        self.assertIn("192.168.1.5", result["hosts"])
        with patch.object(main.LANGUAGES, "get", return_value="ru"):
            russian = await self.backend.scan(42, "http://192.168.1.5/login")
        self.assertTrue(any("IP" in reason for reason in russian["reasons"]))
        self.assertEqual((await self.backend.scan(42, "salom, qalaysan"))["level"], "none")

    async def test_report_counts_only_the_owners_events(self):
        now = time.time()
        self.store.record_security_event(42, "c", 1, "Aziz", "APK", "auto_deleted", 90)
        self.store.record_security_event(42, "c", 2, "Vali", "Havola", "alerted", 40)
        self.store.record_security_event(7, "c", 3, "Begona", "Havola", "alerted", 40)
        report = await self.backend.report(42, 7)
        self.assertEqual(report["total"], 2)
        self.assertEqual(sum(report["counts"]), 2)
        self.assertEqual(report["deleted"], 1)
        self.assertEqual({c["key"] for c in report["categories"]}, {"apk", "link"})
        self.assertNotIn("Begona", [c["name"] for c in report["chats"]])
        self.assertLess(report["first_day"], now)

    async def test_history_is_grouped_by_chat_and_owner_scoped(self):
        self.store.set_history(42, True)
        message = {"chat": {"id": 9}, "message_id": 1, "date": 100, "from": {"first_name": "Aziz"}, "text": "pul yubor"}
        self.history.remember(42, "c", message)
        self.history.remember(7, "c", {**message, "chat": {"id": 10}})
        self.history.mark_deleted(42, "c", 9, [1])
        self.history.mark_deleted(7, "c", 10, [1])
        data = await self.backend.history(42)
        self.assertEqual([chat["name"] for chat in data["chats"]], ["Aziz"])
        self.assertEqual(data["chats"][0]["messages"][0]["text"], "pul yubor")
        self.assertEqual((await self.backend.history(43))["enabled"], False)

    async def test_history_switch_off_wipes_saved_copies(self):
        self.store.set_history(42, True)
        self.history.remember(42, "c", {"chat": {"id": 9}, "message_id": 1, "from": {}, "text": "x"})
        await self.backend.set_setting(42, "history", False)
        self.assertFalse(self.store.history_enabled(42))
        self.assertEqual(self.history.items, {})

    async def test_history_needs_a_business_connection(self):
        with self.assertRaises(webapp.NotConnected):
            await self.backend.set_setting(42, "history", True)

    async def test_avatar_only_for_chats_in_the_owners_history(self):
        self.store.set_history(42, True)
        self.history.remember(42, "c", {"chat": {"id": 9}, "message_id": 1, "from": {"first_name": "Aziz"}, "text": "x"})
        self.history.mark_deleted(42, "c", 9, [1])
        photos = {"total_count": 1, "photos": [[{"file_id": "small", "width": 160}, {"file_id": "big", "width": 640}]]}
        api = AsyncMock(return_value=photos)
        image = AsyncMock(return_value=(b"\xff\xd8\xffjpeg", "image/jpeg"))
        with patch.object(main, "api", api), patch.object(main, "telegram_image", image):
            with self.assertRaises(web.HTTPNotFound):
                await self.backend.avatar(42, 10)          # not in this owner's history
            with self.assertRaises(web.HTTPNotFound):
                await self.backend.avatar(7, 9)            # someone else's history
            self.assertEqual(await self.backend.avatar(42, 9), (b"\xff\xd8\xffjpeg", "image/jpeg"))
            await self.backend.avatar(42, 9)               # served from cache
        api.assert_awaited_once_with(None, "getUserProfilePhotos", {"user_id": 9, "limit": 1})
        self.assertEqual(image.await_args.args[1], "small")

    async def test_hidden_profile_photo_falls_back_to_initials(self):
        self.store.set_history(42, True)
        self.history.remember(42, "c", {"chat": {"id": 9}, "message_id": 1, "from": {}, "text": "x"})
        self.history.mark_deleted(42, "c", 9, [1])
        with patch.object(main, "api", AsyncMock(return_value={"total_count": 0, "photos": []})):
            with self.assertRaises(web.HTTPNotFound):
                await self.backend.avatar(42, 9)

    async def test_group_mode_requires_fresh_admin_check(self):
        rules = main.group_rules.GroupRules(self.store.db)
        rules.remember_group(-100, "Mahalla")
        with patch.object(main, "GROUP_RULES", rules), \
                patch.object(main, "api", AsyncMock(return_value={"status": "member"})):
            self.assertFalse(await self.backend.set_group_mode(42, -100, "off"))
            self.assertEqual(await self.backend.groups(42), [])
        with patch.object(main, "GROUP_RULES", rules), \
                patch.object(main, "api", AsyncMock(return_value={"status": "administrator"})):
            self.assertTrue(await self.backend.set_group_mode(42, -100, "off"))
            self.assertEqual((await self.backend.groups(42))[0]["mode"], "off")


class RecoveryBackendTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from test_recovery import CHAT, OWNER, FakeTelegram, SqliteDb
        self.chat, self.owner = CHAT, OWNER
        self.directory = tempfile.TemporaryDirectory()
        self.store = main.Store(Path(self.directory.name) / "state.sqlite")
        durable = main.PostgresMessageHistory.__new__(main.PostgresMessageHistory)
        durable._execute = SqliteDb()
        self.telegram = FakeTelegram()
        async def call(session, method, payload):
            return await self.telegram(method, payload)

        import safety
        for patcher in (patch.object(main, "DELETED_HISTORY", durable),
                        patch.object(main, "SAFETY", safety.Safety(self.store.db)),
                        patch.object(main, "api", AsyncMock(side_effect=call))):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.backend = main.MiniAppBackend(session=None, store=self.store)

    async def asyncTearDown(self):
        self.store.db.close()
        self.directory.cleanup()

    async def test_connect_restore_and_translated_errors(self):
        result = await self.backend.recovery_connect(self.owner, "https://t.me/kanal", "basic")
        self.assertEqual(result["chat"], self.chat)
        listed = await self.backend.recovery_list(self.owner)
        self.assertEqual([c["title"] for c in listed["chats"]], ["Mening kanalim"])
        self.telegram.members[self.owner] = "member"
        self.assertEqual(await self.backend.recovery_restore(self.owner, self.chat, result["code"]), {"status": "promoted"})
        with self.assertRaisesRegex(webapp.UserError, "noto‘g‘ri"):
            await self.backend.recovery_restore(self.owner, self.chat, "wrong")
        with patch.object(main.LANGUAGES, "get", return_value="ru"), self.assertRaisesRegex(webapp.UserError, "Неверный"):
            await self.backend.recovery_restore(self.owner, self.chat, "wrong")

    async def test_backup_key_from_app(self):
        await self.backend.recovery_connect(self.owner, str(self.chat), "full")
        key = (await self.backend.recovery_backup(self.owner, self.chat, True))["key"]
        self.telegram.members[20] = "left"
        result = await self.backend.recovery_use_backup(20, key)
        self.assertEqual(result, {"status": "invite", "invite": "https://t.me/+invite"})

    async def test_recovery_pdf_sends_a_document(self):
        import main as m
        with patch.object(m, "send_secret_document", AsyncMock()) as doc:
            await self.backend.recovery_pdf(self.owner, "key", "Test kanal", "QALQON_" + "Ab3" * 12)
            self.assertEqual(doc.await_args.args[4], "QALQON_" + "Ab3" * 12)      # secret
            self.assertEqual(doc.await_args.args[3], m.i18n.t("pdf_key_title", "uz"))  # title
        for kind, secret in (("bad", "QALQON_abcdefgh"), ("key", "has spaces!!")):
            with self.assertRaises(ValueError):
                await self.backend.recovery_pdf(self.owner, kind, "t", secret)

    async def test_bot_chat_connect_also_sends_a_pdf(self):
        import channel_recovery as rec
        sent = []

        async def call(method, payload):
            sent.append((method, payload))
            return await self.telegram(method, payload) if method != "__pdf__" else {}

        update = {"callback_query": {"id": "q", "data": f"recover:basic:{self.chat}", "from": {"id": self.owner},
                                     "message": {"chat": {"id": self.owner}}}}
        self.assertTrue(await rec.handle_core(update, call, main.DELETED_HISTORY._execute))
        pdf = next(p for m, p in sent if m == "__pdf__")
        self.assertEqual(pdf["title"], "Qalqon tiklash kodi")
        self.assertTrue(pdf["secret"])

    async def test_telegram_refusal_becomes_a_readable_error(self):
        main.api.side_effect = main.TelegramAPIError("chat not found")
        with self.assertRaisesRegex(webapp.UserError, "Telegram"):
            await self.backend.recovery_connect(self.owner, "@yoq_kanal", "basic")


class SafetyBackendTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import safety
        self.directory = tempfile.TemporaryDirectory()
        self.store = main.Store(Path(self.directory.name) / "s.sqlite")
        self.store.save_connection({"id": "c", "user": {"id": 42}, "user_chat_id": 42, "is_enabled": True})
        self.sent = []

        async def call(session, method, payload=None):
            payload = payload or {}
            self.sent.append((method, payload))
            if method == "getBusinessConnection":
                return {"id": "c", "user": {"id": 42}, "user_chat_id": 42, "is_enabled": True,
                        "rights": {"can_delete_all_messages": True, "can_reply": False}}
            if method == "getChat":
                return {"id": payload.get("chat_id"), "first_name": "Vali"}
            return {}

        for patcher in (patch.object(main, "SAFETY", safety.Safety(self.store.db)),
                        patch.object(main, "GROUP_RULES", None),
                        patch.object(main, "api", AsyncMock(side_effect=call))):
            patcher.start(); self.addCleanup(patcher.stop)
        self.backend = main.MiniAppBackend(session=None, store=self.store)

    async def asyncTearDown(self):
        self.store.db.close(); self.directory.cleanup()

    async def test_checkup_scores_auto_and_self_items(self):
        before = await self.backend.checkup(42)
        self.assertEqual(before["total"], 7)
        self.assertTrue(any(it["key"] == "connected" and it["done"] for it in before["items"]))
        self.assertFalse(next(it for it in before["items"] if it["key"] == "twofa")["done"])
        after = await self.backend.set_checkup(42, "twofa", True)
        self.assertGreater(after["score"], before["score"])
        self.assertTrue(next(it for it in after["items"] if it["key"] == "twofa")["done"])
        with self.assertRaises(ValueError):
            await self.backend.set_checkup(42, "nope", True)

    async def test_trusted_invite_and_removal(self):
        self.assertEqual((await self.backend.trusted(42))["has"], False)
        result = await self.backend.set_trusted(42, 77)
        self.assertEqual(result["status"], "pending")      # from trusted()
        self.assertTrue(result["delivered"])               # contact reachable in this test
        self.assertEqual(result["name"], "Vali")
        self.assertTrue(any(m == "sendMessage" and p["chat_id"] == 77 for m, p in self.sent))
        self.assertEqual(main.SAFETY.active_guardians(42), [])      # not confirmed
        self.assertTrue(main.SAFETY.activate_trusted(42, 77))
        self.assertEqual(main.SAFETY.active_guardians(42), [77])
        self.assertEqual((await self.backend.clear_trusted(42))["has"], False)

    async def test_contact_picker_opens_native_chooser(self):
        await self.backend.trusted_picker(42)
        kb = next(p["reply_markup"]["keyboard"] for m, p in self.sent if m == "sendMessage" and "keyboard" in p.get("reply_markup", {}))
        self.assertIn("request_users", kb[0][0])
        self.assertEqual(kb[0][0]["request_users"]["request_id"], main.TRUST_REQUEST_ID)

    async def test_shared_contact_registers_as_trusted(self):
        message = {"chat": {"id": 42, "type": "private"}, "from": {"id": 42},
                   "users_shared": {"request_id": main.TRUST_REQUEST_ID, "users": [{"user_id": 88, "first_name": "Do‘st"}]}}
        self.assertTrue(await main.handle_shared_trusted_contact(None, message))
        entry = main.SAFETY.trusted(42)
        self.assertEqual(entry, {"contact": 88, "status": "pending"})
        self.assertTrue(any(m == "sendMessage" and p.get("chat_id") == 88 for m, p in self.sent))

    async def test_shared_contact_wrong_request_id_ignored(self):
        message = {"chat": {"id": 42, "type": "private"}, "from": {"id": 42},
                   "users_shared": {"request_id": 1, "user_ids": [88]}}
        self.assertFalse(await main.handle_shared_trusted_contact(None, message))
        self.assertIsNone(main.SAFETY.trusted(42))

    async def test_cannot_trust_self(self):
        with self.assertRaises(webapp.UserError):
            await self.backend.set_trusted(42, 42)

    async def test_unreachable_contact_gets_a_forward_link(self):
        # The contact has not started the bot: delivery of the confirmation fails,
        # but the owner still gets a shareable invite link and the contact stays pending.
        async def call(session, method, payload=None):
            payload = payload or {}
            self.sent.append((method, payload))
            if method == "sendMessage" and payload.get("chat_id") == 77:
                raise main.TelegramAPIError("bot was blocked")   # contact has not started the bot
            if method == "getChat":
                return {"id": payload.get("chat_id"), "first_name": "Onam"}
            return {}
        main.BOT_USERNAME = "Qalqonn_bot"
        main.api.side_effect = call
        result = await self.backend.set_trusted(42, 77)
        self.assertFalse(result["delivered"])
        self.assertEqual(main.SAFETY.trusted(42), {"contact": 77, "status": "pending"})
        share = next(p for m, p in self.sent if m == "sendMessage" and p.get("chat_id") == 42 and "t.me/Qalqonn_bot?start=trust_42" in p.get("text", ""))
        self.assertIn("inline_keyboard", share["reply_markup"])

    async def test_deep_link_start_delivers_confirmation(self):
        main.SAFETY.set_trusted(42, 88, "pending")
        self.assertTrue(await main.handle_trust_start(main.api, 88, 42))
        self.assertTrue(any(m == "sendMessage" and p.get("chat_id") == 88 and "inline_keyboard" in p.get("reply_markup", {}) for m, p in self.sent))


if __name__ == "__main__":
    unittest.main()
