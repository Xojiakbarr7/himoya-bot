"""Channel/group recovery core: owner checks, hashed codes, lockouts and backup keys."""
import sqlite3
import time
import unittest

import channel_recovery as rec

OWNER, OTHER, BOT, CHAT = 10, 20, 99, -1001


class SqliteDb:
    """Runs the module's PostgreSQL statements on sqlite; returns the last statement's rows."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")

    def __call__(self, statements):
        rows = []
        for sql, values in statements:
            cursor = self.conn.execute(sql.replace("%s", "?").replace("DOUBLE PRECISION", "REAL"), values)
            rows = cursor.fetchall() if cursor.description else []
        self.conn.commit()
        return rows


class FakeTelegram:
    def __init__(self):
        self.creator = OWNER
        self.members = {OWNER: "creator", OTHER: "left"}
        self.bot_rights = {"status": "administrator", "can_promote_members": True, "can_invite_users": True,
                           "can_post_messages": True, "can_edit_messages": True, "can_delete_messages": True}
        self.calls = []

    async def __call__(self, method, payload):
        self.calls.append((method, payload))
        if method == "getChat":
            return {"id": CHAT, "type": "channel", "title": "Mening kanalim"}
        if method == "getMe":
            return {"id": BOT}
        if method == "getChatAdministrators":
            return [{"status": "creator", "user": {"id": self.creator}}]
        if method == "getChatMember":
            if payload["user_id"] == BOT:
                return self.bot_rights
            return {"status": self.members.get(payload["user_id"], "left")}
        if method == "createChatInviteLink":
            return {"invite_link": "https://t.me/+invite"}
        return True


class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db, self.api = SqliteDb(), FakeTelegram()
        self.db(rec.SCHEMA)

    async def test_connect_stores_only_a_hash_and_lists_the_chat(self):
        result = await rec.connect(self.api, self.db, OWNER, "@kanal", "basic")
        self.assertEqual(result["chat"], CHAT)
        stored = self.db([("SELECT digest, rights FROM qalqon_recovery", ())])[0]
        self.assertNotIn(result["code"], stored[0])
        self.assertEqual(stored[1], '["can_post_messages", "can_edit_messages"]')
        self.assertEqual(rec.list_chats(self.db, OWNER), [{"chat": CHAT, "title": "Mening kanalim", "enabled": True, "backup": False}])
        self.assertEqual(rec.list_chats(self.db, OTHER), [])

    async def test_only_the_creator_can_connect(self):
        self.api.members[OWNER] = "administrator"
        with self.assertRaises(rec.RecoveryError):
            await rec.connect(self.api, self.db, OWNER, CHAT, "full")

    async def test_bot_without_promote_right_is_refused(self):
        self.api.bot_rights["can_promote_members"] = False
        with self.assertRaises(rec.RecoveryError):
            await rec.connect(self.api, self.db, OWNER, CHAT, "full")

    async def test_restore_promotes_or_invites_and_locks_after_wrong_codes(self):
        code = (await rec.connect(self.api, self.db, OWNER, CHAT, "basic"))["code"]
        self.api.members[OWNER] = "member"
        self.assertEqual(await rec.restore(self.api, self.db, OWNER, CHAT, code), {"status": "promoted"})
        self.api.members[OWNER] = "left"
        result = await rec.restore(self.api, self.db, OWNER, CHAT, code)
        self.assertEqual(result, {"status": "invite", "invite": "https://t.me/+invite"})
        for _ in range(5):
            with self.assertRaises(rec.RecoveryError):
                await rec.restore(self.api, self.db, OWNER, CHAT, "wrong")
        with self.assertRaisesRegex(rec.RecoveryError, "15 daqiqa"):
            await rec.restore(self.api, self.db, OWNER, CHAT, code)

    async def test_another_account_cannot_use_the_owners_code(self):
        code = (await rec.connect(self.api, self.db, OWNER, CHAT, "basic"))["code"]
        with self.assertRaises(rec.RecoveryError):
            await rec.restore(self.api, self.db, OTHER, CHAT, code)

    async def test_ownership_change_disables_recovery(self):
        code = (await rec.connect(self.api, self.db, OWNER, CHAT, "basic"))["code"]
        self.api.creator = OTHER
        with self.assertRaises(rec.RecoveryError):
            await rec.restore(self.api, self.db, OWNER, CHAT, code)
        self.assertFalse(rec.list_chats(self.db, OWNER)[0]["enabled"])

    async def test_backup_key_works_once_from_another_account(self):
        await rec.connect(self.api, self.db, OWNER, CHAT, "basic")
        key = await rec.create_backup(self.api, self.db, OWNER, CHAT)
        self.assertTrue(key.startswith("QALQON_"))
        self.assertTrue(rec.list_chats(self.db, OWNER)[0]["backup"])
        self.api.members[OTHER] = "member"
        self.assertEqual((await rec.use_backup(self.api, self.db, OTHER, key))["status"], "promoted")
        with self.assertRaises(rec.RecoveryError):
            await rec.use_backup(self.api, self.db, OTHER, key)
        self.assertFalse(rec.list_chats(self.db, OWNER)[0]["backup"])

    async def test_revoked_or_foreign_backup_keys_are_refused(self):
        await rec.connect(self.api, self.db, OWNER, CHAT, "basic")
        with self.assertRaises(rec.RecoveryError):
            await rec.create_backup(self.api, self.db, OTHER, CHAT)
        key = await rec.create_backup(self.api, self.db, OWNER, CHAT)
        await rec.revoke_backup(self.api, self.db, OWNER, CHAT)
        with self.assertRaises(rec.RecoveryError):
            await rec.use_backup(self.api, self.db, OTHER, key)
        with self.assertRaises(rec.RecoveryError):
            await rec.use_backup(self.api, self.db, OTHER, "not-a-key")

    async def test_backup_attempts_lock_out(self):
        for _ in range(5):
            with self.assertRaises(rec.RecoveryError):
                await rec.use_backup(self.api, self.db, OTHER, "QALQON_guess")
        locked = self.db([("SELECT locked_until FROM qalqon_recovery_backup_attempt WHERE actor=%s", (OTHER,))])[0][0]
        self.assertGreater(locked, time.time())

    def test_chat_references_are_parsed(self):
        self.assertEqual(rec.parse_chat_ref("https://t.me/mening_kanal"), "@mening_kanal")
        self.assertEqual(rec.parse_chat_ref("-1001234"), -1001234)
        with self.assertRaises(rec.RecoveryError):
            rec.parse_chat_ref("hello world")

    async def test_chat_flow_still_sends_code_through_the_bot(self):
        sent = []

        async def api(method, payload):
            if method == "sendMessage":
                sent.append(payload["text"])
                return {}
            return await self.api(method, payload)

        update = {"callback_query": {"id": "q", "data": f"recover:basic:{CHAT}", "from": {"id": OWNER},
                                     "message": {"chat": {"id": OWNER}}}}
        self.assertTrue(await rec.handle_core(update, api, self.db))
        self.assertTrue(any("tiklash kodi" in text for text in sent))
        self.assertTrue(any("ulandi" in text for text in sent))


if __name__ == "__main__":
    unittest.main()
