"""Regression tests for recovery-secret cleanup and durable Business connections."""
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import channel_recovery
import main


class SecretMessageTests(unittest.IsolatedAsyncioTestCase):
    async def test_secret_is_deleted_from_chat_after_ttl(self):
        api = AsyncMock(side_effect=[{"message_id": 77}, True])
        await channel_recovery.send_secret(api, 10, "QALQON_secret", ttl=0)
        await asyncio.sleep(0.01)
        send, delete = api.await_args_list
        self.assertEqual(send.args[0], "sendMessage")
        self.assertIn("QALQON_secret", send.args[1]["text"])
        self.assertNotIn("protect_content", send.args[1])  # the key must stay copyable
        self.assertEqual(delete.args, ("deleteMessage", {"chat_id": 10, "message_id": 77}))

    async def test_failed_cleanup_does_not_leak_the_secret_to_logs(self):
        api = AsyncMock(side_effect=[{"message_id": 1}, RuntimeError("QALQON_secret")])
        with self.assertLogs(channel_recovery.log_, "WARNING") as logs:
            await channel_recovery.send_secret(api, 10, "QALQON_secret", ttl=0)
            await asyncio.sleep(0.01)
        self.assertNotIn("QALQON_secret", "".join(logs.output))


class FakeDurable:
    def __init__(self, rows=()):
        self.rows, self.statements = list(rows), []

    def _execute(self, statements):
        self.statements.extend(statements)
        return [row for sql, _ in statements if sql.startswith("SELECT") for row in self.rows]


class DurableConnectionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = main.Store(Path(self.directory.name) / "state.sqlite")

    def tearDown(self):
        self.store.db.close()
        self.directory.cleanup()

    def test_connections_survive_local_database_loss(self):
        self.store.attach_durable(FakeDurable([("conn", 10, 10, 1)]))
        self.assertEqual(self.store.connection("conn"), (10, 10))
        self.assertEqual(self.store.active_connection_id(10), "conn")

    def test_new_connection_is_mirrored(self):
        durable = FakeDurable()
        self.store.attach_durable(durable)
        self.store.save_connection({"id": "new", "user": {"id": 5}, "user_chat_id": 5, "is_enabled": True})
        sql = " ".join(statement for statement, _ in durable.statements)
        self.assertIn("INSERT INTO qalqon_connections", sql)
        self.assertIn(("new", 5, 5, 1), [values for _, values in durable.statements])

    def test_database_outage_keeps_local_copy(self):
        durable = FakeDurable()
        self.store.attach_durable(durable)
        with patch.object(durable, "_execute", side_effect=main.TelegramTemporaryError("down")):
            self.store.save_connection({"id": "c", "user": {"id": 5}, "user_chat_id": 5, "is_enabled": True})
        self.assertEqual(self.store.connection("c"), (5, 5))


class RemovedProtectedSendTests(unittest.IsolatedAsyncioTestCase):
    async def test_feature_is_gone_and_old_entry_points_reply_cleanly(self):
        self.assertFalse(hasattr(main, "handle_protected_media_share"))
        self.assertNotIn(main.LEGACY_PROTECTED_SEND, str(main.MAIN_KEYBOARD))
        for text in (main.LEGACY_PROTECTED_SEND, "/protect"):
            message = {"message_id": 1, "from": {"id": 10}, "chat": {"id": 10, "type": "private"}, "text": text}
            with patch.object(main, "api", AsyncMock()) as api:
                if text.startswith("/"):
                    await main.handle_command(None, message)
                else:
                    self.assertTrue(await main.handle_keyboard_button(None, None, message))
            self.assertIn("olib tashlandi", api.await_args.args[2]["text"])
            self.assertNotIn("copyMessage", [call.args[1] for call in api.await_args_list])


if __name__ == "__main__":
    unittest.main()
