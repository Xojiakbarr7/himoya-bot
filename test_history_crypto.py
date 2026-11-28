"""At-rest encryption of stored history rows."""
import json
import unittest
from unittest.mock import patch

from history_crypto import HistoryCipher
from history_store import PostgresMessageHistory


class CipherTests(unittest.TestCase):
    def test_round_trip_and_no_plaintext_in_storage(self):
        cipher = HistoryCipher("x" * 48)
        sealed = cipher.seal(10, '{"text": "maxfiy xabar"}')
        self.assertTrue(sealed.startswith("v1:"))
        self.assertNotIn("maxfiy", sealed)
        self.assertEqual(cipher.open(10, sealed), '{"text": "maxfiy xabar"}')

    def test_bound_to_owner_and_key(self):
        sealed = HistoryCipher("x" * 48).seal(10, "{}")
        self.assertIsNone(HistoryCipher("x" * 48).open(11, sealed))
        self.assertIsNone(HistoryCipher("y" * 48).open(10, sealed))
        self.assertIsNone(HistoryCipher(None).open(10, sealed))

    def test_legacy_plain_rows_still_readable(self):
        self.assertEqual(HistoryCipher("x" * 48).open(10, '{"a": 1}'), '{"a": 1}')

    def test_nonce_is_random(self):
        cipher = HistoryCipher("x" * 48)
        self.assertNotEqual(cipher.seal(1, "{}"), cipher.seal(1, "{}"))

    def test_environment_prefers_dedicated_key(self):
        with patch.dict("os.environ", {"HISTORY_ENCRYPTION_KEY": "a" * 40, "WEBHOOK_SECRET": "b" * 40}):
            sealed = HistoryCipher.from_environment().seal(1, "{}")
        self.assertEqual(HistoryCipher("a" * 40).open(1, sealed), "{}")


class FakePostgres(PostgresMessageHistory):
    """PostgresMessageHistory with an in-memory table instead of a server."""

    def __init__(self):
        self.cipher, self.rows = HistoryCipher("k" * 48), {}

    def _execute(self, statements):
        result = []
        for sql, values in statements:
            if sql.startswith("SELECT payload FROM qalqon_history"):
                row = self.rows.get(values[:3])
                result = [(row[2],)] if row else []
            elif sql.startswith("INSERT INTO qalqon_history("):
                self.rows[values[:3]] = (values[3], values[4], values[5])
            elif sql.startswith("SELECT message,payload"):
                result = [(key[2], row[2]) for key, row in self.rows.items() if key[0] == values[1] and key[1] == values[2]]
            elif sql.startswith("UPDATE qalqon_history SET payload"):
                key = (values[3], values[4], values[5])
                self.rows[key] = (self.rows[key][0], values[1], values[0])
            elif sql.startswith("SELECT chat,connection,payload"):
                result = [(key[1], key[0], row[2]) for key, row in self.rows.items() if row[0] == values[0]]
            else:
                result = []
        return result


class EncryptedHistoryTests(unittest.TestCase):
    def test_message_text_never_stored_in_plaintext(self):
        history = FakePostgres()
        message = {"message_id": 1, "chat": {"id": 20}, "from": {"id": 30, "first_name": "Ali"}, "text": "karta raqamim 8600"}
        history.remember(10, "c", message)
        stored = list(history.rows.values())[0][2]
        self.assertNotIn("8600", stored)
        self.assertEqual(history.mark_deleted(10, "c", 20, [1]), (1, 0))
        self.assertNotIn("8600", list(history.rows.values())[0][2])
        self.assertEqual(history.deleted(10)[0]["text"], "karta raqamim 8600")

    def test_legacy_plain_row_is_read_and_reencrypted(self):
        history = FakePostgres()
        legacy = {"owner": 10, "text": "eski", "deleted": False, "ignored": False, "token": "t", "media": None}
        history.rows[("c", 20, 1)] = (10, 0, json.dumps(legacy))
        self.assertEqual(history.mark_deleted(10, "c", 20, [1]), (1, 0))
        self.assertTrue(history.rows[("c", 20, 1)][2].startswith("v1:"))


if __name__ == "__main__":
    unittest.main()
