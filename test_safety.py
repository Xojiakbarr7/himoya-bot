"""Security checkup, trusted-contact flow and group look-alike detection."""
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

import safety


class ImpersonationTests(unittest.TestCase):
    def admin(self, **u):
        return u

    def test_copying_an_admin_name_is_flagged(self):
        admins = [{"id": 1, "first_name": "Dilshod", "username": "dilshod_admin"}]
        self.assertEqual(safety.impersonation_match({"id": 2, "first_name": "Dilshod"}, admins), "@dilshod_admin")
        # Cyrillic look-alikes of the same name
        self.assertTrue(safety.impersonation_match({"id": 3, "first_name": "Dilshоd"}, admins))  # cyrillic о
        self.assertTrue(safety.impersonation_match({"id": 4, "username": "dilshod_admin"}, admins))

    def test_the_admin_itself_and_unrelated_names_pass(self):
        admins = [{"id": 1, "first_name": "Dilshod", "username": "dilshod_admin"}]
        self.assertIsNone(safety.impersonation_match({"id": 1, "first_name": "Dilshod"}, admins))
        self.assertIsNone(safety.impersonation_match({"id": 9, "first_name": "Aziza"}, admins))
        self.assertIsNone(safety.impersonation_match({"id": 9, "first_name": "Jo"}, admins))  # too short

    def test_bots_and_empty_names_do_not_match(self):
        self.assertIsNone(safety.impersonation_match({"id": 9}, [{"id": 1, "first_name": "Admin"}]))


class SafetyStoreTests(unittest.TestCase):
    def setUp(self):
        self.s = safety.Safety(sqlite3.connect(":memory:"))

    def test_checkup_defaults_false_and_persists(self):
        self.assertEqual(self.s.checkup(10), {"twofa": False, "email": False, "sessions": False})
        self.s.set_checkup(10, "twofa", True)
        self.assertTrue(self.s.checkup(10)["twofa"])
        self.assertFalse(self.s.checkup(11)["twofa"])  # per-owner
        with self.assertRaises(ValueError):
            self.s.set_checkup(10, "unknown", True)

    def test_trusted_contact_confirmation_flow(self):
        self.s.set_trusted(10, 20)
        self.assertEqual(self.s.trusted(10), {"contact": 20, "status": "pending"})
        self.assertEqual(self.s.active_guardians(10), [])        # not confirmed yet
        self.assertFalse(self.s.activate_trusted(10, 99))        # wrong contact
        self.assertTrue(self.s.activate_trusted(10, 20))
        self.assertEqual(self.s.active_guardians(10), [20])
        self.s.clear_trusted(10)
        self.assertIsNone(self.s.trusted(10))

    def test_durable_mirror_restores(self):
        class Durable:
            def __init__(self): self.conn = sqlite3.connect(":memory:")
            def _execute(self, statements):
                rows = []
                for sql, values in statements:
                    cur = self.conn.execute(sql.replace("%s", "?").replace("BIGINT", "INTEGER"), values)
                    rows = cur.fetchall() if cur.description else []
                self.conn.commit(); return rows
        d = Durable()
        safety.Safety(sqlite3.connect(":memory:"), d).set_checkup(10, "email", True)
        # a fresh Safety on a new local db restores from the same durable backend
        restored = safety.Safety(sqlite3.connect(":memory:"), d)
        self.assertTrue(restored.checkup(10)["email"])
        safety.Safety(sqlite3.connect(":memory:"), d).set_trusted(10, 20, "active")
        self.assertEqual(safety.Safety(sqlite3.connect(":memory:"), d).active_guardians(10), [20])


if __name__ == "__main__":
    unittest.main()
