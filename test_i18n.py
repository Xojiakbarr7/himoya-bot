"""Russian language support: picker, welcome, menu routing and alerts."""
import unittest
from unittest.mock import patch

import i18n
import main
import test_security
from test_security import private_update


class LanguageTests(unittest.IsolatedAsyncioTestCase):
    """Reuses the webhook harness of WebhookSecurityTests without re-running its tests."""
    post = test_security.WebhookSecurityTests.post

    async def asyncSetUp(self):
        await test_security.WebhookSecurityTests.asyncSetUp(self)
        self.lang_patch = patch.object(main, "LANGUAGES", i18n.Languages())
        self.lang_patch.start()

    async def asyncTearDown(self):
        self.lang_patch.stop()
        await test_security.WebhookSecurityTests.asyncTearDown(self)

    def texts(self):
        return [call.args[2].get("text", "") for call in self.api.await_args_list]

    async def test_russian_client_gets_russian_welcome(self):
        update = private_update()
        update["message"]["from"]["language_code"] = "ru"
        await self.post(update)
        self.assertTrue(any("Добро пожаловать" in text for text in self.texts()))

    async def test_default_is_uzbek(self):
        await self.post(private_update())
        self.assertTrue(any("xush kelibsiz" in text for text in self.texts()))

    async def test_picker_sets_language_and_menu_is_russian(self):
        await self.post({"update_id": 1, "callback_query": {"id": "q", "from": {"id": 10}, "data": i18n.PICK_RU,
                                                            "message": {"message_id": 5, "chat": {"id": 10, "type": "private"}}}})
        self.assertEqual(main.LANGUAGES.get(10), "ru")
        markup = self.api.await_args_list[-1].args[2]["reply_markup"]
        self.assertIn("🔎 Проверить сообщение", str(markup))

    async def test_russian_button_routes_like_uzbek(self):
        main.LANGUAGES.set(10, "ru")
        await self.post(private_update(text="🔐 Советы"))
        self.assertTrue(any("Xavfsizlik maslahatlari" in text or "maslahat" in text.lower() for text in self.texts()))

    def test_every_menu_label_is_translated(self):
        for row in main.MAIN_KEYBOARD["keyboard"]:
            for label in row:
                self.assertTrue(label in i18n.MENU_RU or label == i18n.BUTTON_LANGUAGE, label)

    def test_alert_in_russian_translates_reasons(self):
        result = {"level": "YUQORI XAVF", "sender": "Ali", "file_name": "", "links": [],
                  "reasons": ["Qisqartirilgan havola asl manzilni yashirishi mumkin"]}
        text = main.alert_message(result, "ru")
        self.assertIn("ВЫСОКИЙ РИСК", text)
        self.assertIn("Сокращённая ссылка", text)
        self.assertIn("YUQORI XAVF", main.alert_message(result))


class LanguageStoreTests(unittest.TestCase):
    def test_saved_choice_beats_hint(self):
        languages = i18n.Languages()
        languages.hint(1, "ru")
        self.assertEqual(languages.get(1), "ru")
        languages.set(1, "uz")
        self.assertEqual(languages.get(1), "uz")
        with self.assertRaises(ValueError):
            languages.set(1, "en")


if __name__ == "__main__":
    unittest.main()
