"""The dependency-free recovery-sheet PDF is a structurally valid, single-page file."""
import unittest

import secret_pdf


class PdfTests(unittest.TestCase):
    def test_valid_pdf_with_the_secret_and_wrapping(self):
        secret = "QALQON_" + "Ab3" * 15
        data = secret_pdf.build_pdf("Qalqon zaxira kaliti", secret, ["Kanal: Test", "Saqlang."])
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        self.assertIn(b"xref", data)
        self.assertIn(b"/MediaBox[0 0 595 842]", data)
        # the secret is split into <=38-char chunks in the content stream
        for chunk in [secret[i:i + 38] for i in range(0, len(secret), 38)]:
            self.assertIn(chunk.encode(), data)

    def test_non_latin1_is_replaced_not_crashing(self):
        data = secret_pdf.build_pdf("Қалқон 🛡", "code12345", ["Канал: тест"])  # Cyrillic + emoji
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertIn(b"code12345", data)

    def test_parentheses_in_text_are_escaped(self):
        data = secret_pdf.build_pdf("A (b) c", "x" * 10, ["(note)"])
        self.assertIn(rb"\(b\)", data)


if __name__ == "__main__":
    unittest.main()
