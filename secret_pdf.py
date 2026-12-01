"""Minimal, dependency-free PDF generator for a recovery code / backup key sheet.

Telegram chat messages auto-delete; a PDF the owner downloads once and stores
outside Telegram is a safer backup. One A4 page, standard Type1 fonts only, so
no font embedding is needed. Text is restricted to the WinAnsi (Latin-1) range
that the built-in fonts can render; anything else becomes '?'. The secret itself
is base64url/ASCII, so it is always reproduced exactly.
"""
from __future__ import annotations


def _latin1(text: str) -> str:
    return "".join(ch if 32 <= ord(ch) <= 255 and ch not in "\r\n" else "?" for ch in str(text))


def _escape(text: str) -> str:
    return _latin1(text).replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def _wrap(value: str, width: int) -> list[str]:
    return [value[i:i + width] for i in range(0, len(value), width)] or [""]


def build_pdf(title: str, secret: str, info: list[str]) -> bytes:
    """One-page PDF: a bold title, the secret in large monospace, then info lines."""
    lines: list[tuple[str, float, str]] = [("F1", 20, title)]       # (font, size, text)
    lines.append(("F2", 11, ""))
    for chunk in _wrap(secret, 38):                                  # ~38 Courier chars fit the width
        lines.append(("F2", 15, chunk))
    lines.append(("F1", 11, ""))
    for line in info:
        lines.append(("F1", 11, line))

    parts = ["BT", "1 0 0 1 60 770 Tm", "16 TL"]
    first = True
    for font, size, text in lines:
        parts.append(f"/{font} {size} Tf")
        leading = max(size + 4, 16)
        parts.append(f"{leading:.0f} TL")
        parts.append("T*" if not first else "")
        parts.append(f"({_escape(text)}) Tj")
        first = False
    parts.append("ET")
    content = "\n".join(p for p in parts if p).encode("latin-1")

    objects = [
        b"<</Type/Catalog/Pages 2 0 R>>",
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Resources<</Font<</F1 4 0 R/F2 5 0 R>>>>/Contents 6 0 R>>",
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica-Bold/Encoding/WinAnsiEncoding>>",
        b"<</Type/Font/Subtype/Type1/BaseFont/Courier/Encoding/WinAnsiEncoding>>",
        b"<</Length " + str(len(content)).encode() + b">>\nstream\n" + content + b"\nendstream",
    ]

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<</Size {len(objects) + 1}/Root 1 0 R>>\nstartxref\n{xref_at}\n%%EOF".encode()
    return bytes(out)
