import hashlib
import json
import shutil
import subprocess
import unittest

from libertybridge import terms
from libertybridge.agreements import render_pdf, validate_signature

NAME = "Zoë O'Neil"
PEN = "[[[0,0.9],[0.54,0.05],[1,0.7]],[[0.4,0.2]]]"
RECEIPT = {
    "full_name": NAME,
    "username": "zoneil",
    "method": "typed",
    "signature": NAME,
    "accepted_at": "2026-11-29T11:30:01+02:00",
    "approved_at": None,
    "approved_by": None,
}


class SignatureTests(unittest.TestCase):
    def test_typed_name(self):
        self.assertEqual(validate_signature("typed", f" {NAME} ", NAME), NAME)
        for args in (
            ("typed", "", ""),
            ("typed", "Zoë", NAME),
            ("typed", None, NAME),
            ("image", PEN, NAME),
            ("drawn", PEN, " "),
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                validate_signature(*args)

    def test_drawn_signature_is_canonical(self):
        raw = " [ [ [ -0.0, 1 ], [0.50000001, 1.5e-1] ], [[0.1,0]]] "
        result = validate_signature("drawn", raw, NAME)
        self.assertEqual(result, "[[[0.0,1.0],[0.5,0.15]],[[0.1,0.0]]]")
        self.assertEqual(validate_signature("drawn", result, NAME), result)

    def test_rejects_empty_malformed_or_unbounded_strokes(self):
        cases = [
            "",
            "null",
            "{}",
            "[]",
            "[[]]",
            "[[[0,0]]]",
            "[[[0,0],[0,0]]]",
            "[[0,0]]",
            "[[[0,0],[1,1,1]]]",
            "[[[0,0],[true,1]]]",
            '[[[0,0],["1",0]]]',
            "[[[0,0],[1,1.1]]]",
            "[[[-0.1,0],[1,1]]]",
            "[[[0,0],[NaN,1]]]",
            "[[[0,0],[1e500,0]]]",
            "[" * 10_000,
            PEN + " " * 200_000,
            json.dumps([[[0, 0], [1, 1]]] * 129),
            json.dumps([[[0, 0], [1, 1]] * 2049]),
        ]
        for raw in cases:
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                validate_signature("drawn", raw, NAME)


class AgreementTests(unittest.TestCase):
    def test_notice_preview_updates_only_complete_prior_notices(self):
        previous = terms.MONITORING_NOTICE.replace(
            "adult, gambling, piracy, VPN or proxy lists", "adult or gambling lists"
        )
        original = previous.replace(
            "domains on the vessel’s alert lists, including any enabled adult or gambling lists",
            "listed adult or gambling domains",
        ).replace(" Administrators may add review notes.", "")
        for notice in (previous, original, terms.MONITORING_NOTICE):
            self.assertEqual(
                terms.with_notice("Local terms\n" + notice + "\nSignature"),
                "Local terms\n" + terms.MONITORING_NOTICE + "\nSignature",
            )
        customized = previous.replace("adult or gambling lists", "local lists")
        self.assertIn(customized, terms.with_notice(customized))

    def test_pdf_preview_and_both_signature_types(self):
        for receipt in (None, RECEIPT, dict(RECEIPT, method="drawn", signature=PEN)):
            with self.subTest(receipt=receipt):
                pdf = render_pdf("MV West", 2, "A & B\n" + "W" * 6000, receipt)
                self.assertTrue(pdf.startswith(b"%PDF-"))
                self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))
                self.assertNotIn(b"/Subtype /Image", pdf)

    def test_invalid_signature_cannot_be_rendered(self):
        with self.assertRaises(ValueError):
            render_pdf("MV West", 2, "Terms", dict(RECEIPT, signature="Someone else"))


@unittest.skipUnless(shutil.which("pdftotext"), "Optional Poppler text checks")
class ExtractedTextTests(unittest.TestCase):
    def extract(self, body, receipt=None):
        data = render_pdf("MV North & South", 3, body, receipt)
        return subprocess.check_output(
            ["pdftotext", "-enc", "UTF-8", "-", "-"], input=data
        ).decode()

    def test_preview_renders_literal_text(self):
        body = "<b>R&D</b> (x < y) &amp; <img src='invalid'/>"
        text = self.extract(body)
        for expected in (
            "LibertyBridge",
            "MV North & South",
            "Version 3",
            body,
            "Unsigned preview",
        ):
            self.assertIn(expected, text)
        self.assertNotIn("Acceptance record", text)

    def test_missing_glyphs_remain_identifiable(self):
        text = self.extract("Name: 李")
        self.assertIn("Name: [U+674E]", text)

    def test_receipt_stays_together_and_identifies_exact_text(self):
        body = "One\r\n" + "W" * 5000 + "\nLast line."
        text = self.extract(body, RECEIPT)
        pages = text.rstrip().split("\f")
        self.assertGreater(len(pages), 1)
        self.assertEqual(text.count("W"), 5000)
        for i, page in enumerate(pages, start=1):
            self.assertIn(f"Page {i}", page)
            self.assertIn("MV North & South", page)
        for value in (
            NAME,
            "zoneil",
            "09:30:01 UTC",
            "Pending",
            "Typed signature",
            hashlib.sha256(body.encode()).hexdigest(),
        ):
            self.assertIn(value, pages[-1])
        self.assertEqual(text.count("Acceptance record"), 1)

    def test_drawn_approval_record(self):
        approved = dict(
            RECEIPT,
            method="drawn",
            signature=PEN,
            approved_at="2026-11-29T12:18:00Z",
            approved_by="officer",
        )
        text = self.extract("Terms", approved)
        for value in ("Drawn signature", "12:18:00 UTC", "officer"):
            self.assertIn(value, text)
        self.assertNotIn(PEN, text)
