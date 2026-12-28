"""Printable agreement previews and records of acceptance."""

import hashlib
import json
from datetime import UTC, datetime
from io import BytesIO
from threading import Lock

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import letter
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas


def validate_signature(method: str, signature: str, full_name: str) -> str:
    """Return the name or bounded, normalized pen strokes suitable for storage."""
    if not isinstance(full_name, str) or not full_name.strip():
        raise ValueError("Enter your full name.")
    if not isinstance(signature, str):
        raise ValueError("Enter a signature.")
    if method == "typed":
        if signature.strip() != full_name.strip():
            raise ValueError("Type your full name exactly as entered above.")
        return signature.strip()
    if method != "drawn":
        raise ValueError("Choose a typed or drawn signature.")

    invalid = "Please draw your signature again."
    if len(signature) > 200_000:
        raise ValueError(invalid)
    try:
        strokes = json.loads(signature)
    except (ValueError, RecursionError) as exc:
        raise ValueError(invalid) from exc
    if not isinstance(strokes, list) or not 1 <= len(strokes) <= 128:
        raise ValueError(invalid)
    points = 0
    has_line = False
    for stroke in strokes:
        if not isinstance(stroke, list) or not stroke:
            raise ValueError(invalid)
        points += len(stroke)
        if points > 4096:
            raise ValueError(invalid)
        for point in stroke:
            if not isinstance(point, list) or len(point) != 2:
                raise ValueError(invalid)
            for i, value in enumerate(point):
                # This range test also rejects infinities and NaN. Exclude JSON booleans.
                if type(value) not in (float, int) or not 0 <= value <= 1:
                    raise ValueError(invalid)
                point[i] = round(float(value), 5) or 0.0
            if point != stroke[0]:
                has_line = True
    if not has_line:
        raise ValueError("Draw your signature in the box.")
    return json.dumps(strokes, separators=(",", ":"), allow_nan=False)


# ReportLab's dynamic TrueType subsets are shared across documents in a process.
_pdf_lock = Lock()
_SANS, _BOLD, _SERIF, _MONO = ("DejaVuSans", "DejaVuSans-Bold", "DejaVuSerif", "DejaVuSansMono")
for _font in (_SANS, _BOLD, _SERIF, _MONO):
    pdfmetrics.registerFont(TTFont(_font, f"/usr/share/fonts/truetype/dejavu/{_font}.ttf"))

_NAVY = HexColor("#14334B")
_GREEN = HexColor("#087564")
_INK = HexColor("#233848")
_SLATE = HexColor("#496173")
_RULE = HexColor("#AABFC6")
_LEFT, _RIGHT = 50, letter[0] - 50
_WIDTH = _RIGHT - _LEFT
_BOTTOM = 66


def _lines(text, width, font, size):
    """Wrap literal text, including long tokens, without parsing any markup."""
    widths = {}
    glyphs = pdfmetrics.getFont(font).face.charToGlyph
    for line in text.expandtabs(4).splitlines():
        # ReportLab otherwise silently drops unsupported characters. Its PDF
        # text mappings also cannot reliably round-trip supplementary planes.
        missing = {
            ord(c): f"[U+{ord(c):04X}]"
            for c in set(line)
            if ord(c) > 0xFFFF or not glyphs.get(ord(c))
        }
        if missing:
            line = line.translate(missing)
        start = used = 0
        space = -1
        for pos, char in enumerate(line):
            if char not in widths:
                widths[char] = pdfmetrics.stringWidth(char, font, size)
            if used + widths[char] > width:
                end = space + 1 if space > start else pos
                yield line[start:end].rstrip()
                start = end
                used = sum(widths[c] for c in line[start:pos])
            if char == " ":
                space = pos
            used += widths[char]
        yield line[start:].rstrip()


def _text(page, x, y, value, font=_SANS, size=10, color=_INK, *, right=False):
    page.setFont(font, size)
    page.setFillColor(color)
    draw = page.drawRightString if right else page.drawString
    draw(x, y, value)


def _header(page, vessel, version, signed):
    _text(page, _LEFT, 741, "LibertyBridge", _BOLD, 16, _NAVY)
    _text(page, _RIGHT, 742, f"Version {version}", _BOLD, 10, _GREEN, right=True)
    page.setStrokeColor(_GREEN)
    page.setLineWidth(1.5)
    page.line(_LEFT, 727, _RIGHT, 727)
    _text(page, _LEFT, 690, "Access agreement", _BOLD, 23, _NAVY)
    y = 668
    for line in _lines(" ".join(vessel.splitlines()), _WIDTH, _BOLD, 11):
        _text(page, _LEFT, y, line, _BOLD, 11, _GREEN)
        y -= 15
    page.setStrokeColor(_RULE)
    page.setLineWidth(0.6)
    page.line(_LEFT, 50, _RIGHT, 50)
    _text(page, _LEFT, 32, "Signed copy" if signed else "Unsigned preview", _SANS, 9, _SLATE)
    _text(page, _RIGHT, 32, f"Page {page.getPageNumber()}", _SANS, 9, _SLATE, right=True)
    return y - 13


def _timestamp(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo:
        stamp = stamp.astimezone(UTC)
    return stamp.strftime("%d %b %Y, %H:%M:%S %Z").rstrip()


def _draw_strokes(page, signature, left, bottom, width):
    page.setStrokeColor(_NAVY)
    page.setLineWidth(1.5)
    page.setLineJoin(1)
    page.setLineCap(1)
    for stroke in json.loads(signature):
        path = page.beginPath()
        for i, (x, y) in enumerate(stroke):
            point = left + x * width, bottom + (1 - y) * width / 3
            if i == 0:
                path.moveTo(*point)
            # A round cap on a zero-length segment also draws a single pen tap.
            path.lineTo(*point)
        page.drawPath(path)


def _acceptance(page, y, receipt, digest, new_page):
    name, method = receipt["full_name"], receipt["method"]
    signature = validate_signature(method, receipt["signature"], name)
    fields = [
        ("Full name", name),
        ("Username", receipt["username"]),
        ("Accepted", _timestamp(receipt["accepted_at"])),
    ]
    if receipt.get("is_sample"):
        fields.append(("Test data", "Simulated signature for testing only"))
    if receipt.get("approved_at"):
        fields.append(("Approved", _timestamp(receipt["approved_at"])))
        if receipt.get("approved_by"):
            fields.append(("Approved by", receipt["approved_by"]))
    else:
        fields.append(("Approval", "Pending"))

    # Measure both columns before choosing a page. The digest travels with the
    # signature so a separate acceptance page still identifies the exact text.
    pad_width = 186
    pad_x = _RIGHT - pad_width
    value_x = _LEFT + 79
    rows = []
    for key, value in fields:
        lines = list(_lines(" ".join(value.splitlines()), pad_x - value_x - 18, _SANS, 9.5))
        rows.append((key, lines or [""]))
    content_height = max(80, sum(14 * len(lines) + 4 for _, lines in rows))
    if method == "typed":
        for size in (15, 12, 9):
            typed = list(_lines(" ".join(signature.splitlines()), pad_width, _SERIF, size))
            if len(typed) <= 10:
                break
        content_height = max(content_height, len(typed) * (size + 5) + 14)
    if y - content_height - 100 < _BOTTOM:
        y = new_page()
    page.setStrokeColor(_GREEN)
    page.setLineWidth(1)
    page.line(_LEFT, y - 7, _RIGHT, y - 7)
    _text(page, _LEFT, y - 32, "Acceptance record", _BOLD, 15, _NAVY)
    top = y - 54
    field_y = top
    for label, lines in rows:
        _text(page, _LEFT, field_y, label, _BOLD, 9, _SLATE)
        for line in lines:
            _text(page, value_x, field_y, line, _SANS, 9.5)
            field_y -= 14
        field_y -= 4

    baseline = top - content_height + 23
    if method == "typed":
        for i, line in enumerate(reversed(typed)):
            _text(page, pad_x, baseline + 8 + i * (size + 5), line, _SERIF, size, _NAVY)
    else:
        _draw_strokes(page, signature, pad_x, baseline + 4, pad_width)
    page.setLineWidth(0.6)
    page.setStrokeColor(_RULE)
    page.line(pad_x, baseline, _RIGHT, baseline)
    _text(page, pad_x, baseline - 14, f"{method.capitalize()} signature", _SANS, 9, _SLATE)
    _text(page, _LEFT, top - content_height - 14, "Agreement text SHA-256", _BOLD, 9, _SLATE)
    _text(page, _LEFT, top - content_height - 29, digest, _MONO, 9)


def render_pdf(vessel: str, version: int, body: str, receipt: dict | None = None) -> bytes:
    """Render the original agreement text, optionally with the account's receipt."""
    with _pdf_lock:
        buffer = BytesIO()
        page = Canvas(buffer, pagesize=letter, pageCompression=1, invariant=1)
        page.setTitle(f"Access agreement - {vessel} - Version {version}")
        page.setAuthor("LibertyBridge")

        def new_page():
            page.showPage()
            return _header(page, vessel, version, receipt is not None)

        y = _header(page, vessel, version, receipt is not None)
        for line in _lines(body, _WIDTH, _SANS, 10.5):
            if y < _BOTTOM:
                if not line:
                    continue
                y = new_page()
            if line:
                _text(page, _LEFT, y, line, _SANS, 10.5)
            y -= 16 if line else 9
        if receipt is not None:
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
            _acceptance(page, y, receipt, digest, new_page)
        page.save()
        return buffer.getvalue()
