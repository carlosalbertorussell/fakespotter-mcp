"""
validate_mrz image mode (``image_url``), through the MCP client API.

What is real and what is replaced:
  * Download: the tool's real httpx code, served offline by the ``web`` fixture.
  * passporteye: the real 2.x package in every test.
  * Tesseract OCR, two kinds of tests:
      - REAL OCR (``test_real_ocr_*``): MRZ specimens rendered to PNG with PIL
        in Liberation Mono, then the whole real pipeline — passporteye MRZ
        detection, the real ``tesseract`` binary, passporteye's cleanup and
        the tool's parsers. Nothing is replaced. They need ``tesseract`` on
        PATH and the font; without them they skip, unless
        FAKESPOTTER_REQUIRE_OCR=1 (set in CI), which turns the skip into a
        failure so CI cannot silently stop running real OCR.
      - Replaced OCR (``fake_ocr`` fixture): ``passporteye.read_mrz`` — the
        single passporteye entry point the tool calls — returns a real
        passporteye ``MRZ`` built by ``MRZ.from_ocr(<OCR-style text>)``, to
        pin down exact OCR noise (stray spaces, junk lines, O/0 confusions).
  * The "tesseract not installed" test hides the binary by pointing PATH at an
    empty directory, so it runs whether or not tesseract is installed.
Nothing in conftest's real-library list (PIL, pypdfium2, pikepdf, cv2, pyhanko,
imagehash) is stubbed.
"""
from __future__ import annotations

import io
import os
import shutil
from pathlib import Path

import passporteye
import pytest
from passporteye.mrz.text import MRZ
from PIL import Image, ImageDraw, ImageFont

from tests.mcp_client import call_tool

URL = "https://files.example.test/scan.png"

TD3_LINES = [
    "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
]
TD2_LINES = [
    "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<",
    "D231458907UTO7408122F1204159<<<<<<<6",
]
MRV_A_LINES = [
    "VIUSATRAVELER<<HAPPYPERSON<<<<<<<<<<<<<<<<<<",
    "555123ABC6GBR6502056F04122361FLNDDDAM5803085",
]


def _png(lines: list[str] | None = None) -> bytes:
    img = Image.new("RGB", (900, 300), "white")
    if lines:
        draw = ImageDraw.Draw(img)
        for i, line in enumerate(lines):
            draw.text((20, 200 + 30 * i), line, fill="black")
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _ocr_text(lines: list[str]) -> str:
    """Tesseract-like output: a junk line, stray spaces, trailing blank line."""
    return "REPUBLIC OF UTOPIA\n" + "\n".join(" " + l[:10] + " " + l[10:] for l in lines) + "\n\n"


@pytest.fixture
def fake_ocr(monkeypatch, web):
    """Replace only the Tesseract-backed read_mrz; record what it was given."""
    seen: dict = {}

    def install(result):
        def read_mrz(path, *args, **kwargs):
            seen["bytes"] = Path(path).read_bytes()
            return result
        monkeypatch.setattr(passporteye, "read_mrz", read_mrz)
        body = _png()
        web.serve(URL, body, "image/png")
        seen["served"] = body
        return seen

    return install


def _image(**params):
    return call_tool("validate_mrz", image_url=URL, **params)


@pytest.mark.parametrize("lines,label", [
    (TD3_LINES, "MRZ_VALID [TD3_PASSPORT]"),
    (TD2_LINES, "MRZ_VALID [TD2_TRAVEL_DOC]"),
    (MRV_A_LINES, "MRZ_VALID [MRV_A_VISA]"),
], ids=["td3", "td2", "mrv_a"])
def test_image_ocr_result_goes_through_text_parsers(fake_ocr, lines, label):
    seen = fake_ocr(MRZ.from_ocr(_ocr_text(lines)))
    res = _image()
    assert label in res.text, res.text
    assert "ERIKSSON ANNA MARIA" in res.text or "TRAVELER HAPPYPERSON" in res.text
    assert seen["bytes"] == seen["served"]


def test_image_ocr_confusion_is_cleaned_by_passporteye(fake_ocr):
    # Tesseract reading 'O' for '0' in the birth date: passporteye's
    # position-based cleanup fixes numeric fields before validation.
    noisy = [TD3_LINES[0], TD3_LINES[1].replace("7408122", "74O8122")]
    fake_ocr(MRZ.from_ocr(_ocr_text(noisy)))
    res = call_tool("validate_mrz", image_url=URL, report_mode="full")
    assert res.verdict == "MRZ_VALID", res.text
    assert "Input mode: image OCR (passporteye)" in res.text
    assert "passporteye type guess TD3" in res.text


def test_image_changed_check_digit_fails(fake_ocr):
    bad = [TD3_LINES[0], TD3_LINES[1][:19] + "3" + TD3_LINES[1][20:]]
    fake_ocr(MRZ.from_ocr(_ocr_text(bad)))
    res = call_tool("validate_mrz", image_url=URL, report_mode="full")
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Date of birth: ✗ checksum FAILED" in res.text


@pytest.mark.parametrize("result", [
    None,
    MRZ.from_ocr("no machine readable zone\nhere"),
], ids=["read_mrz_none", "ocr_text_without_mrz"])
def test_image_without_mrz_is_not_found(fake_ocr, result):
    fake_ocr(result)
    res = _image()
    assert res.text.startswith("[FakeSpotter] MRZ_NOT_FOUND"), res.text


def test_image_real_pipeline_blank_scan_is_not_found(web):
    # Real passporteye pipeline end to end: no MRZ region, so OCR never runs.
    web.serve(URL, _png(), "image/png")
    res = _image()
    assert res.text.startswith("[FakeSpotter] MRZ_NOT_FOUND"), res.text


def test_image_real_pipeline_without_tesseract_is_explained(web, monkeypatch, tmp_path):
    # Real passporteye pipeline finds the text region and calls Tesseract,
    # which cannot be found: PATH points at an empty directory.
    monkeypatch.setenv("PATH", str(tmp_path))
    assert shutil.which("tesseract") is None
    web.serve(URL, _png(TD3_LINES), "image/png")
    res = _image()
    assert res.text.startswith("[FakeSpotter Error] Tesseract OCR is not installed"), res.text
    assert "mrz_lines" in res.text


# ---------------------------------------------------------------------------
# REAL OCR: rendered specimens through passporteye + the tesseract binary
#
# Render settings (chosen from a grid search): Liberation Mono at
# 28 px, line pitch 1.25 × the font size, a white ID-1-proportioned canvas
# (height 0.63 × width) 1.2 × as wide as the MRZ text, MRZ at the bottom.
# Every neighbouring setting tried (26-32 px, pitch 1.2-1.3, canvas 1.15-1.25)
# read all specimens exactly, so small rendering differences between
# Pillow/FreeType versions should not flip a result.
# ---------------------------------------------------------------------------

_FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",  # Debian/Ubuntu fonts-liberation
    "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf",      # Fedora
    "/usr/share/fonts/liberation/LiberationMono-Regular.ttf",
)
_FONT = next((f for f in _FONT_CANDIDATES if Path(f).is_file()), None)


@pytest.fixture
def real_ocr():
    """Skip (or, with FAKESPOTTER_REQUIRE_OCR=1, fail) without tesseract or the font."""
    missing = []
    if shutil.which("tesseract") is None:
        missing.append("the tesseract binary")
    if _FONT is None:
        missing.append("the Liberation Mono font (fonts-liberation)")
    if missing:
        msg = "real OCR needs " + " and ".join(missing)
        if os.environ.get("FAKESPOTTER_REQUIRE_OCR") == "1":
            pytest.fail(msg + " (FAKESPOTTER_REQUIRE_OCR=1)")
        pytest.skip(msg)


def _render_mrz(lines: list[str], size: int = 28, pitch: float = 1.25,
                canvas: float = 1.2) -> bytes:
    font = ImageFont.truetype(_FONT, size)
    text_w = max(font.getbbox(line)[2] for line in lines)
    line_h = int(size * pitch)
    width = int(text_w * canvas)
    height = int(width * 0.63)
    img = Image.new("L", (width, height), 255)
    draw = ImageDraw.Draw(img)
    x = (width - text_w) // 2
    y = height - line_h * len(lines) - size
    for i, line in enumerate(lines):
        draw.text((x, y + i * line_h), line, font=font, fill=0)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


TD1_LINES = [
    "I<UTOD231458907<<<<<<<<<<<<<<<",
    "7408122F1204159UTO<<<<<<<<<<<6",
    "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
]
FRA_ID_LINES = [
    "IDFRADUPONT<DURAND<<<<<<<<<<<<752013",
    "1507752012349MARIE<<CLAIRE<8503150F9",
]
_REAL = {
    "td3": (TD3_LINES, "TD3_PASSPORT", "TD3", "ERIKSSON ANNA MARIA, UTO"),
    "td1": (TD1_LINES, "TD1_ID_CARD", "TD1", "ERIKSSON ANNA MARIA, UTO"),
    "td2": (TD2_LINES, "TD2_TRAVEL_DOC", "TD2", "ERIKSSON ANNA MARIA, UTO"),
    "fra_id": (FRA_ID_LINES, "FRA_ID_CARD", "FRA_ID", "DUPONT DURAND MARIE CLAIRE, FRA"),
}


@pytest.mark.parametrize("kind", list(_REAL))
def test_real_ocr_specimen_is_valid(real_ocr, web, kind):
    lines, doc_type, guess, name = _REAL[kind]
    web.serve(URL, _render_mrz(lines), "image/png")
    quick = _image()
    assert f"MRZ_VALID [{doc_type}]" in quick.text, quick.text
    assert name in quick.text, quick.text
    res = _image(report_mode="full")
    assert res.verdict == "MRZ_VALID", res.text
    assert "Input mode: image OCR (passporteye)" in res.text
    assert f"passporteye type guess {guess};" in res.text, res.text


# Last digit of the birth date + 1, printed check digit kept: a forged date.
# (line index, character index) of that digit per specimen.
_FORGED_DOB = {
    "td3": (1, 18),
    "td1": (1, 5),
    "td2": (1, 18),
    "fra_id": (1, 32),
}


@pytest.mark.parametrize("kind", list(_FORGED_DOB))
def test_real_ocr_forged_birth_date_fails(real_ocr, web, kind):
    lines, doc_type, _, _ = _REAL[kind]
    line, pos = _FORGED_DOB[kind]
    forged = list(lines)
    digit = str((int(forged[line][pos]) + 1) % 10)
    forged[line] = forged[line][:pos] + digit + forged[line][pos + 1:]
    web.serve(URL, _render_mrz(forged), "image/png")
    res = _image(report_mode="full")
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Date of birth: ✗ checksum FAILED" in res.text, res.text
    assert "Document number: ✓ checksum valid" in res.text, res.text
    quick = _image()
    assert f"MRZ_CHECKSUM_FAILED [{doc_type}]" in quick.text, quick.text
