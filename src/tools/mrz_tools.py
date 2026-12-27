"""
FakeSpotter — tools/mrz_tools.py
MRZ (Machine Readable Zone) Validator (tool #23)

Validates the Machine Readable Zone of travel documents per ICAO Doc 9303.
Each field in the MRZ has a published checksum — if any digit was altered,
the checksum fails mathematically.

Supported document types:
  TD3 — Passports (2 × 44 chars)
  TD1 — ID cards, residence permits (3 × 30 chars)
  TD2 — Official travel documents / ID cards (2 × 36 chars, Part 6)
  MRV-A — Type A visas (2 × 44 chars, code 'V', Part 7; no composite check digit)
  MRV-B — Type B visas (2 × 36 chars, code 'V', Part 7; no composite check digit)
  FRA_ID — pre-2021 French national ID cards ("IDFRA…", national,
           non-ICAO 2 × 36 layout; own check digits, see _parse_fra_id)

Two input modes:
  1. mrz_lines: already-extracted MRZ text (no external deps required)
  2. image_url: document scan — passporteye locates the MRZ and runs
     Tesseract OCR (both needed); the OCR text, after passporteye's
     position-based cleanup, goes through the same parsers as mode 1.

Checksum algorithm: ICAO Doc 9303 Part 3, Section 4.9
  Values: 0-9 → 0-9, A-Z → 10-35, < → 0
  Weights: cycling [7, 3, 1]
  Check digit = sum(value × weight) % 10

No external dependencies required for text input mode.
Optional dep: passporteye>=2.2,<3 (image mode only)
"""
from __future__ import annotations

import re
from typing import Literal

import httpx
from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, Field, ConfigDict

from utils.i18n import i18n
from utils.reporter import ForensicReporter


# ---------------------------------------------------------------------------
# ICAO checksum algorithm
# ---------------------------------------------------------------------------

_CHAR_VALUES: dict[str, int] = {c: i + 10 for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")}
_CHAR_VALUES.update({str(d): d for d in range(10)})
_CHAR_VALUES["<"] = 0
_WEIGHTS = [7, 3, 1]


def _check_digit(field: str) -> int:
    """Compute ICAO Doc 9303 check digit for a field string."""
    total = sum(_CHAR_VALUES.get(c, 0) * _WEIGHTS[i % 3] for i, c in enumerate(field))
    return total % 10


def _verify_field(field: str, check: str, label: str) -> tuple[bool, str]:
    """Verify a single MRZ field against its check digit."""
    if not check.isdigit():
        return False, f"{label}: check digit is not numeric ('{check}')"
    expected = _check_digit(field)
    actual   = int(check)
    if expected == actual:
        return True, f"{label}: ✓ checksum valid"
    return False, f"{label}: ✗ checksum FAILED (computed {expected}, found {actual})"


# ---------------------------------------------------------------------------
# MRZ parsers per document type
# ---------------------------------------------------------------------------

def _parse_td3(line1: str, line2: str) -> tuple[str, list[tuple[bool, str]], dict]:
    """Parse and validate TD3 (passport) MRZ — 2 × 44 chars."""
    if len(line1) != 44 or len(line2) != 44:
        return "FORMAT_INVALID", [
            (False, f"TD3 requires 2 × 44 chars, got {len(line1)} and {len(line2)}")
        ], {}

    checks: list[tuple[bool, str]] = []
    meta: dict = {}

    # Line 1
    meta["doc_type"]   = line1[0]
    meta["country"]    = line1[2:5].replace("<", "")
    name_raw           = line1[5:44]
    parts              = name_raw.split("<<", 1)
    meta["surname"]    = parts[0].replace("<", " ").strip()
    meta["given_names"]= parts[1].replace("<", " ").strip() if len(parts) > 1 else ""

    # Line 2 fields (ICAO 9303 Part 4; 1-based positions in comments)
    doc_number   = line2[0:9]     # 1-9
    doc_check    = line2[9]       # 10
    nationality  = line2[10:13].replace("<", "")  # 11-13
    dob          = line2[13:19]   # 14-19
    dob_check    = line2[19]      # 20
    sex          = line2[20]      # 21
    expiry       = line2[21:27]   # 22-27
    expiry_check = line2[27]      # 28
    optional     = line2[28:42]   # 29-42 personal number / optional data
    opt_check    = line2[42]      # 43
    comp_check   = line2[43]      # 44

    meta["document_number"] = doc_number.replace("<", "")
    meta["nationality"]     = nationality
    meta["date_of_birth"]   = f"{dob[4:6]}/{dob[2:4]}/{'19' if int(dob[:2]) > 30 else '20'}{dob[:2]}"
    meta["sex"]             = {"M": "Male", "F": "Female", "<": "Unspecified"}.get(sex, sex)
    meta["expiry_date"]     = f"{expiry[4:6]}/{expiry[2:4]}/20{expiry[:2]}"

    # Validate checks
    checks.append(_verify_field(doc_number, doc_check, "Document number"))
    checks.append(_verify_field(dob, dob_check, "Date of birth"))
    checks.append(_verify_field(expiry, expiry_check, "Expiry date"))
    # Personal number: when the field is all fillers its check digit may be '<'.
    if set(optional) == {"<"} and opt_check == "<":
        checks.append((True, "Personal number: ✓ empty (filler check digit)"))
    else:
        checks.append(_verify_field(optional, opt_check, "Personal number"))
    # Composite (position 44): positions 1-10, 14-20 and 22-43 of line 2.
    composite_field = line2[0:10] + line2[13:20] + line2[21:43]
    checks.append(_verify_field(composite_field, comp_check, "Composite check"))

    return "TD3_PASSPORT", checks, meta


def _parse_td1(line1: str, line2: str, line3: str) -> tuple[str, list[tuple[bool, str]], dict]:
    """Parse and validate TD1 (ID card) MRZ — 3 × 30 chars."""
    if len(line1) != 30 or len(line2) != 30 or len(line3) != 30:
        return "FORMAT_INVALID", [
            (False, f"TD1 requires 3 × 30 chars")
        ], {}

    checks: list[tuple[bool, str]] = []
    meta: dict = {}

    meta["doc_type"]  = line1[0]
    meta["country"]   = line1[2:5].replace("<", "")
    # Line 1: positions 6-14 document number, 15 check digit, 16-30 optional.
    doc_number = line1[5:14]
    doc_check  = line1[14]
    if doc_check == "<":
        # ICAO 9303 Part 5: a document number longer than 9 characters
        # continues in the optional field (positions 16+), followed by its
        # check digit and a filler; position 15 then holds '<'.
        extension = line1[15:30].split("<", 1)[0]
        if len(extension) >= 2:
            doc_number = doc_number + extension[:-1]
            doc_check  = extension[-1]
    meta["document_number"] = doc_number.replace("<", "")

    dob         = line2[0:6]
    dob_check   = line2[6]
    sex         = line2[7]
    expiry      = line2[8:14]
    expiry_check= line2[14]
    nationality = line2[15:18].replace("<", "")
    comp_check  = line2[29]

    meta["nationality"]     = nationality
    meta["sex"]             = {"M": "Male", "F": "Female", "<": "Unspecified"}.get(sex, sex)
    meta["date_of_birth"]   = f"{dob[4:6]}/{dob[2:4]}/{'19' if int(dob[:2]) > 30 else '20'}{dob[:2]}"
    meta["expiry_date"]     = f"{expiry[4:6]}/{expiry[2:4]}/20{expiry[:2]}"

    name_raw = line3
    parts = name_raw.split("<<", 1)
    meta["surname"]     = parts[0].replace("<", " ").strip()
    meta["given_names"] = parts[1].replace("<", " ").strip() if len(parts) > 1 else ""

    checks.append(_verify_field(doc_number, doc_check, "Document number"))
    checks.append(_verify_field(dob, dob_check, "Date of birth"))
    checks.append(_verify_field(expiry, expiry_check, "Expiry date"))
    # Composite (line 2 position 30): line 1 positions 6-30, line 2 positions
    # 1-7, 9-15 and 19-29.
    composite = line1[5:30] + line2[0:7] + line2[8:15] + line2[18:29]
    checks.append(_verify_field(composite, comp_check, "Composite check"))

    return "TD1_ID_CARD", checks, meta


def _fmt_date(yymmdd: str, century_pivot: bool) -> str:
    """DD/MM/YYYY for display; raw value when the field is not six digits."""
    if not (len(yymmdd) == 6 and yymmdd.isdigit()):
        return yymmdd
    if century_pivot:
        century = "19" if int(yymmdd[:2]) > 30 else "20"
    else:
        century = "20"
    return f"{yymmdd[4:6]}/{yymmdd[2:4]}/{century}{yymmdd[:2]}"


def _parse_two_line(line1: str, line2: str) -> tuple[str, list[tuple[bool, str]], dict]:
    """Parse and validate TD2 (ICAO 9303 Part 6, 2 × 36), MRV-B (Part 7, 2 × 36)
    or MRV-A (Part 7, 2 × 44, document code 'V').

    Line 1: 1-2 document code, 3-5 issuing state, 6-end name.
    Line 2 (1-based positions):
      1-9 document number, 10 check digit, 11-13 nationality,
      14-19 date of birth, 20 check digit, 21 sex, 22-27 expiry, 28 check digit,
      TD2:   29-35 optional data, 36 composite check digit over 1-10, 14-20, 22-35.
      MRV-B: 29-36 optional data, no composite check digit.
      MRV-A: 29-44 optional data, no personal-number or composite check digit.
    TD3 passports (2 × 44, any code but 'V') are handled by _parse_td3.
    """
    width = len(line1)
    if width not in (36, 44) or len(line2) != width:
        return "FORMAT_INVALID", [
            (False, f"2-line MRZ requires 2 × 36 or 2 × 44 chars, "
                    f"got {len(line1)} and {len(line2)}")
        ], {}
    shape = f"2×{width}"
    if not all(re.fullmatch(r"[A-Z0-9<]+", l) for l in (line1, line2)):
        return "FORMAT_INVALID", [
            (False, f"{shape} MRZ contains characters outside A-Z, 0-9 and '<'")
        ], {}
    code = line1[0]
    if width == 44:
        if code != "V":
            return "FORMAT_INVALID", [
                (False, f"2×44 MRZ with document code '{line1[0:2]}' is not an MRV-A visa")
            ], {}
        doc_kind = "MRV_A_VISA"
    elif line1.startswith("IDFRA"):
        return _parse_fra_id(line1, line2)
    elif code == "V":
        doc_kind = "MRV_B_VISA"
    elif code in "ACI":
        doc_kind = "TD2_TRAVEL_DOC"
    else:
        return "FORMAT_INVALID", [
            (False, f"2×36 MRZ with document code '{line1[0:2]}': expected TD2 "
                    f"(A, C or I) or MRV-B visa (V)")
        ], {}

    checks: list[tuple[bool, str]] = []
    meta: dict = {}

    meta["doc_type"]    = line1[0:2].replace("<", "")
    meta["country"]     = line1[2:5].replace("<", "")
    parts               = line1[5:width].split("<<", 1)
    meta["surname"]     = parts[0].replace("<", " ").strip()
    meta["given_names"] = parts[1].replace("<", " ").strip() if len(parts) > 1 else ""

    doc_number   = line2[0:9]     # 1-9
    doc_check    = line2[9]       # 10
    nationality  = line2[10:13].replace("<", "")  # 11-13
    dob          = line2[13:19]   # 14-19
    dob_check    = line2[19]      # 20
    sex          = line2[20]      # 21
    expiry       = line2[21:27]   # 22-27
    expiry_check = line2[27]      # 28

    if doc_kind == "TD2_TRAVEL_DOC" and doc_check == "<":
        # ICAO 9303 Part 6: a document number longer than 9 characters
        # continues in the optional data (positions 29+), followed by its
        # check digit and a filler; position 10 then holds '<'.
        extension = line2[28:35].split("<", 1)[0]
        if len(extension) >= 2:
            doc_number = doc_number + extension[:-1]
            doc_check  = extension[-1]

    meta["document_number"] = doc_number.replace("<", "")
    meta["nationality"]     = nationality
    meta["date_of_birth"]   = _fmt_date(dob, century_pivot=True)
    meta["sex"]             = {"M": "Male", "F": "Female", "<": "Unspecified"}.get(sex, sex)
    meta["expiry_date"]     = _fmt_date(expiry, century_pivot=False)

    checks.append(_verify_field(doc_number, doc_check, "Document number"))
    checks.append(_verify_field(dob, dob_check, "Date of birth"))
    checks.append(_verify_field(expiry, expiry_check, "Expiry date"))
    if doc_kind == "TD2_TRAVEL_DOC":
        # Composite (position 36): positions 1-10, 14-20 and 22-35 of line 2.
        composite_field = line2[0:10] + line2[13:20] + line2[21:35]
        checks.append(_verify_field(composite_field, line2[35], "Composite check"))

    return doc_kind, checks, meta


def _parse_fra_id(line1: str, line2: str) -> tuple[str, list[tuple[bool, str]], dict]:
    """Parse and validate a French national ID card issued 1994-2021
    (2 × 36, national layout — not ICAO TD2). Cards issued since 2021 use TD1.

    Line 1 (1-based): 1-2 'ID', 3-5 'FRA', 6-30 surname,
      31-36 administrative code (department + office of issue).
    Line 2: 1-12 card number (1-4 issue year/month YYMM, 5-7 department,
      8-12 sequence), 13 check digit over 1-12, 14-27 given names,
      28-33 date of birth YYMMDD, 34 check digit over 28-33, 35 sex,
      36 overall check digit over all 36 characters of line 1 followed by
      positions 1-35 of line 2.
    All check digits use the ICAO 7-3-1 algorithm. The MRZ has no expiry date
    and no nationality field. Called by _parse_two_line once the line shape
    (2 × 36, A-Z 0-9 '<') and the 'IDFRA' prefix are established.
    """
    checks: list[tuple[bool, str]] = []
    meta: dict = {}

    number    = line2[0:12]   # 1-12
    num_check = line2[12]     # 13
    dob       = line2[27:33]  # 28-33
    dob_check = line2[33]     # 34
    sex       = line2[34]     # 35
    overall   = line2[35]     # 36

    meta["doc_type"]        = "ID"
    meta["country"]         = "FRA"
    meta["surname"]         = line1[5:30].replace("<", " ").strip()
    meta["given_names"]     = " ".join(line2[13:27].replace("<", " ").split())
    meta["document_number"] = number.replace("<", "")
    meta["administrative_code"] = line1[30:36].replace("<", "")
    if number[:4].isdigit() and 1 <= int(number[2:4]) <= 12:
        meta["issue_month"] = f"{number[2:4]}/{'19' if int(number[:2]) > 30 else '20'}{number[:2]}"
    meta["date_of_birth"]   = _fmt_date(dob, century_pivot=True)
    meta["sex"]             = {"M": "Male", "F": "Female", "<": "Unspecified"}.get(sex, sex)

    checks.append(_verify_field(number, num_check, "Document number"))
    checks.append(_verify_field(dob, dob_check, "Date of birth"))
    checks.append(_verify_field(line1 + line2[0:35], overall, "Composite check"))

    return "FRA_ID_CARD", checks, meta


_IMAGE_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"\xff\xd8\xff", ".jpg"),
    (b"II*\x00", ".tif"),
    (b"MM\x00*", ".tif"),
    (b"BM", ".bmp"),
    (b"GIF8", ".gif"),
    (b"%PDF", ".pdf"),
)


def _image_suffix(data: bytes) -> str:
    """File extension matching the image bytes (``.jpg`` when unknown)."""
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    for magic, suffix in _IMAGE_MAGIC:
        if data.startswith(magic):
            return suffix
    return ".jpg"


def _ocr_lines(mrz) -> list[str]:
    """MRZ lines from a passporteye 2.x ``MRZ`` object (or None).

    passporteye 2.x has no ``to_mrz()``; the OCR text is kept in
    ``aux['raw_text']`` (``aux['text']`` in older 2.x). It is split and
    cleaned with passporteye's own ``MRZOCRCleaner`` — the same lines
    passporteye parsed — and the result is validated by FakeSpotter's
    parsers, not by passporteye's ``valid`` flags.

    Returns [] (→ MRZ_NOT_FOUND) when passporteye found nothing or could not
    shape the OCR text into any MRZ layout (``mrz_type`` None): unreadable
    OCR is not evidence of a forged document.
    """
    if mrz is None or getattr(mrz, "mrz_type", None) is None:
        return []
    raw = mrz.aux.get("raw_text") or mrz.aux.get("text") or ""
    if not raw:
        return []
    from passporteye.mrz.text import MRZOCRCleaner

    return [l.strip().upper() for l in MRZOCRCleaner.apply(raw) if l.strip()]


def _detect_and_parse(lines: list[str]) -> tuple[str, list[tuple[bool, str]], dict]:
    """Auto-detect document type from MRZ lines and parse."""
    lines = [l.strip().upper() for l in lines if l.strip()]
    if len(lines) == 2 and all(len(l) == 44 for l in lines):
        if lines[0].startswith("V"):
            return _parse_two_line(lines[0], lines[1])
        return _parse_td3(lines[0], lines[1])
    if len(lines) == 2 and all(len(l) == 36 for l in lines):
        return _parse_two_line(lines[0], lines[1])
    if len(lines) == 3 and all(len(l) == 30 for l in lines):
        return _parse_td1(lines[0], lines[1], lines[2])
    lengths = [len(l) for l in lines]
    return "FORMAT_INVALID", [
        (False, f"Unrecognized MRZ format: {len(lines)} lines of lengths {lengths}. "
                f"Expected: TD3 or MRV-A (2×44), TD2 or MRV-B (2×36), TD1 (3×30), "
                f"French IDFRA ID card (2×36)")
    ], {}


# ---------------------------------------------------------------------------
# Tool: validate_mrz
# ---------------------------------------------------------------------------

class ValidateMRZInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    mrz_lines: list[str] = Field(
        default=[],
        description=(
            "MRZ lines as a list of strings. "
            "TD3 passport or MRV-A visa: 2 strings of 44 chars each. "
            "TD2 document or MRV-B visa: 2 strings of 36 chars each. "
            "TD1 ID card: 3 strings of 30 chars each. "
            "Use '<' for filler characters as printed on the document."
        ),
        max_length=3,
    )
    image_url: str = Field(
        "",
        description=(
            "Optional. URL of a document scan (JPEG/PNG). "
            "FakeSpotter will extract the MRZ via OCR (requires passporteye and "
            "the tesseract binary). "
            "Use mrz_lines for validated text input — more reliable."
        ),
    )
    lang:        Literal["en", "es"] = Field("en")
    report_mode: Literal["quick", "full"] = Field("quick")


def register_validate_mrz(mcp: MCPServer) -> None:

    @mcp.tool(
        name="validate_mrz",
        annotations={
            "title": "MRZ Validator",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def validate_mrz(params: ValidateMRZInput) -> str:
        """
        Validates the Machine Readable Zone (MRZ) of travel documents
        per ICAO Doc 9303 (passports, ID cards, visas).

        Each field in the MRZ has a published check digit computed with
        the ICAO weighted-mod-10 algorithm. If any digit was altered,
        the checksum fails mathematically — 0% FP/FN by construction.

        Validated fields (per document type):
          TD3 Passport:  Document number, Date of birth, Expiry date, Composite
          TD1 ID Card:   Document number, Date of birth, Expiry date, Composite
          TD2 (2×36):    Document number, Date of birth, Expiry date, Composite
          MRV-A / MRV-B: Document number, Date of birth, Expiry date
          visas          (Part 7 defines no personal-number or composite
                         check digit; code 'V', 2×44 or 2×36)
          French ID card Document number, Date of birth, Composite
          (IDFRA, 2×36)  (pre-2021 national layout: the composite covers
                         all of line 1 and positions 1-35 of line 2; this
                         MRZ has no expiry date or nationality)

        Extracted metadata:
          Surname, given names, nationality, document number,
          date of birth, sex, expiry date, document type.

        Input modes:
          mrz_lines: pre-extracted MRZ text (recommended, no external deps)
          image_url: document scan — requires passporteye (optional dep) and
                     the tesseract binary; returns MRZ_NOT_FOUND when no MRZ
                     is read from the image

        Verdicts:
          MRZ_VALID          — all checksums pass
          MRZ_CHECKSUM_FAILED — one or more fields have incorrect check digits
          MRZ_FORMAT_INVALID — lines do not match any known MRZ format

        Args:
            params.mrz_lines:  List of MRZ line strings
            params.image_url:  Optional document scan URL (OCR extraction)
            params.lang:       en | es
            params.report_mode: quick | full
        """
        try:
            flags: list[str] = []
            lines: list[str] = []

            if params.mrz_lines:
                lines = [l.strip().upper() for l in params.mrz_lines if l.strip()]
                flags.append("Input mode: pre-extracted MRZ text")

            elif params.image_url:
                # OCR extraction via passporteye
                flags.append("Input mode: image OCR (passporteye)")
                try:
                    import passporteye
                except ImportError:
                    return (
                        "[FakeSpotter Error] passporteye not installed — cannot process image. "
                        "Install with: pip install passporteye>=2.2,<3 "
                        "OR provide MRZ text directly via mrz_lines parameter."
                    )
                import tempfile, pathlib

                async with httpx.AsyncClient(follow_redirects=True, timeout=30,
                    headers={"User-Agent": "FakeSpotter/1.0 mrz-validator"}) as client:
                    resp = await client.get(params.image_url)
                    resp.raise_for_status()
                    img_bytes = resp.content

                # passporteye reads via imageio, which picks the decoder from
                # the file extension, so name the temp file after the content.
                with tempfile.NamedTemporaryFile(suffix=_image_suffix(img_bytes),
                                                 delete=False) as f:
                    f.write(img_bytes)
                    tmp_path = f.name
                try:
                    mrz = passporteye.read_mrz(tmp_path)
                except Exception as exc:
                    if type(exc).__name__ == "TesseractNotFoundError":
                        return (
                            "[FakeSpotter Error] Tesseract OCR is not installed — passporteye "
                            "needs the tesseract binary to read an MRZ from an image. "
                            "Install tesseract-ocr OR provide MRZ text directly via "
                            "mrz_lines parameter."
                        )
                    raise
                finally:
                    pathlib.Path(tmp_path).unlink(missing_ok=True)

                lines = _ocr_lines(mrz)
                if not lines:
                    return (
                        "[FakeSpotter] MRZ_NOT_FOUND: no MRZ detected in the image "
                        "(provide the MRZ text via mrz_lines to validate it)"
                    )
                flags.append(
                    f"OCR: {len(lines)} MRZ line(s) read; passporteye type guess "
                    f"{getattr(mrz, 'mrz_type', None) or 'none'}; its position-based "
                    f"OCR cleanup applied, checksums recomputed by FakeSpotter"
                )
            else:
                return "[FakeSpotter Error] Provide either mrz_lines or image_url."

            if not lines:
                return "[FakeSpotter Error] No MRZ lines to validate."

            # Parse and validate
            doc_type, checks, meta = _detect_and_parse(lines)

            failed  = [msg for ok, msg in checks if not ok]
            passed  = [msg for ok, msg in checks if ok]
            all_ok  = len(failed) == 0 and doc_type != "FORMAT_INVALID"

            for msg in passed:
                flags.append(msg)
            for msg in failed:
                flags.append(msg)

            if doc_type == "FORMAT_INVALID":
                verdict = "MRZ_FORMAT_INVALID"
                trust   = 0
            elif all_ok:
                verdict = "MRZ_VALID"
                trust   = 100
            else:
                verdict = "MRZ_CHECKSUM_FAILED"
                trust   = 0

            findings = {
                "verdict":          verdict,
                "trust_score":      trust,
                "document_type":    doc_type,
                "checksums_passed": len(passed),
                "checksums_failed": len(failed),
                "metadata":         meta,
                "forensic_flags":   flags,
            }

            if params.report_mode == "quick":
                label = (
                    i18n.t("verdict_authentic", params.lang) if verdict == "MRZ_VALID"
                    else i18n.t("verdict_fake", params.lang)
                )
                name = f"{meta.get('surname','')} {meta.get('given_names','')}".strip()
                country = meta.get("country", "?")
                return (
                    f"{label} ({trust}/100) — {verdict} [{doc_type}] | "
                    f"{name}, {country} | "
                    f"{len(passed)}/{len(checks)} checksums passed"
                )

            report = ForensicReporter.generate_report("validate_mrz", findings, params.lang)
            return ForensicReporter.format_certificate(report, findings)

        except Exception as exc:
            return f"[FakeSpotter Error] {type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_all(mcp: MCPServer) -> None:
    register_validate_mrz(mcp)
