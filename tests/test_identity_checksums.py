"""
Gap 2 — validate_bank_account and validate_mrz against publicly documented
specimen numbers, through the MCP client API.

Reference numbers:
  IBAN  GB82 WEST 1234 5698 7654 32, DE89 3704 0044 0532 0130 00,
        ES91 2100 0418 4502 0005 1332 — standard ISO 13616 / bank examples
        (the ES one is the example in the tool's own input description).
  CLABE 032180000118359719 — the example published for the CLABE standard.
  CBU   2850590940090418135201 — widely published BCRA-format example.
  CVU   built in-test from the BCRA algorithm (PSP prefix 0000003, fictitious
        account 0000012345678): there is no public specimen CVU.
  MRZ   ICAO Doc 9303 specimens (Part 4 TD3 "ERIKSSON ANNA MARIA" passport,
        Part 5 TD1 ID card, Part 6 TD2 rebuilt in-test with independent
        check digits, Part 7 MRV-B visa layout); French pre-2021 national
        ID card (IDFRA, 2×36) rebuilt in-test, matching passporteye's example
        and the Wikimedia specimen's field check digits.

The reference implementations below follow the published specs and are
checked against the specimens, so an expected failure points at the tool.
"""
from __future__ import annotations

import pytest

from tests.mcp_client import call_tool

# ---------------------------------------------------------------------------
# Spec reference implementations (independent of src/)
# ---------------------------------------------------------------------------


def _bcra_check(digits: str, weights: list[int]) -> int:
    return (10 - sum(int(d) * w for d, w in zip(digits, weights)) % 10) % 10


def _cbu_is_valid(cbu: str) -> bool:
    """BCRA Comunicacion A 2795: block 1 weights 7139713, block 2 3971397139713."""
    return (
        int(cbu[7]) == _bcra_check(cbu[:7], [7, 1, 3, 9, 7, 1, 3])
        and int(cbu[21]) == _bcra_check(cbu[8:21], [3, 9, 7, 1, 3, 9, 7, 1, 3, 9, 7, 1, 3])
    )


def _make_cvu(psp7: str, account13: str) -> str:
    c1 = _bcra_check(psp7, [7, 1, 3, 9, 7, 1, 3])
    c2 = _bcra_check(account13, [3, 9, 7, 1, 3, 9, 7, 1, 3, 9, 7, 1, 3])
    return f"{psp7}{c1}{account13}{c2}"


def _change_digit(value: str, pos: int) -> str:
    """Replace the digit at ``pos`` (index into the string) with a different one."""
    assert value[pos].isdigit()
    return value[:pos] + str((int(value[pos]) + 1) % 10) + value[pos + 1:]


IBANS = [
    "GB82 WEST 1234 5698 7654 32",
    "DE89 3704 0044 0532 0130 00",
    "ES91 2100 0418 4502 0005 1332",
]
CLABE = "032180000118359719"
CBU = "2850590940090418135201"
CVU = _make_cvu("0000003", "0000012345678")


def test_reference_algorithms_accept_specimens():
    assert _cbu_is_valid(CBU)
    assert _cbu_is_valid(CVU)
    for iban in IBANS:
        clean = iban.replace(" ", "")
        n = "".join(str(int(c, 36)) for c in clean[4:] + clean[:4])
        assert int(n) % 97 == 1


def _bank(number: str, fmt: str = "auto"):
    return call_tool("validate_bank_account", account_number=number, format=fmt)


# ---------------------------------------------------------------------------
# IBAN
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("iban", IBANS)
def test_iban_valid(iban):
    res = _bank(iban, "iban")
    assert "CHECKSUM_VALID [IBAN]" in res.text, res.text
    assert "IBAN checksum valid (mod 97 = 1)" in res.text


@pytest.mark.parametrize("iban", IBANS)
@pytest.mark.parametrize("which", ["check_digits", "bban"])
def test_iban_one_digit_changed_fails(iban, which):
    clean = iban.replace(" ", "")
    pos = 3 if which == "check_digits" else len(clean) - 2
    res = _bank(_change_digit(clean, pos), "iban")
    assert "CHECKSUM_INVALID [IBAN]" in res.text, res.text
    assert "IBAN checksum FAILED" in res.text


def test_iban_wrong_length_fails():
    res = _bank("GB82WEST123456987654", "iban")
    assert "CHECKSUM_INVALID [IBAN]" in res.text
    assert "Invalid length for GB IBAN: expected 22, got 20" in res.text


@pytest.mark.parametrize("iban", IBANS)
def test_iban_auto_detected(iban):
    res = _bank(iban)
    assert "CHECKSUM_VALID [IBAN]" in res.text, res.text


def test_iban_auto_detected_invalid_is_still_checked():
    clean = IBANS[0].replace(" ", "")
    assert "CHECKSUM_INVALID [IBAN]" in _bank(_change_digit(clean, 3)).text


# ---------------------------------------------------------------------------
# CLABE
# ---------------------------------------------------------------------------


def test_clabe_valid():
    res = _bank(CLABE, "clabe")
    assert "CHECKSUM_VALID [CLABE]" in res.text, res.text
    assert "Bank: 032 | City: 180 | Account: 00011835971" in res.text


@pytest.mark.parametrize("pos", [0, 8, 17])
def test_clabe_one_digit_changed_fails(pos):
    res = _bank(_change_digit(CLABE, pos), "clabe")
    assert "CHECKSUM_INVALID [CLABE]" in res.text, res.text
    assert "CLABE check digit FAILED" in res.text


def test_clabe_auto_detected():
    assert "CHECKSUM_VALID [CLABE]" in _bank(CLABE).text


# ---------------------------------------------------------------------------
# CBU / CVU
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("fmt", ["cbu", "auto"])
def test_cbu_valid(fmt):
    assert "CHECKSUM_VALID [CBU]" in _bank(CBU, fmt).text


def test_cvu_valid():
    assert "CHECKSUM_VALID [CVU]" in _bank(CVU, "cvu").text


@pytest.mark.parametrize("pos", [2, 7, 12, 21])
def test_cbu_one_digit_changed_fails(pos):
    changed = _change_digit(CBU, pos)
    assert not _cbu_is_valid(changed)
    res = _bank(changed, "cbu")
    assert "CHECKSUM_INVALID [CBU]" in res.text, res.text


@pytest.mark.parametrize("pos", [5, 7, 15, 21])
def test_cvu_one_digit_changed_fails(pos):
    changed = _change_digit(CVU, pos)
    assert not _cbu_is_valid(changed)
    res = _bank(changed, "cvu")
    assert "CHECKSUM_INVALID [CVU]" in res.text, res.text


@pytest.mark.parametrize("pos", range(22))
def test_cbu_every_single_digit_change_agrees_with_bcra(pos):
    changed = _change_digit(CBU, pos)
    res = _bank(changed, "cbu")
    expected = "CHECKSUM_VALID [CBU]" if _cbu_is_valid(changed) else "CHECKSUM_INVALID [CBU]"
    assert expected in res.text, res.text


def test_cbu_detail_reports_bank_branch_account():
    res = _bank(CBU, "cbu")
    assert "Bank: 285 | Branch: 0590 | Account: 4009041813520" in res.text, res.text


# ---------------------------------------------------------------------------
# Unrecognised formats
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["12345", "1234567890123456789012345", "ABCDEFG"])
def test_unrecognized_format(value):
    res = _bank(value)
    assert res.text.startswith("[FakeSpotter] FORMAT_UNRECOGNIZED"), res.text


def test_wrong_length_for_explicit_format():
    res = _bank("12345", "clabe")
    assert "CHECKSUM_INVALID [CLABE]" in res.text
    assert "must be exactly 18 digits" in res.text


# ---------------------------------------------------------------------------
# MRZ — ICAO Doc 9303 specimens
# ---------------------------------------------------------------------------

TD3 = [
    "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
]
TD1 = [
    "I<UTOD231458907<<<<<<<<<<<<<<<",
    "7408122F1204159UTO<<<<<<<<<<<6",
    "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
]


def _icao_check(field: str) -> int:
    values = {**{str(d): d for d in range(10)}, "<": 0,
              **{c: i + 10 for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")}}
    return sum(values[c] * (7, 3, 1)[i % 3] for i, c in enumerate(field)) % 10


def test_icao_specimens_are_valid_by_spec():
    l2 = TD3[1]
    assert int(l2[9]) == _icao_check(l2[0:9])
    assert int(l2[19]) == _icao_check(l2[13:19])
    assert int(l2[27]) == _icao_check(l2[21:27])
    assert int(l2[42]) == _icao_check(l2[28:42])
    assert int(l2[43]) == _icao_check(l2[0:10] + l2[13:20] + l2[21:43])
    a, b, _ = TD1
    assert int(a[14]) == _icao_check(a[5:14])
    assert int(b[29]) == _icao_check(a[5:30] + b[0:7] + b[8:15] + b[18:29])


def _mrz(lines: list[str]):
    return call_tool("validate_mrz", mrz_lines=lines, report_mode="full")


def _mutate(lines: list[str], line: int, pos: int) -> list[str]:
    out = list(lines)
    out[line] = _change_digit(out[line], pos)
    return out


def test_td3_specimen_valid():
    res = _mrz(TD3)
    assert res.verdict == "MRZ_VALID", res.text
    assert "Composite check: ✓ checksum valid" in res.text
    assert "Personal number: ✓ checksum valid" in res.text


def _td3_with(personal14: str, personal_check: str) -> list[str]:
    """TD3 specimen with a different personal-number field and recomputed composite."""
    l2 = TD3[1][:28] + personal14 + personal_check
    return [TD3[0], l2 + str(_icao_check(l2[0:10] + l2[13:20] + l2[21:43]))]


def test_td3_empty_personal_number_with_filler_check_is_valid():
    res = _mrz(_td3_with("<" * 14, "<"))
    assert res.verdict == "MRZ_VALID", res.text


def test_td3_personal_number_changed_with_recomputed_composite_fails():
    # Composite recomputed over the forged field, so only the personal-number check catches it.
    lines = _td3_with("ZE184226C<<<<<", "1")
    assert int(lines[1][42]) != _icao_check(lines[1][28:42])
    res = _mrz(lines)
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Personal number: ✗ checksum FAILED" in res.text
    assert "Composite check: ✓ checksum valid" in res.text


@pytest.mark.parametrize("pos", [3, 5, 14, 17, 22, 30])
def test_td3_changed_composite_covered_digit_fails(pos):
    # A +1 change to one digit shifts the weighted sum by 7, 3 or 1, never 0 mod 10,
    # so the field check and the composite check must both catch it.
    res = _mrz(_mutate(TD3, 1, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Composite check: ✗ checksum FAILED" in res.text, res.text


def test_td3_specimen_fields_parsed():
    res = call_tool("validate_mrz", mrz_lines=TD3)
    assert "[TD3_PASSPORT]" in res.text
    assert "ERIKSSON ANNA MARIA, UTO" in res.text


@pytest.mark.parametrize("pos,label", [
    (9, "Document number"),
    (19, "Date of birth"),
    (27, "Expiry date"),
])
def test_td3_changed_check_digit_fails(pos, label):
    res = _mrz(_mutate(TD3, 1, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert f"{label}: ✗ checksum FAILED" in res.text


@pytest.mark.parametrize("pos", [42, 43], ids=["personal_number_check", "composite_check"])
def test_td3_changed_trailing_check_digit_fails(pos):
    res = _mrz(_mutate(TD3, 1, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text


def test_td1_specimen_valid():
    res = _mrz(TD1)
    assert res.verdict == "MRZ_VALID", res.text
    assert "Composite check: ✓ checksum valid" in res.text
    quick = call_tool("validate_mrz", mrz_lines=TD1)
    assert "MRZ_VALID [TD1_ID_CARD]" in quick.text
    assert "4/4 checksums passed" in quick.text


@pytest.mark.parametrize("line,pos,label", [
    (0, 14, "Document number"),
    (1, 6, "Date of birth"),
    (1, 14, "Expiry date"),
    (1, 29, "Composite check"),
])
def test_td1_changed_check_digit_fails(line, pos, label):
    res = _mrz(_mutate(TD1, line, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert f"{label}: ✗ checksum FAILED" in res.text


def _td1_long_number(number: str) -> list[str]:
    """TD1 with a >9-character document number (ICAO 9303 Part 5, note j)."""
    ext = number[9:] + str(_icao_check(number))
    l1 = ("I<UTO" + number[:9] + "<" + ext + "<").ljust(30, "<")
    l2 = TD1[1][:29]
    l2 += str(_icao_check(l1[5:30] + l2[0:7] + l2[8:15] + l2[18:29]))
    return [l1, l2, TD1[2]]


def test_td1_long_document_number_is_valid():
    lines = _td1_long_number("D23145890734")
    res = _mrz(lines)
    assert res.verdict == "MRZ_VALID", res.text
    assert "Document number: ✓ checksum valid" in res.text


def test_td1_long_document_number_changed_fails():
    lines = _td1_long_number("D23145890734")
    lines[0] = lines[0][:16] + ("9" if lines[0][16] != "9" else "8") + lines[0][17:]
    res = _mrz(lines)
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Document number: ✗ checksum FAILED" in res.text


def test_td1_changed_data_digit_fails():
    # Date of birth 740812 -> 740813: the check digit no longer matches.
    res = _mrz(_mutate(TD1, 1, 5))
    assert res.verdict == "MRZ_CHECKSUM_FAILED"
    assert "Date of birth: ✗ checksum FAILED" in res.text


def test_mrz_format_invalid():
    res = _mrz([TD3[0][:40], TD3[1][:40]])
    assert res.verdict == "MRZ_FORMAT_INVALID", res.text


def test_mrz_requires_input():
    res = call_tool("validate_mrz")
    assert res.text == "[FakeSpotter Error] Provide either mrz_lines or image_url."


# ---------------------------------------------------------------------------
# MRZ — TD2 (ICAO 9303 Part 6, 2 × 36) and MRV-B visas (Part 7, 2 × 36)
#
# Line 2 layout, 1-based: 1-9 document number, 10 check, 11-13 nationality,
# 14-19 birth date, 20 check, 21 sex, 22-27 expiry, 28 check,
# TD2: 29-35 optional data, 36 composite over 1-10 + 14-20 + 22-35.
# MRV-B: 29-36 optional data, no composite.
# Check digits below come from the in-test _icao_check, never from src/.
# ---------------------------------------------------------------------------


def _td2(code: str = "I<", number: str = "D23145890", optional: str = "<<<<<<<") -> list[str]:
    assert len(code) == 2 and len(optional) == 7
    l1 = (code + "UTO" + "ERIKSSON<<ANNA<MARIA").ljust(36, "<")
    num9 = number[:9].ljust(9, "<")
    if len(number) > 9:
        # Part 6: a long number continues in the optional data; position 10 is '<'.
        optional = (number[9:] + str(_icao_check(number)) + "<").ljust(7, "<")
        l2 = num9 + "<"
    else:
        l2 = num9 + str(_icao_check(num9))
    l2 += "UTO" + "740812" + str(_icao_check("740812")) + "F"
    l2 += "120415" + str(_icao_check("120415")) + optional
    l2 += str(_icao_check(l2[0:10] + l2[13:20] + l2[21:35]))
    assert len(l1) == len(l2) == 36
    return [l1, l2]


TD2 = _td2()


def _mrv_b(number: str = "L8988901C", optional: str = "<" * 8) -> list[str]:
    l1 = "V<UTOERIKSSON<<ANNA<MARIA".ljust(36, "<")
    l2 = number + str(_icao_check(number)) + "XXX" + "400907" + str(_icao_check("400907"))
    l2 += "F" + "961210" + str(_icao_check("961210")) + optional
    assert len(l2) == 36
    return [l1, l2]


MRV_B = _mrv_b()


def test_td2_specimen_matches_icao_part6_example():
    # Same characters as the ICAO 9303 Part 6 TD2 specimen.
    assert TD2 == [
        "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<",
        "D231458907UTO7408122F1204159<<<<<<<6",
    ]


def test_td2_specimen_valid():
    res = _mrz(TD2)
    assert res.verdict == "MRZ_VALID", res.text
    for label in ("Document number", "Date of birth", "Expiry date", "Composite check"):
        assert f"{label}: ✓ checksum valid" in res.text
    quick = call_tool("validate_mrz", mrz_lines=TD2)
    assert "MRZ_VALID [TD2_TRAVEL_DOC]" in quick.text, quick.text
    assert "ERIKSSON ANNA MARIA, UTO" in quick.text
    assert "4/4 checksums passed" in quick.text


def test_td2_quick_spanish():
    res = call_tool("validate_mrz", mrz_lines=TD2, lang="es")
    assert res.text.startswith(
        "✓ AUTÉNTICO / VERIFICADO (100/100) — MRZ_VALID [TD2_TRAVEL_DOC]"
    ), res.text


def test_td2_optional_data_is_covered_by_composite():
    # Non-filler optional data with a composite computed over 1-10 + 14-20 + 22-35.
    lines = _td2(optional="AB12345")
    assert "MRZ_VALID [TD2_TRAVEL_DOC]" in call_tool("validate_mrz", mrz_lines=lines).text
    # Changing an optional-data digit only breaks the composite.
    res = _mrz(_mutate(lines, 1, 31))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Composite check: ✗ checksum FAILED" in res.text
    assert "Expiry date: ✓ checksum valid" in res.text


_TD2_LABELS = {"Document number", "Date of birth", "Expiry date", "Composite check"}


@pytest.mark.parametrize("pos,label", [
    (9, "Document number"),
    (19, "Date of birth"),
    (27, "Expiry date"),
    (35, "Composite check"),
])
def test_td2_changed_check_digit_fails(pos, label):
    res = _mrz(_mutate(TD2, 1, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert f"{label}: ✗ checksum FAILED" in res.text, res.text
    # Field check digits (positions 10, 20, 28) are inside the composite range,
    # so changing one also breaks the composite; the other fields stay valid.
    for other in _TD2_LABELS - {label, "Composite check"}:
        assert f"{other}: ✓ checksum valid" in res.text, res.text
    assert "Composite check: ✗ checksum FAILED" in res.text, res.text


@pytest.mark.parametrize("pos", [3, 14, 23])
def test_td2_changed_data_digit_fails_field_and_composite(pos):
    res = _mrz(_mutate(TD2, 1, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Composite check: ✗ checksum FAILED" in res.text


def test_td2_long_document_number():
    lines = _td2(number="D23145890734")
    res = _mrz(lines)
    assert res.verdict == "MRZ_VALID", res.text
    assert "Document number: ✓ checksum valid" in res.text
    bad = list(lines)
    bad[1] = bad[1][:29] + ("9" if bad[1][29] != "9" else "8") + bad[1][30:]
    res = _mrz(bad)
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Document number: ✗ checksum FAILED" in res.text


def test_mrv_b_visa_valid_without_composite():
    quick = call_tool("validate_mrz", mrz_lines=MRV_B)
    assert "MRZ_VALID [MRV_B_VISA]" in quick.text, quick.text
    assert "3/3 checksums passed" in quick.text
    res = _mrz(MRV_B)
    assert res.verdict == "MRZ_VALID", res.text
    assert "Composite check" not in res.text


@pytest.mark.parametrize("pos,label", [
    (9, "Document number"),
    (19, "Date of birth"),
    (27, "Expiry date"),
])
def test_mrv_b_changed_check_digit_fails(pos, label):
    res = _mrz(_mutate(MRV_B, 1, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert f"{label}: ✗ checksum FAILED" in res.text


@pytest.mark.parametrize("lines,message", [
    (["P<" + TD2[0][2:], TD2[1]], "expected TD2 (A, C or I) or MRV-B visa (V)"),
    ([TD2[0], TD2[1][:20] + "-" + TD2[1][21:]], "characters outside A-Z, 0-9 and '<'"),
], ids=["passport_code", "bad_character"])
def test_2x36_not_td2_shaped_is_format_invalid(lines, message):
    res = _mrz(lines)
    assert res.verdict == "MRZ_FORMAT_INVALID", res.text
    assert message in res.text, res.text


def test_mixed_line_lengths_are_format_invalid():
    res = _mrz([TD2[0], TD3[1]])
    assert res.verdict == "MRZ_FORMAT_INVALID", res.text
    assert "TD2 or MRV-B (2×36)" in res.text


# ---------------------------------------------------------------------------
# MRZ — French national ID card, pre-2021 (2 × 36, national non-ICAO layout)
#
# Line 1, 1-based: 1-2 'ID', 3-5 'FRA', 6-30 surname, 31-36 administrative
# code (department + office). Line 2: 1-12 card number (YYMM of issue,
# 3-character department, 5-digit sequence), 13 check over 1-12,
# 14-27 given names, 28-33 birth date, 34 check over 28-33, 35 sex,
# 36 overall check over line 1 (all 36) + line 2 positions 1-35.
# Check digits come from the in-test _icao_check, never from src/.
# ---------------------------------------------------------------------------


def _fra_id(surname: str = "DUPONT<DURAND", admin: str = "752013",
            number: str = "150775201234", names: str = "MARIE<<CLAIRE",
            dob: str = "850315", sex: str = "F") -> list[str]:
    l1 = "IDFRA" + surname.ljust(25, "<") + admin
    l2 = number + str(_icao_check(number)) + names.ljust(14, "<")
    l2 += dob + str(_icao_check(dob)) + sex
    l2 += str(_icao_check(l1 + l2))
    assert len(l1) == len(l2) == 36
    return [l1, l2]


FRA_ID = _fra_id()
# Card from the Wikimedia specimen (CORINNE BERTHIER): its printed card-number
# and birth-date check digits agree with the in-test 7-3-1 helper.
FRA_ID_SPECIMEN = _fra_id(surname="BERTHIER", admin="<<<<<<", number="880692310285",
                          names="CORINNE", dob="651206", sex="F")


def test_fra_id_matches_published_examples():
    # passporteye 2.3's FRA_ID doctest example, character for character.
    assert FRA_ID == [
        "IDFRADUPONT<DURAND<<<<<<<<<<<<752013",
        "1507752012349MARIE<<CLAIRE<8503150F9",
    ]
    assert FRA_ID_SPECIMEN[1][:35] == "8806923102858CORINNE<<<<<<<6512068F"


@pytest.mark.parametrize("lines", [FRA_ID, FRA_ID_SPECIMEN], ids=["passporteye", "specimen"])
def test_fra_id_valid(lines):
    res = _mrz(lines)
    assert res.verdict == "MRZ_VALID", res.text
    for label in ("Document number", "Date of birth", "Composite check"):
        assert f"{label}: ✓ checksum valid" in res.text, res.text
    assert "Expiry date" not in res.text
    quick = call_tool("validate_mrz", mrz_lines=lines)
    assert "MRZ_VALID [FRA_ID_CARD]" in quick.text, quick.text
    assert "3/3 checksums passed" in quick.text


def test_fra_id_fields_parsed():
    quick = call_tool("validate_mrz", mrz_lines=FRA_ID)
    # Surname from line 1 (compound, '<' → space), given names from line 2.
    assert "DUPONT DURAND MARIE CLAIRE, FRA" in quick.text, quick.text


def test_fra_id_quick_spanish():
    res = call_tool("validate_mrz", mrz_lines=FRA_ID, lang="es")
    assert res.text.startswith(
        "✓ AUTÉNTICO / VERIFICADO (100/100) — MRZ_VALID [FRA_ID_CARD]"
    ), res.text


@pytest.mark.parametrize("pos,label", [
    (12, "Document number"),
    (33, "Date of birth"),
    (35, "Composite check"),
])
def test_fra_id_changed_check_digit_fails(pos, label):
    res = _mrz(_mutate(FRA_ID, 1, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert f"{label}: ✗ checksum FAILED" in res.text, res.text
    # Field check digits sit inside the overall check's range (line 2, 1-35).
    assert "Composite check: ✗ checksum FAILED" in res.text, res.text
    for other in {"Document number", "Date of birth"} - {label}:
        assert f"{other}: ✓ checksum valid" in res.text, res.text


@pytest.mark.parametrize("line,pos,field_label", [
    (1, 3, "Document number"),       # issue month
    (1, 11, "Document number"),      # sequence number
    (1, 30, "Date of birth"),        # birth month
    (0, 33, None),                   # administrative code: line 1, overall only
], ids=["issue_month", "sequence", "birth_date", "admin_code"])
def test_fra_id_changed_data_digit_fails(line, pos, field_label):
    res = _mrz(_mutate(FRA_ID, line, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "Composite check: ✗ checksum FAILED" in res.text, res.text
    if field_label:
        assert f"{field_label}: ✗ checksum FAILED" in res.text, res.text
    else:
        assert "Document number: ✓ checksum valid" in res.text
        assert "Date of birth: ✓ checksum valid" in res.text


def test_fra_id_names_are_covered_only_by_overall_check():
    # Line 1 surname and line 2 given names have no field check digit.
    for line, old, new in ((0, "DUPONT", "DUPONS"), (1, "MARIE", "MARIA")):
        forged = list(FRA_ID)
        forged[line] = forged[line].replace(old, new)
        res = _mrz(forged)
        assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
        assert "Composite check: ✗ checksum FAILED" in res.text, res.text
        assert "Document number: ✓ checksum valid" in res.text


def test_2x36_routing_is_unchanged_by_fra_id():
    # Only the exact 'IDFRA' prefix leaves the TD2 / MRV-B path.
    assert "MRZ_VALID [TD2_TRAVEL_DOC]" in call_tool("validate_mrz", mrz_lines=TD2).text
    assert "MRZ_VALID [MRV_B_VISA]" in call_tool("validate_mrz", mrz_lines=MRV_B).text
    # An ICAO TD2 ID card issued by France ('I<FRA') stays TD2.
    td2_fra = _td2(code="I<")
    td2_fra = [td2_fra[0][:2] + "FRA" + td2_fra[0][5:], td2_fra[1]]
    assert "MRZ_VALID [TD2_TRAVEL_DOC]" in call_tool("validate_mrz", mrz_lines=td2_fra).text
    # A TD2 'ID' card from another state is TD2, not FRA_ID.
    td2_id = _td2(code="ID")
    assert "MRZ_VALID [TD2_TRAVEL_DOC]" in call_tool("validate_mrz", mrz_lines=td2_id).text
    # A TD2-shaped line 2 under an IDFRA line 1 is checked by the French rules.
    res = _mrz(["IDFRA" + TD2[0][5:], TD2[1]])
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert "[FRA_ID_CARD]" in call_tool("validate_mrz", mrz_lines=["IDFRA" + TD2[0][5:], TD2[1]]).text


def test_fra_id_wrong_length_is_format_invalid():
    res = _mrz([FRA_ID[0][:35], FRA_ID[1][:35]])
    assert res.verdict == "MRZ_FORMAT_INVALID", res.text


# ---------------------------------------------------------------------------
# MRZ — MRV-A visas (ICAO 9303 Part 7, 2 × 44, document code 'V')
#
# Line 2 as TD3 up to position 28; 29-44 optional data. Part 7 defines no
# personal-number and no composite check digit, so positions 43-44 are data.
# ---------------------------------------------------------------------------

# Example from passporteye's MRZ docstring (US visa layout): positions 43-44
# hold optional data ("85"), not check digits.
MRV_A_US = [
    "VIUSATRAVELER<<HAPPYPERSON<<<<<<<<<<<<<<<<<<",
    "555123ABC6GBR6502056F04122361FLNDDDAM5803085",
]


def _mrv_a(number: str = "L8988901C", optional: str = "<" * 16) -> list[str]:
    l1 = "VIUTOERIKSSON<<ANNA<MARIA".ljust(44, "<")
    l2 = number + str(_icao_check(number)) + "XXX" + "400907" + str(_icao_check("400907"))
    l2 += "F" + "961210" + str(_icao_check("961210")) + optional
    assert len(l2) == 44
    return [l1, l2]


MRV_A = _mrv_a()


def test_mrv_a_examples_are_valid_by_spec():
    for _, l2 in (MRV_A_US, MRV_A):
        assert int(l2[9]) == _icao_check(l2[0:9])
        assert int(l2[19]) == _icao_check(l2[13:19])
        assert int(l2[27]) == _icao_check(l2[21:27])
    # ICAO 9303 Part 7 specimen field values, optional data left as fillers.
    assert MRV_A[1] == "L8988901C4XXX4009078F9612109<<<<<<<<<<<<<<<<"


@pytest.mark.parametrize("lines", [MRV_A_US, MRV_A], ids=["us_layout", "icao_specimen"])
def test_mrv_a_visa_valid_without_personal_or_composite(lines):
    quick = call_tool("validate_mrz", mrz_lines=lines)
    assert "MRZ_VALID [MRV_A_VISA]" in quick.text, quick.text
    assert "3/3 checksums passed" in quick.text
    res = _mrz(lines)
    assert res.verdict == "MRZ_VALID", res.text
    assert "Composite check" not in res.text
    assert "Personal number" not in res.text


def test_mrv_a_optional_data_is_not_checksummed():
    res = _mrz(_mrv_a(optional="ZE184226B<<<<<77"))
    assert res.verdict == "MRZ_VALID", res.text


@pytest.mark.parametrize("pos,label", [
    (9, "Document number"),
    (19, "Date of birth"),
    (27, "Expiry date"),
])
def test_mrv_a_changed_check_digit_fails(pos, label):
    res = _mrz(_mutate(MRV_A_US, 1, pos))
    assert res.verdict == "MRZ_CHECKSUM_FAILED", res.text
    assert f"{label}: ✗ checksum FAILED" in res.text, res.text


def test_2x44_non_visa_is_still_td3():
    # Only code 'V' leaves the TD3 path: a passport keeps all five checks.
    quick = call_tool("validate_mrz", mrz_lines=TD3)
    assert "MRZ_VALID [TD3_PASSPORT]" in quick.text
    assert "5/5 checksums passed" in quick.text
