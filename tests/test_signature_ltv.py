"""
S28 — long-term validation (DSS/VRI, document timestamps) and revocation
(``revocation_mode`` soft-fail / hard-fail) for verify_digital_signature and
verify_rfc3161_timestamp.

Everything is real: certificates, CRLs and OCSP responses are built with
``cryptography`` (tests/pki.py), signed / embedded / timestamped with pyHanko,
and the tools are called only through the public MCP client. CRLs that a
certificate points to by URL are served by the offline HTTP fixture; an
unserved URL behaves like an unreachable host, so nothing leaves the machine.
Trust comes from the public ``trust_roots_pem`` parameter.
"""
from __future__ import annotations

import datetime as dt
from functools import lru_cache

import pytest

from tests import pki
from tests.mcp_client import call_tool, list_tools

PDF_URL = "https://files.example.test/ltv.pdf"
CRL_URL = "http://crl.example.test/root.crl"


def _ago(days: float) -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)


def _root_pem() -> str:
    return pki.to_pem(pki.test_pki().root.cert)


def _mode(mode: str | None) -> dict:
    """``revocation_mode`` argument; ``None`` leaves it out (the default)."""
    return {} if mode is None else {"revocation_mode": mode}


def _sig(web, body: bytes, **params):
    web.serve(PDF_URL, body, "application/pdf")
    return call_tool("verify_digital_signature", file_url=PDF_URL, report_mode="full",
                     trust_roots_pem=_root_pem(), **params)


def _ts(web, body: bytes, **params):
    web.serve(PDF_URL, body, "application/pdf")
    return call_tool("verify_rfc3161_timestamp", pdf_url=PDF_URL, report_mode="full",
                     trust_roots_pem=_root_pem(), **params)


def _summary(label: str = "Signature 1 (Signature1)", *, ltv: bool, status: str,
             source: str) -> tuple[str, str, str]:
    return (f"{label}: ltv_validated={str(ltv).lower()}",
            f"revocation_status={status}", f"revocation_source={source}")


def _assert_summary(text: str, label: str = "Signature 1 (Signature1)", *, ltv: bool,
                    status: str, source: str) -> None:
    line = next((ln for ln in text.splitlines() if f"{label}: ltv_validated=" in ln), None)
    assert line is not None, text
    for part in _summary(label, ltv=ltv, status=status, source=source):
        assert part in line, line


# ---------------------------------------------------------------------------
# Fixtures (module-scoped: certificates and PDFs are built once)
# ---------------------------------------------------------------------------

@lru_cache(maxsize=None)
def _identity(name: str) -> pki.Identity:
    if name == "plain":          # no CRL / OCSP pointers at all
        return pki.issue("Plain Supplier SA")
    if name == "revoked":
        return pki.issue("Revoked Supplier SA")
    if name == "with_crl_url":   # CRL distribution point served (or not) offline
        return pki.issue("Online Supplier SA", crl_url=CRL_URL)
    if name == "with_ocsp_url":  # OCSP responder URL that is never reachable here
        return pki.issue("OCSP Supplier SA", ocsp_url="http://ocsp.example.test/")
    if name == "established":    # valid since 400 days ago, no CRL / OCSP pointers
        return pki.issue("Established Supplier SA", valid_days=(-400, 3650))
    if name == "expired_intermediate":
        return pki.issue("Expired Intermediate CA", ca=True, valid_days=(-400, -30))
    if name == "signer_under_intermediate":
        return pki.issue("Intermediate Supplier SA", _identity("expired_intermediate"),
                         valid_days=(-390, 3000))
    if name == "revoked_tsa":
        from cryptography.x509.oid import ExtendedKeyUsageOID

        return pki.issue("Revoked TSA", eku=[ExtendedKeyUsageOID.TIME_STAMPING],
                         valid_days=(-400, 3650))
    raise KeyError(name)


@pytest.fixture(scope="module")
def unsigned() -> bytes:
    return pki.make_pdf()


@pytest.fixture(scope="module")
def plain_signed(unsigned) -> bytes:
    return pki.sign_pdf(unsigned, identity=_identity("plain"))


@pytest.fixture(scope="module")
def revoked_signed(unsigned) -> bytes:
    return pki.sign_pdf(unsigned, identity=_identity("revoked"))


def _revoking_crl(*identities, when=None):
    return pki.make_crl(revoked=[(i, when or _ago(1)) for i in identities])


@pytest.fixture(scope="module")
def expired_intermediate_ltv(unsigned) -> bytes:
    """Signer under an intermediate CA that expired 30 days ago.

    Signed with a signature timestamp 60 days ago (TSA still valid); the
    intermediate certificate is NOT in the signature, only in the DSS,
    together with a fresh CRL of the root (covering the intermediate and the
    TSA) and a CRL of the intermediate from signing time (covering the signer).
    """
    inter = _identity("expired_intermediate")
    signed = pki.sign_pdf(unsigned, identity=_identity("signer_under_intermediate"),
                          with_timestamp=True, tsa=pki.established_tsa(),
                          timestamp_dt=_ago(60))
    return pki.add_dss(signed, certs=[inter.cert], crls=[
        pki.make_crl(),
        pki.make_crl(inter, this_update=_ago(59), next_update=_ago(52)),
    ])


@pytest.fixture(scope="module")
def expired_signer_with_ltv(unsigned) -> bytes:
    """Signer expired 30 days ago, stamped 60 days ago, root CRL in the DSS."""
    signed = pki.sign_pdf(unsigned, identity=pki.expired_signer(), with_timestamp=True,
                          tsa=pki.established_tsa(), timestamp_dt=_ago(60))
    return pki.add_dss(signed, crls=[pki.make_crl()])


@pytest.fixture(scope="module")
def expired_signer_stamped_no_ltv(unsigned) -> bytes:
    """As above, without any revocation data (today's point-in-time case)."""
    return pki.sign_pdf(unsigned, identity=pki.expired_signer(), with_timestamp=True,
                        tsa=pki.established_tsa(), timestamp_dt=_ago(60))


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tool", ["verify_digital_signature", "verify_rfc3161_timestamp"])
def test_revocation_mode_in_schema(tool):
    schema = next(t for t in list_tools() if t.name == tool).input_schema
    text = str(schema)
    assert "revocation_mode" in text, text
    assert "soft-fail" in text and "hard-fail" in text, text


def test_revocation_mode_rejects_unknown_value(web, plain_signed):
    web.serve(PDF_URL, plain_signed, "application/pdf")
    res = call_tool("verify_digital_signature", file_url=PDF_URL, revocation_mode="require")
    assert res.is_error, res.text


# ---------------------------------------------------------------------------
# Revoked signer: never SIGNATURE_VALID
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["soft-fail", "hard-fail"])
def test_revoked_signer_crl_in_dss_is_invalid(web, revoked_signed, mode):
    # The signer certificate has no CRL distribution point, so certvalidator's
    # soft-fail would ignore the CRL; before S28 this came out SIGNATURE_VALID.
    body = pki.add_dss(revoked_signed, crls=[_revoking_crl(_identity("revoked"))])
    res = _sig(web, body, revocation_mode=mode)
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "certificate REVOKED — Common Name: Revoked Supplier SA" in res.text
    assert "(per CRL)" in res.text
    assert "VALID — signed by" not in res.text
    _assert_summary(res.text, ltv=False, status="revoked", source="embedded")


def test_revoked_signer_default_mode_is_invalid(web, revoked_signed):
    body = pki.add_dss(revoked_signed, crls=[_revoking_crl(_identity("revoked"))])
    res = _sig(web, body)
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "certificate REVOKED" in res.text


@pytest.mark.parametrize("mode", ["soft-fail", "hard-fail"])
def test_revoked_signer_ocsp_in_dss_is_invalid(web, revoked_signed, mode):
    ocsp = pki.make_ocsp(_identity("revoked"), revoked_at=_ago(2))
    res = _sig(web, pki.add_dss(revoked_signed, ocsps=[ocsp]), revocation_mode=mode)
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "certificate REVOKED" in res.text and "(per OCSP response)" in res.text


def test_revoked_signer_crl_in_vri_only_is_invalid(web, revoked_signed):
    body = pki.add_dss(revoked_signed, crls=[_revoking_crl(_identity("revoked"))],
                       vri_for="Signature1", vri_only=True)
    res = _sig(web, body)
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "certificate REVOKED" in res.text


def test_revoked_signer_quick_mode_is_not_authentic(web, revoked_signed):
    body = pki.add_dss(revoked_signed, crls=[_revoking_crl(_identity("revoked"))])
    web.serve(PDF_URL, body, "application/pdf")
    res = call_tool("verify_digital_signature", file_url=PDF_URL, trust_roots_pem=_root_pem())
    assert "SIGNATURE_INVALID" in res.text, res.text


def test_crl_from_other_issuer_does_not_revoke(web, plain_signed):
    # A CRL listing the signer's serial but signed by an unrelated CA proves nothing.
    forged = pki.make_crl(pki.unrelated_root(), revoked=[(_identity("plain"), _ago(1))])
    res = _sig(web, pki.add_dss(plain_signed, crls=[forged]))
    assert res.verdict == "SIGNATURE_VALID", res.text
    assert "REVOKED" not in res.text


def test_revoked_after_signature_timestamp_is_still_invalid(web, unsigned):
    # Expired signer, trusted timestamp while valid (point-in-time pass), but
    # revoked afterwards: the point-in-time pass alone would accept it (and
    # did before S28, without any revocation check); a revoked certificate is
    # never valid.
    signed = pki.sign_pdf(unsigned, identity=pki.expired_signer(), with_timestamp=True,
                          tsa=pki.established_tsa(), timestamp_dt=_ago(60))
    body = pki.add_dss(signed, crls=[
        pki.make_crl(revoked=[(pki.expired_signer(), _ago(40))], this_update=_ago(35))])
    res = _sig(web, body)
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "certificate REVOKED — Common Name: Expired Supplier SA" in res.text
    assert "VALID — signed by" not in res.text


def test_revoked_signer_via_fetched_crl(web, unsigned):
    identity = _identity("with_crl_url")
    web.serve(CRL_URL, _revoking_crl(identity).dump(), "application/pkix-crl")
    res = _sig(web, pki.sign_pdf(unsigned, identity=identity))
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "certificate REVOKED" in res.text
    assert CRL_URL in web.requested


# ---------------------------------------------------------------------------
# Revocation status established (good) and its source
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["soft-fail", "hard-fail"])
def test_good_crl_in_dss_is_valid_embedded(web, plain_signed, mode):
    res = _sig(web, pki.add_dss(plain_signed, crls=[pki.make_crl()]), revocation_mode=mode)
    assert res.verdict == "SIGNATURE_VALID", res.text
    _assert_summary(res.text, ltv=False, status="good", source="embedded")


def test_good_ocsp_in_dss_is_valid_hard_fail(web, unsigned):
    # certvalidator only consults OCSP for certificates that declare a
    # responder; this one does, but the responder is unreachable.
    identity = _identity("with_ocsp_url")
    signed = pki.sign_pdf(unsigned, identity=identity)
    ocsp = pki.make_ocsp(identity)
    res = _sig(web, pki.add_dss(signed, ocsps=[ocsp]), revocation_mode="hard-fail")
    assert res.verdict == "SIGNATURE_VALID", res.text
    _assert_summary(res.text, ltv=False, status="good", source="embedded")


@pytest.mark.parametrize("mode", ["soft-fail", "hard-fail"])
def test_good_crl_fetched(web, unsigned, mode):
    identity = _identity("with_crl_url")
    web.serve(CRL_URL, pki.make_crl().dump(), "application/pkix-crl")
    res = _sig(web, pki.sign_pdf(unsigned, identity=identity), revocation_mode=mode)
    assert res.verdict == "SIGNATURE_VALID", res.text
    _assert_summary(res.text, ltv=False, status="good", source="fetched")
    assert CRL_URL in web.requested


# ---------------------------------------------------------------------------
# hard-fail: unknown revocation status is not valid; soft-fail keeps today's
# behaviour
# ---------------------------------------------------------------------------

def test_no_revocation_data_soft_fail_is_valid(web, plain_signed):
    res = _sig(web, plain_signed)
    assert res.verdict == "SIGNATURE_VALID", res.text
    _assert_summary(res.text, ltv=False, status="unknown", source="none")
    assert "Revocation mode: soft-fail" in res.text


def test_no_revocation_data_hard_fail_is_invalid(web, plain_signed):
    res = _sig(web, plain_signed, revocation_mode="hard-fail")
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "revocation status could not be established" in res.text
    assert "VALID — signed by" not in res.text


def test_crl_fetch_impossible_hard_fail_is_invalid(web, unsigned):
    # The CRL URL is not served: the offline fixture answers ConnectError.
    body = pki.sign_pdf(unsigned, identity=_identity("with_crl_url"))
    res = _sig(web, body, revocation_mode="hard-fail")
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "revocation status could not be established" in res.text
    assert CRL_URL in web.requested


def test_crl_fetch_impossible_soft_fail_is_valid(web, unsigned):
    body = pki.sign_pdf(unsigned, identity=_identity("with_crl_url"))
    res = _sig(web, body)
    assert res.verdict == "SIGNATURE_VALID", res.text
    _assert_summary(res.text, ltv=False, status="unknown", source="none")


def test_stale_embedded_crl_established_at_signature_timestamp(web, unsigned):
    # Valid signer; the only CRL in the DSS expired long ago (nextUpdate 50
    # days ago), so the status cannot be established now, but it can at the
    # trusted signature timestamp 60 days ago (LTV). In hard-fail the same
    # stale CRL cannot establish the TSA's status now, so the timestamp
    # proves nothing and the result is not valid.
    signed = pki.sign_pdf(unsigned, identity=_identity("established"), with_timestamp=True,
                          tsa=pki.established_tsa(), timestamp_dt=_ago(60))
    body = pki.add_dss(signed, crls=[pki.make_crl(this_update=_ago(59), next_update=_ago(50))])
    res = _sig(web, body)
    assert res.verdict == "SIGNATURE_VALID", res.text
    _assert_summary(res.text, ltv=True, status="good", source="embedded")
    hard = _sig(web, body, revocation_mode="hard-fail")
    assert hard.verdict == "SIGNATURE_INVALID", hard.text
    assert "revocation status could not be established" in hard.text


# ---------------------------------------------------------------------------
# Long-term validation with embedded data
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("mode", [None, "soft-fail", "hard-fail"])
def test_expired_intermediate_validates_with_ltv(web, expired_intermediate_ltv, mode):
    # Before S28: SIGNATURE_INVALID (the DSS was ignored, so the
    # intermediate could not even be found, and an expired intermediate never
    # got a point-in-time pass).
    res = _sig(web, expired_intermediate_ltv, **_mode(mode))
    assert res.verdict == "SIGNATURE_VALID", res.text
    assert ("certificate chain does not validate at the current time, but did at the "
            "trusted signature timestamp") in res.text
    assert "long-term validation at" in res.text
    _assert_summary(res.text, ltv=True, status="good", source="embedded")
    assert "VALID — signed by Intermediate Supplier SA (AR)" in res.text


def test_expired_intermediate_without_ltv_data_is_not_valid(web, unsigned):
    inter = _identity("expired_intermediate")
    signed = pki.sign_pdf(unsigned, identity=_identity("signer_under_intermediate"),
                          with_timestamp=True, tsa=pki.established_tsa(),
                          timestamp_dt=_ago(60))
    res = _sig(web, pki.add_dss(signed, certs=[inter.cert]), revocation_mode="hard-fail")
    assert res.verdict != "SIGNATURE_VALID", res.text


def test_expired_intermediate_revoked_is_invalid(web, unsigned):
    inter = _identity("expired_intermediate")
    signed = pki.sign_pdf(unsigned, identity=_identity("signer_under_intermediate"),
                          with_timestamp=True, tsa=pki.established_tsa(),
                          timestamp_dt=_ago(60))
    body = pki.add_dss(signed, certs=[inter.cert], crls=[
        pki.make_crl(revoked=[(inter, _ago(100))]),
        pki.make_crl(inter, this_update=_ago(59), next_update=_ago(52)),
    ])
    res = _sig(web, body)
    assert res.verdict == "SIGNATURE_INVALID", res.text
    assert "certificate REVOKED — Common Name: Expired Intermediate CA" in res.text


@pytest.mark.parametrize("mode", ["soft-fail", "hard-fail"])
def test_expired_signer_with_ltv_data(web, expired_signer_with_ltv, mode):
    res = _sig(web, expired_signer_with_ltv, revocation_mode=mode)
    assert res.verdict == "SIGNATURE_VALID", res.text
    assert "but was valid at the trusted signature timestamp" in res.text
    _assert_summary(res.text, ltv=True, status="good", source="embedded")


def test_expired_signer_without_ltv_data_soft_fail_keeps_point_in_time(
        web, expired_signer_stamped_no_ltv):
    res = _sig(web, expired_signer_stamped_no_ltv)
    assert res.verdict == "SIGNATURE_VALID", res.text
    assert "(point-in-time validation)" in res.text
    _assert_summary(res.text, ltv=False, status="unknown", source="none")


def test_expired_signer_without_ltv_data_hard_fail_is_not_valid(
        web, expired_signer_stamped_no_ltv):
    res = _sig(web, expired_signer_stamped_no_ltv, revocation_mode="hard-fail")
    assert res.verdict != "SIGNATURE_VALID", res.text
    assert "VALID — signed by" not in res.text


def test_document_timestamp_is_proof_of_existence(web, unsigned):
    # No signature timestamp: the expired signer is validated at the time of
    # a later trusted document timestamp (45 days ago, before it expired).
    signed = pki.sign_pdf(unsigned, identity=pki.expired_signer())
    body = pki.add_dss(signed, crls=[pki.make_crl()])
    body = pki.add_document_timestamp(body, tsa=pki.established_tsa(), timestamp_dt=_ago(45))
    res = _sig(web, body, revocation_mode="hard-fail")
    assert res.verdict == "SIGNATURE_VALID", res.text
    assert "but was valid at the trusted document timestamp 'DocTS1'" in res.text
    assert "Document timestamp 'DocTS1':" in res.text and "(trusted" in res.text
    _assert_summary(res.text, ltv=True, status="good", source="embedded")
    # The document timestamp is reported as such, not as a second signature.
    assert "Signature 2" not in res.text


def test_document_timestamp_is_not_a_signature(web, plain_signed):
    # A PAdES-LTA file: signature, DSS, document timestamp. Before S28 the
    # document timestamp was validated as a second signature and the file
    # came out SIGNATURE_INVALID.
    body = pki.add_dss(plain_signed, crls=[pki.make_crl()])
    body = pki.add_document_timestamp(body, tsa=pki.established_tsa())
    res = _sig(web, body)
    assert res.verdict == "SIGNATURE_VALID", res.text
    assert "Signature 2" not in res.text
    assert "Document timestamp 'DocTS1':" in res.text


def test_untrusted_document_timestamp_is_not_proof(web, unsigned):
    from cryptography.x509.oid import ExtendedKeyUsageOID

    other_tsa = pki.issue("Other TSA", pki.unrelated_root(),
                          eku=[ExtendedKeyUsageOID.TIME_STAMPING], valid_days=(-400, 3650))
    signed = pki.sign_pdf(unsigned, identity=pki.expired_signer())
    body = pki.add_dss(signed, crls=[pki.make_crl()])
    body = pki.add_document_timestamp(body, tsa=other_tsa, timestamp_dt=_ago(45))
    res = _sig(web, body)
    assert res.verdict == "SIGNATURE_EXPIRED", res.text
    assert "NOT trusted" in res.text


def test_signature_ltv_es_lang_keeps_verdict(web, expired_intermediate_ltv):
    web.serve(PDF_URL, expired_intermediate_ltv, "application/pdf")
    res = call_tool("verify_digital_signature", file_url=PDF_URL, trust_roots_pem=_root_pem(),
                    lang="es")
    assert "SIGNATURE_VALID" in res.text, res.text


# ---------------------------------------------------------------------------
# verify_rfc3161_timestamp: revocation and expired TSA covered by LTV data
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def expired_tsa_stamped(unsigned) -> bytes:
    """Signature timestamp 60 days ago by a TSA whose certificate expired 30 days ago."""
    return pki.sign_pdf(unsigned, with_timestamp=True, tsa=pki.expired_tsa(),
                        timestamp_dt=_ago(60))


@pytest.fixture(scope="module")
def expired_tsa_with_ltv(expired_tsa_stamped) -> bytes:
    """... plus a DSS (root CRL) and a document timestamp 45 days ago by a valid TSA."""
    body = pki.add_dss(expired_tsa_stamped, crls=[pki.make_crl()])
    return pki.add_document_timestamp(body, tsa=pki.established_tsa(), timestamp_dt=_ago(45))


def test_expired_tsa_without_later_timestamp_stays_expired(web, expired_tsa_stamped):
    res = _ts(web, expired_tsa_stamped)
    assert res.verdict == "TIMESTAMP_EXPIRED", res.text
    assert "after the stamping time" in res.text


@pytest.mark.parametrize("mode", [None, "soft-fail", "hard-fail"])
def test_expired_tsa_covered_by_later_document_timestamp(web, expired_tsa_with_ltv, mode):
    # Before S28: TIMESTAMP_EXPIRED.
    res = _ts(web, expired_tsa_with_ltv, **_mode(mode))
    assert res.verdict == "TIMESTAMP_VALID", res.text
    assert "2 timestamp(s) found" in res.text
    assert ("but valid at the later trusted document timestamp 'DocTS1'") in res.text
    _assert_summary(res.text, "Timestamp 1", ltv=True, status="good", source="embedded")
    _assert_summary(res.text, "Timestamp 2", ltv=False, status="good", source="embedded")


def test_expired_tsa_later_timestamp_without_dss(web, expired_tsa_stamped):
    body = pki.add_document_timestamp(expired_tsa_stamped, tsa=pki.established_tsa(),
                                      timestamp_dt=_ago(45))
    soft = _ts(web, body)
    assert soft.verdict == "TIMESTAMP_VALID", soft.text
    _assert_summary(soft.text, "Timestamp 1", ltv=False, status="unknown", source="none")
    hard = _ts(web, body, revocation_mode="hard-fail")
    assert hard.verdict == "TIMESTAMP_INVALID", hard.text
    assert "could not be established" in hard.text


def test_expired_tsa_expired_before_later_timestamp_stays_expired(web, expired_tsa_stamped):
    # The later document timestamp is from 10 days ago, after the TSA
    # certificate expired: it cannot prove the TSA chain was valid.
    body = pki.add_dss(expired_tsa_stamped, crls=[pki.make_crl()])
    body = pki.add_document_timestamp(body, tsa=pki.established_tsa(), timestamp_dt=_ago(10))
    res = _ts(web, body)
    assert res.verdict == "TIMESTAMP_EXPIRED", res.text


def test_tsr_expired_tsa_stays_expired_in_both_modes(unsigned):
    tsr = pki.make_tsr(unsigned, tsa=pki.expired_tsa(), fixed_dt=_ago(60)).hex()
    for mode in ("soft-fail", "hard-fail"):
        res = call_tool("verify_rfc3161_timestamp", tsr_hex=tsr, trust_roots_pem=_root_pem(),
                        revocation_mode=mode, report_mode="full")
        assert res.verdict in ("TIMESTAMP_EXPIRED", "TIMESTAMP_INVALID"), res.text
        assert res.verdict != "TIMESTAMP_VALID"


@pytest.mark.parametrize("mode", ["soft-fail", "hard-fail"])
def test_revoked_tsa_in_dss_is_invalid(web, unsigned, mode):
    tsa = _identity("revoked_tsa")
    signed = pki.sign_pdf(unsigned, with_timestamp=True, tsa=tsa)
    body = pki.add_dss(signed, crls=[_revoking_crl(tsa)])
    res = _ts(web, body, revocation_mode=mode)
    assert res.verdict == "TIMESTAMP_INVALID", res.text
    assert "TSA certificate chain REVOKED — Common Name: Revoked TSA" in res.text


def test_tsr_hard_fail_without_revocation_data_is_invalid(unsigned):
    tsr = pki.make_tsr(unsigned).hex()
    soft = call_tool("verify_rfc3161_timestamp", tsr_hex=tsr, trust_roots_pem=_root_pem(),
                     report_mode="full")
    assert soft.verdict == "TIMESTAMP_VALID", soft.text
    hard = call_tool("verify_rfc3161_timestamp", tsr_hex=tsr, trust_roots_pem=_root_pem(),
                     revocation_mode="hard-fail", report_mode="full")
    assert hard.verdict == "TIMESTAMP_INVALID", hard.text
    assert "could not be established" in hard.text


def test_pdf_timestamp_hard_fail_with_embedded_crl_is_valid(web, unsigned):
    signed = pki.sign_pdf(unsigned, with_timestamp=True)
    res = _ts(web, pki.add_dss(signed, crls=[pki.make_crl()]), revocation_mode="hard-fail")
    assert res.verdict == "TIMESTAMP_VALID", res.text
    _assert_summary(res.text, "Timestamp 1", ltv=False, status="good", source="embedded")


# ---------------------------------------------------------------------------
# Fetcher hardening: the CRL / OCSP / issuer URLs come from certificates in
# untrusted documents
# ---------------------------------------------------------------------------

LDAP_CRL_URL = "ldap://ldap.example.test/cn=root?certificateRevocationList"


@pytest.mark.parametrize("mode,verdict", [("soft-fail", "SIGNATURE_VALID"),
                                          ("hard-fail", "SIGNATURE_INVALID")])
def test_oversized_crl_is_not_used(web, unsigned, mode, verdict):
    from utils.pki_validation import MAX_FETCH_BYTES

    # A genuine revoking CRL padded past the limit: if it were read, the
    # signer would come out REVOKED.
    identity = _identity("with_crl_url")
    body = _revoking_crl(identity).dump() + b"\0" * MAX_FETCH_BYTES
    web.serve(CRL_URL, body, "application/pkix-crl")
    res = _sig(web, pki.sign_pdf(unsigned, identity=identity), revocation_mode=mode)
    assert res.verdict == verdict, res.text
    assert "REVOKED" not in res.text
    assert CRL_URL in web.requested
    _assert_summary(res.text, ltv=False, status="unknown", source="none")


@pytest.mark.parametrize("mode,verdict", [("soft-fail", "SIGNATURE_VALID"),
                                          ("hard-fail", "SIGNATURE_INVALID")])
def test_non_http_crl_url_makes_no_request(web, unsigned, mode, verdict):
    identity = pki.issue("LDAP Supplier SA", crl_url=LDAP_CRL_URL)
    res = _sig(web, pki.sign_pdf(unsigned, identity=identity), revocation_mode=mode)
    assert res.verdict == verdict, res.text
    assert web.requested == [PDF_URL], web.requested
    _assert_summary(res.text, ltv=False, status="unknown", source="none")


def _run_fetch(handler, url, **kwargs):
    import asyncio

    import httpx

    from utils.pki_validation import bounded_fetch

    seen: list[str] = []

    def recording(request):
        seen.append(str(request.url))
        return handler(request)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(recording)) as client:
            return await bounded_fetch(client, "GET", url, **kwargs)

    try:
        return asyncio.run(go()), seen
    except Exception as exc:  # noqa: BLE001 — the test inspects it
        return exc, seen


@pytest.mark.parametrize("url", [LDAP_CRL_URL, "file:///etc/passwd", "data:,x", "ftp://h/x.crl",
                                 "http:///no-host"])
def test_fetch_refuses_non_http_without_request(url):
    import httpx

    result, seen = _run_fetch(lambda r: httpx.Response(200, content=b"x"), url)
    assert isinstance(result, httpx.HTTPError), result
    assert seen == []


def test_crl_fetcher_refuses_non_http_as_failed_fetch():
    import asyncio

    import httpx
    from pyhanko_certvalidator.errors import CRLFetchError

    from utils.pki_validation import httpx_fetchers

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(
                lambda r: pytest.fail(f"request made: {r.url}"))) as client:
            fetcher = httpx_fetchers(client).crl_fetcher
            with pytest.raises(CRLFetchError):
                await fetcher._one(LDAP_CRL_URL)

    asyncio.run(go())


def test_fetch_aborts_streamed_body_without_content_length():
    import httpx

    def handler(request):
        # A generator stream has no Content-Length: the cap applies while reading.
        async def chunks():
            for _ in range(1000):
                yield b"\0" * 1024
        return httpx.Response(200, content=chunks())

    result, seen = _run_fetch(handler, "http://crl.example.test/big.crl", max_bytes=64 * 1024)
    assert isinstance(result, httpx.HTTPError), result
    assert "exceeds" in str(result)


def test_fetch_refuses_large_content_length_before_reading():
    import httpx

    def handler(request):
        return httpx.Response(200, headers={"content-length": str(10**12)},
                              stream=httpx.ByteStream(b""))

    result, _ = _run_fetch(handler, "http://crl.example.test/huge.crl")
    assert isinstance(result, httpx.HTTPError) and "exceeds" in str(result), result


def test_fetch_follows_capped_http_redirects():
    import httpx

    crl = pki.make_crl().dump()

    def handler(request):
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "https://cdn.example.test/root.crl"})
        return httpx.Response(200, content=crl)

    (body, _headers), seen = _run_fetch(handler, "http://crl.example.test/start")
    assert body == crl
    assert seen == ["http://crl.example.test/start", "https://cdn.example.test/root.crl"]


def test_fetch_refuses_redirect_to_other_scheme():
    import httpx

    def handler(request):
        return httpx.Response(302, headers={"location": "file:///etc/passwd"})

    result, seen = _run_fetch(handler, "http://crl.example.test/start")
    assert isinstance(result, httpx.HTTPError) and "non-http" in str(result), result
    assert seen == ["http://crl.example.test/start"]


def test_fetch_caps_redirect_loops():
    import httpx

    from utils.pki_validation import MAX_FETCH_REDIRECTS

    def handler(request):
        n = int(request.url.path.strip("/") or 0)
        return httpx.Response(302, headers={"location": f"/{n + 1}"})

    result, seen = _run_fetch(handler, "http://crl.example.test/0")
    assert isinstance(result, httpx.HTTPError) and "redirects" in str(result), result
    assert len(seen) == MAX_FETCH_REDIRECTS + 1
