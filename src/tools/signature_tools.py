"""
FakeSpotter — tools/signature_tools.py
Digital Signature Verifier (tool #21)

Verifies PKCS#7/CMS digital signatures embedded in PDF documents
(Adobe Acrobat, DocuSign, qualified electronic signatures).

Checks:
  - Signer identity (CN, Organisation, Country from X.509 certificate)
  - Certificate validity period (at the trusted signature timestamp when
    the certificate has expired since: point-in-time validation)
  - Certificate chain of trust (host trust store, or caller-supplied
    trust_roots_pem)
  - Document integrity: was the document modified after signing?
  - Incremental updates after signing: permitted (form filling, signatures,
    annotations, LTV) or not (pyHanko difference analysis)
  - Signature coverage: does the signature cover the entire document?
  - Number and order of signatures

Dependencies:
  pyhanko>=0.20,<1
  cryptography>=42,<44
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Literal

import httpx
from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, Field, ConfigDict

from utils.i18n import i18n
from utils.reporter import ForensicReporter
from utils.trust_roots import (
    MAX_TRUST_ROOTS,
    MAX_TRUST_ROOTS_PEM_CHARS,
    TrustRootsError,
    describe_trust_roots,
    parse_trust_roots_pem,
)


# ---------------------------------------------------------------------------
# Signature extraction helpers
# ---------------------------------------------------------------------------

def _name_attr(name, key: str) -> str:
    """One attribute of an asn1crypto x509.Name (``.native`` is a dict of str/list)."""
    value = (name.native or {}).get(key, "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return str(value)


async def _verify_signatures(pdf_bytes: bytes, trust_roots: list | None = None) -> list[dict]:
    """
    Extract and verify all digital signatures in a PDF.
    Returns list of per-signature result dicts.

    ``trust_roots`` (asn1crypto certificates) replace the host trust store
    as the anchors of chain validation; ``None`` keeps the host trust store.

    Uses pyHanko's async validation API: the synchronous wrappers call
    ``asyncio.run`` and cannot be used from inside the running event loop.
    """
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.ades.report import AdESIndeterminate
    from pyhanko.sign.validation import SignatureCoverageLevel, async_validate_pdf_signature
    from pyhanko_certvalidator.context import ValidationContext
    import io

    # Trust problems that mean "the chain validates, but the certificate's
    # validity period has ended" (pyHanko reports an expired end-entity
    # certificate without proof of existence as OUT_OF_BOUNDS_NO_POE).
    expiry_only = {
        AdESIndeterminate.OUT_OF_BOUNDS_NO_POE,
        AdESIndeterminate.OUT_OF_BOUNDS_NOT_REVOKED,
        AdESIndeterminate.EXPIRED,
    }

    def _context(**kwargs) -> ValidationContext:
        if trust_roots is not None:
            kwargs["trust_roots"] = trust_roots
        return ValidationContext(**kwargs)

    results = []
    reader = PdfFileReader(io.BytesIO(pdf_bytes))
    sig_fields = reader.embedded_signatures
    total_revisions = reader.xrefs.total_revisions

    for i, sig in enumerate(sig_fields):
        result: dict = {
            "index":       i + 1,
            "field_name":  sig.field_name or f"Signature{i+1}",
            "signer_cn":   "",
            "signer_org":  "",
            "signer_country": "",
            "valid_from":  "",
            "valid_until": "",
            "cert_expired": False,
            "cert_chain_ok": False,
            "integrity_ok": False,
            "covers_whole_doc": False,
            # Incremental updates appended after this signature's revision
            "revisions_after_signing": 0,
            "modified_after_signing": False,
            "modification_level": "",          # pyHanko ModificationLevel name
            "modifications_permitted": None,   # pyHanko docmdp_ok
            # Point-in-time validation at the signature timestamp
            "signature_timestamp": "",
            "timestamp_trusted": False,
            "valid_at_timestamp": False,
            "validated_at": "",
            "signing_time": "",
            "error": "",
        }

        try:
            # Signer info from certificate (asn1crypto x509.Certificate)
            cert = sig.signer_cert
            if cert is not None:
                subject = cert.subject
                result["signer_cn"]      = _name_attr(subject, "common_name")
                result["signer_org"]     = _name_attr(subject, "organization_name")
                result["signer_country"] = _name_attr(subject, "country_name")
                not_before = cert.not_valid_before
                not_after  = cert.not_valid_after
                result["valid_from"]  = not_before.isoformat()
                result["valid_until"] = not_after.isoformat()
                if not_after.tzinfo is None:
                    not_after = not_after.replace(tzinfo=timezone.utc)
                result["cert_expired"] = not_after < datetime.now(timezone.utc)

            # Validate signature: integrity, cert chain, and pyHanko's
            # difference analysis of any incremental updates appended after
            # the signed revision.
            vc = _context(allow_fetching=True)
            status = await async_validate_pdf_signature(sig, vc)

            result["integrity_ok"]  = bool(status.intact)
            result["cert_chain_ok"] = bool(status.trusted) or (
                # The chain itself is fine; only the validity period has ended.
                # Reported through cert_expired instead of as a broken chain.
                result["cert_expired"]
                and status.intact and status.valid
                and status.trust_problem_indic in expiry_only
            )
            result["covers_whole_doc"] = status.coverage in (
                SignatureCoverageLevel.ENTIRE_FILE,
                SignatureCoverageLevel.ENTIRE_REVISION,
            )
            if status.validation_time:
                result["validated_at"] = status.validation_time.isoformat()

            # Incremental updates after signing
            result["revisions_after_signing"] = max(0, total_revisions - 1 - sig.signed_revision)
            result["modified_after_signing"] = (
                status.coverage == SignatureCoverageLevel.ENTIRE_REVISION)
            level = status.modification_level
            result["modification_level"] = level.name if level is not None else "UNKNOWN"
            result["modifications_permitted"] = status.docmdp_ok

            # Signing time
            if status.signer_reported_dt:
                result["signing_time"] = status.signer_reported_dt.isoformat()

            # Point-in-time validation: a trusted signature timestamp proves
            # the signature existed at that time, so an end-entity
            # certificate that has expired since is evaluated at that time.
            tst = status.timestamp_validity
            if tst is not None and tst.timestamp is not None:
                result["signature_timestamp"] = tst.timestamp.isoformat()
                result["timestamp_trusted"] = bool(tst.intact and tst.valid and tst.trusted)
            if (
                result["cert_chain_ok"] and result["cert_expired"]
                and status.trust_problem_indic in expiry_only
                and result["timestamp_trusted"]
                # A TSA certificate issued after the time it vouches for
                # cannot vouch for it.
                and (tst.signing_cert is None
                     or tst.signing_cert.not_valid_before <= tst.timestamp)
            ):
                try:
                    known = list(vc.certificate_registry)
                except Exception:
                    known = []
                # pyhanko-certvalidator refuses fetching with a fixed moment;
                # revocation stays soft-fail.
                pit_vc = _context(moment=tst.timestamp, allow_fetching=False, other_certs=known)
                pit = await async_validate_pdf_signature(
                    sig, pit_vc, ts_validation_context=vc, skip_diff=True)
                if pit.intact and pit.valid and pit.trusted:
                    result["valid_at_timestamp"] = True
                    result["validated_at"] = tst.timestamp.isoformat()

        except Exception as exc:
            result["error"] = str(exc)[:200]

        results.append(result)

    return results


# Modification levels (pyHanko ModificationLevel) that a signature permits by
# default: reported, but not by themselves a reason to distrust it.
_PERMITTED_LEVELS = {
    "NONE": "no changes",
    "LTA_UPDATES": "no change to the signed content: validation data, document timestamps or metadata",
    "FORM_FILLING": "form filling and/or further signatures",
    "ANNOTATIONS": "form filling and annotations",
}


def _aggregate_verdict(sig_results: list[dict]) -> tuple[str, int, list[str]]:
    """
    Aggregate per-signature results into a single verdict.

    Incremental updates after a signature are classified by pyHanko's
    difference analysis. Changes beyond what the signature permits
    (ModificationLevel OTHER, or docmdp_ok False under a certification
    signature's DocMDP level) count as modification after signing; form
    filling, further signatures, annotations and LTV/metadata updates are
    reported but do not by themselves invalidate the signature.
    """
    flags: list[str] = []

    if not sig_results:
        return "NO_SIGNATURE_FOUND", 0, ["No digital signatures embedded in this PDF"]

    issues = 0
    modified = expired = False
    for r in sig_results:
        label = f"Signature {r['index']} ({r['field_name']})"

        if r["error"]:
            flags.append(f"{label}: validation error — {r['error']}")
            issues += 2
            continue

        bad_update = False
        if not r["integrity_ok"]:
            flags.append(f"{label}: DOCUMENT MODIFIED AFTER SIGNING")
            issues += 3
            modified = True
        if r["modified_after_signing"]:
            n = r["revisions_after_signing"]
            level = r["modification_level"] or "UNKNOWN"
            permitted = r["modifications_permitted"]
            if permitted is False or level == "OTHER":
                flags.append(
                    f"{label}: DOCUMENT MODIFIED AFTER SIGNING — {n} incremental update(s) "
                    f"after this signature make changes it does not permit "
                    f"(modification level {level})")
                issues += 3
                modified = bad_update = True
            elif permitted is None or level not in _PERMITTED_LEVELS:
                flags.append(
                    f"{label}: {n} incremental update(s) after signing could not be "
                    "analysed (modification level unknown)")
                issues += 1
                bad_update = True
            else:
                flags.append(
                    f"{label}: {n} incremental update(s) after signing — permitted changes "
                    f"only ({level}: {_PERMITTED_LEVELS[level]})")
        if r["cert_expired"]:
            if r["valid_at_timestamp"]:
                flags.append(
                    f"{label}: certificate expired on {r['valid_until']}, but was valid at "
                    f"the trusted signature timestamp {r['signature_timestamp']} "
                    "(point-in-time validation)")
            else:
                flags.append(f"{label}: certificate EXPIRED (until {r['valid_until']})")
                issues += 2
                expired = True
        if not r["cert_chain_ok"]:
            flags.append(f"{label}: certificate chain INVALID")
            issues += 2
        if not r["covers_whole_doc"]:
            flags.append(f"{label}: signature does NOT cover the whole document")
            issues += 1
        if (r["integrity_ok"] and r["cert_chain_ok"] and not bad_update
                and (not r["cert_expired"] or r["valid_at_timestamp"])):
            signer = r["signer_cn"] or "Unknown"
            flags.append(f"{label}: VALID — signed by {signer} ({r['signer_country']})")

    if issues == 0:
        verdict = "SIGNATURE_VALID"
        trust   = 100
    elif modified:
        verdict = "DOCUMENT_MODIFIED_AFTER_SIGNING"
        trust   = 0
    elif expired and issues < 4:
        verdict = "SIGNATURE_EXPIRED"
        trust   = 20
    else:
        verdict = "SIGNATURE_INVALID"
        trust   = 0

    return verdict, trust, flags


# ---------------------------------------------------------------------------
# Tool: verify_digital_signature
# ---------------------------------------------------------------------------

class VerifyDigitalSignatureInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    file_url:    str = Field(
        ...,
        description=(
            "Public URL of a digitally signed PDF. "
            "Supports PKCS#7/CMS signatures (Adobe Acrobat, DocuSign, "
            "qualified electronic signatures / eIDAS)."
        ),
    )
    trust_roots_pem: str = Field(
        "",
        max_length=MAX_TRUST_ROOTS_PEM_CHARS,
        description=(
            "Optional PEM bundle of trust-root certificates (one or more "
            "'-----BEGIN CERTIFICATE-----' blocks, at most "
            f"{MAX_TRUST_ROOTS}). When given, certificate chains are validated "
            "against these roots only (e.g. an EU qualified or AATL root, or a "
            "private CA) instead of the host trust store. Empty: host trust store."
        ),
    )
    lang:        Literal["en", "es"] = Field("en")
    report_mode: Literal["quick", "full"] = Field("quick")


def register_verify_digital_signature(mcp: MCPServer) -> None:

    @mcp.tool(
        name="verify_digital_signature",
        annotations={
            "title": "Digital Signature Verifier",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def verify_digital_signature(params: VerifyDigitalSignatureInput) -> str:
        """
        Verifies PKCS#7/CMS digital signatures embedded in PDF documents.

        Checks performed per signature:
          - Signer identity (CN, Organisation, Country from X.509 certificate)
          - Certificate validity period (not expired)
          - Certificate chain of trust (trusted root)
          - Document integrity: no modifications after signing
          - Signature coverage: full document vs. partial
          - Incremental updates appended after each signature, classified by
            pyHanko's difference analysis (modification_level,
            modifications_permitted)
          - Point-in-time validation: an expired signer certificate is
            evaluated at the signature's trusted RFC 3161 timestamp

        Verdicts:
          SIGNATURE_VALID               — all signatures intact and trusted;
                                          later updates (if any) only form
                                          filling, extra signatures, annotations
                                          or LTV/metadata
          SIGNATURE_INVALID             — certificate chain or trust failure
          SIGNATURE_EXPIRED             — certificate has expired and no trusted
                                          signature timestamp proves it was
                                          valid when signing
          DOCUMENT_MODIFIED_AFTER_SIGNING — signed bytes changed, or a later
                                          incremental update makes changes the
                                          signature does not permit
          NO_SIGNATURE_FOUND            — no embedded digital signatures

        Args:
            params.file_url:        URL of a signed PDF
            params.trust_roots_pem: optional PEM bundle of trust roots
                                    (replaces the host trust store)
            params.lang:            en | es
            params.report_mode:     quick | full
        """
        trust_roots = None
        if params.trust_roots_pem:
            try:
                trust_roots = parse_trust_roots_pem(params.trust_roots_pem)
            except ImportError:
                return "[FakeSpotter Error] asn1crypto not installed (it ships with pyhanko)."
            except TrustRootsError as exc:
                return f"[FakeSpotter Error] Invalid trust_roots_pem: {exc}"

        try:
            # Download
            async with httpx.AsyncClient(
                follow_redirects=True, timeout=30,
                headers={"User-Agent": "FakeSpotter/1.0 signature-verifier"},
            ) as client:
                resp = await client.get(params.file_url)
                resp.raise_for_status()
                pdf_bytes = resp.content

            if pdf_bytes[:4] != b"%PDF":
                return "[FakeSpotter Error] File does not appear to be a PDF (magic bytes check failed)"

            # Verify
            try:
                sig_results = await _verify_signatures(pdf_bytes, trust_roots)
            except ImportError:
                return (
                    "[FakeSpotter Error] pyhanko not installed. "
                    "Add pyhanko>=0.20,<1 and cryptography>=42,<44 to requirements.txt."
                )

            verdict, trust, flags = _aggregate_verdict(sig_results)
            if trust_roots is not None and sig_results:
                flags.append(describe_trust_roots(trust_roots))

            findings = {
                "verdict":           verdict,
                "trust_score":       trust,
                "signatures_found":  len(sig_results),
                "signatures":        sig_results,
                "file_sha256":       hashlib.sha256(pdf_bytes).hexdigest(),
                "file_size_bytes":   len(pdf_bytes),
                "forensic_flags":    flags,
            }

            if params.report_mode == "quick":
                label = (
                    i18n.t("verdict_authentic", params.lang) if verdict == "SIGNATURE_VALID"
                    else i18n.t("verdict_fake", params.lang)
                    if verdict in ("SIGNATURE_INVALID", "DOCUMENT_MODIFIED_AFTER_SIGNING")
                    else i18n.t("verdict_uncertain", params.lang)
                )
                flag_str = " | ".join(flags[:3])
                return f"{label} ({trust}/100) — {verdict} | {flag_str}"

            report = ForensicReporter.generate_report("verify_digital_signature", findings, params.lang)
            return ForensicReporter.format_certificate(report, findings)

        except Exception as exc:
            return f"[FakeSpotter Error] {type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_all(mcp: MCPServer) -> None:
    register_verify_digital_signature(mcp)
