"""
FakeSpotter — tools/signature_tools.py
Digital Signature Verifier (tool #21)

Verifies PKCS#7/CMS digital signatures embedded in PDF documents
(Adobe Acrobat, DocuSign, qualified electronic signatures).

Checks:
  - Signer identity (CN, Organisation, Country from X.509 certificate)
  - Certificate validity period (at the trusted signature timestamp, or a
    later trusted document timestamp, when the signer or an intermediate
    certificate has expired since: point-in-time validation)
  - Certificate chain of trust (host trust store, or caller-supplied
    trust_roots_pem), with the certificates embedded in the DSS
  - Revocation (CRL / OCSP) from the PDF's DSS/VRI, the signature's
    revocation-info attribute, or fetched from the certificates' URLs;
    long-term validation (LTV) at the proven time with the embedded data;
    revocation_mode soft-fail / hard-fail; a revoked certificate is never valid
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
from utils.pki_validation import (
    REVOCATION_MODE_DESCRIPTION,
    RevocationMode,
    fetch_client,
    httpx_fetchers,
)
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


def _tsa_vouches(signing_cert, when) -> bool:
    """A TSA certificate issued after the time it vouches for cannot vouch for it."""
    return signing_cert is None or signing_cert.not_valid_before <= when


async def _document_timestamps(sig_fields, trust_roots, material, strict, fetchers) -> list[dict]:
    """Validate the document timestamps (/DocTimeStamp) at the current time.

    A trusted document timestamp proves that every earlier revision, with
    its signatures, existed at its time (proof of existence for
    point-in-time / LTV validation of those signatures).
    """
    from pyhanko.sign.validation import async_validate_pdf_timestamp

    from utils.pki_validation import cms_validation_material, make_context

    found = []
    for sig in sig_fields:
        if sig.sig_object_type != "/DocTimeStamp":
            continue
        entry = {"field_name": sig.field_name or "", "revision": sig.signed_revision,
                 "timestamp": "", "tsa_name": "", "trusted": False, "_dt": None, "error": ""}
        try:
            own = material + cms_validation_material(sig.signed_data)
            vc = make_context(trust_roots, own, strict=strict, fetchers=fetchers)
            status = await async_validate_pdf_timestamp(sig, vc)
            if status.signing_cert is not None:
                entry["tsa_name"] = status.signing_cert.subject.human_friendly[:80]
            if status.timestamp is not None:
                entry["timestamp"] = status.timestamp.isoformat()
                entry["_dt"] = status.timestamp
            entry["trusted"] = bool(
                status.intact and status.valid and status.trusted
                and status.timestamp is not None
                and _tsa_vouches(status.signing_cert, status.timestamp))
        except Exception as exc:
            entry["error"] = str(exc)[:200]
        found.append(entry)
    return found


async def _verify_signatures(pdf_bytes: bytes, trust_roots: list | None = None,
                             revocation_mode: str = "soft-fail", fetchers=None,
                             doc_timestamps: list | None = None) -> list[dict]:
    """
    Extract and verify all digital signatures in a PDF.
    Returns list of per-signature result dicts.

    ``trust_roots`` (asn1crypto certificates) replace the host trust store
    as the anchors of chain validation; ``None`` keeps the host trust store.
    ``revocation_mode`` is "soft-fail" or "hard-fail" (see the tool input).
    ``fetchers`` (pyhanko-certvalidator Fetchers) allow downloading CRLs,
    OCSP responses and issuer certificates; ``None`` disables fetching.
    ``doc_timestamps``, when a list, receives the document timestamps found.

    Per signature, in order:
      1. validation at the current time, with the certificates and
         revocation data embedded in the PDF (DSS/VRI, signature attributes)
         and fetching (this pass also runs pyHanko's difference analysis);
      2. if it is trusted, the same with revocation status required for
         every certificate of the chain;
      3. otherwise, or if that status could not be established now, a
         point-in-time (LTV) validation at the earliest time proven by a
         trusted signature timestamp or later document timestamp, with the
         embedded revocation data only;
      4. an independent scan of every known CRL / OCSP response for a
         revocation of any certificate of the chain.

    Uses pyHanko's async validation API: the synchronous wrappers call
    ``asyncio.run`` and cannot be used from inside the running event loop.
    """
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.ades.report import AdESIndeterminate
    from pyhanko.sign.validation import SignatureCoverageLevel, async_validate_pdf_signature
    import io

    from utils.pki_validation import (
        SOURCE_NONE, cms_validation_material, fetched_material, find_revocation,
        make_context, pdf_validation_material, revocation_source, revoked_indications,
    )

    # Trust problems that mean "the chain validates, but the certificate's
    # validity period has ended" (pyHanko reports an expired end-entity
    # certificate without proof of existence as OUT_OF_BOUNDS_NO_POE).
    expiry_only = {
        AdESIndeterminate.OUT_OF_BOUNDS_NO_POE,
        AdESIndeterminate.OUT_OF_BOUNDS_NOT_REVOKED,
        AdESIndeterminate.EXPIRED,
    }
    revoked_indics = revoked_indications()
    hard_fail = revocation_mode == "hard-fail"

    results = []
    reader = PdfFileReader(io.BytesIO(pdf_bytes))
    sig_fields = reader.embedded_signatures
    total_revisions = reader.xrefs.total_revisions
    dss_material = pdf_validation_material(reader)

    doc_ts = await _document_timestamps(sig_fields, trust_roots, dss_material, hard_fail, fetchers)
    if doc_timestamps is not None:
        doc_timestamps.extend({k: v for k, v in d.items() if not k.startswith("_")} for d in doc_ts)

    signatures = [s for s in sig_fields if s.sig_object_type != "/DocTimeStamp"]
    for i, sig in enumerate(signatures):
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
            # Long-term validation and revocation
            "ltv_validated": False,            # validated at a past time with embedded revocation data
            "validation_time": "",             # time at which the chain was found valid
            "proof_of_existence": "",          # what proves validation_time when in the past
            "revocation_status": "unknown",    # good | revoked | unknown
            "revocation_source": SOURCE_NONE,  # embedded | fetched | embedded+fetched | none
            "revoked": None,                   # {subject, revoked_at, source} when revoked
            "revocation_required_unmet": False,  # hard-fail and status not established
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

            embedded = dss_material + cms_validation_material(sig.signed_data)

            def context(**kwargs):
                return make_context(trust_roots, embedded, fetchers=fetchers, **kwargs)

            # Timestamps are trusted under the same revocation requirement.
            ts_vc = context(strict=hard_fail)

            # 1. Current time: integrity, chain, and pyHanko's difference
            # analysis of any incremental updates after the signed revision.
            vc = context()
            status = await async_validate_pdf_signature(sig, vc, ts_validation_context=ts_vc)

            result["integrity_ok"]  = bool(status.intact)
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

            # Proof of existence: a trusted signature timestamp, or a trusted
            # document timestamp in a later revision.
            poes: list[tuple] = []
            tst = status.timestamp_validity
            if tst is not None and tst.timestamp is not None:
                result["signature_timestamp"] = tst.timestamp.isoformat()
                result["timestamp_trusted"] = bool(tst.intact and tst.valid and tst.trusted)
                if result["timestamp_trusted"] and _tsa_vouches(tst.signing_cert, tst.timestamp):
                    poes.append((tst.timestamp, "signature timestamp"))
            for d in doc_ts:
                if d["trusted"] and d["revision"] > sig.signed_revision:
                    poes.append((d["_dt"], f"document timestamp '{d['field_name']}'"))
            poe = min(poes, key=lambda p: p[0]) if poes else None

            sound = bool(status.intact and status.valid)
            valid_now = bool(status.trusted)
            established = valid_past = False
            path = status.validation_path
            revoked = status.trust_problem_indic in revoked_indics

            # 2. Current time, revocation status required: embedded data
            # first (certvalidator does not fall back to it when a fetch
            # fails), then with fetching.
            if valid_now:
                strict_contexts = [make_context(trust_roots, embedded, strict=True)] \
                    if embedded.has_revinfo else []
                if fetchers is not None:
                    strict_contexts.append(context(strict=True))
                for strict_vc in strict_contexts:
                    strict = await async_validate_pdf_signature(
                        sig, strict_vc, ts_validation_context=ts_vc, skip_diff=True)
                    revoked = revoked or strict.trust_problem_indic in revoked_indics
                    if strict.trusted:
                        established = True
                        path = strict.validation_path
                        result["validation_time"] = result["validated_at"]
                    if established or revoked:
                        break

            # 3. Point in time (LTV) at the proof of existence.
            if sound and not established and not revoked and poe is not None:
                moment, poe_label = poe
                if embedded.has_revinfo:
                    pit = await async_validate_pdf_signature(
                        sig, context(moment=moment, strict=True, extra_certs=_known_certs(vc)),
                        ts_validation_context=ts_vc, skip_diff=True)
                    if pit.trusted:
                        established = result["ltv_validated"] = True
                        valid_past = not valid_now
                        path = pit.validation_path
                    revoked = revoked or pit.trust_problem_indic in revoked_indics
                if not established and not revoked and not valid_now and not hard_fail:
                    # No usable revocation data: soft-fail, as before.
                    pit = await async_validate_pdf_signature(
                        sig, context(moment=moment, extra_certs=_known_certs(vc)),
                        ts_validation_context=ts_vc, skip_diff=True)
                    if pit.trusted:
                        valid_past = True
                        path = pit.validation_path
                    revoked = revoked or pit.trust_problem_indic in revoked_indics
                if established and result["ltv_validated"] or valid_past:
                    result["validation_time"] = result["validated_at"] = moment.isoformat()
                    result["proof_of_existence"] = poe_label
            if valid_now and not result["validation_time"]:
                result["validation_time"] = result["validated_at"]

            result["valid_at_timestamp"] = valid_past
            result["cert_chain_ok"] = valid_now or valid_past or (
                # The chain itself is fine; only the validity period has ended.
                # Reported through cert_expired instead of as a broken chain.
                result["cert_expired"] and sound
                and status.trust_problem_indic in expiry_only
            )

            # 4. Revocation of any certificate of the chain, at any time.
            all_material = embedded + fetched_material(fetchers)
            hit = find_revocation(path, all_material)
            if hit is None and revoked:
                hit = {"subject": result["signer_cn"] or "a certificate of the chain",
                       "revoked_at": "", "source": "certificate validation"}
            if hit is not None:
                result["revoked"] = hit
                result["revocation_status"] = "revoked"
                result["cert_chain_ok"] = False
            elif established:
                result["revocation_status"] = "good"
            if hit is not None or established:
                result["revocation_source"] = revocation_source(
                    path, embedded, fetched_material(fetchers))
            result["revocation_required_unmet"] = bool(
                hard_fail and (valid_now or valid_past) and not established and hit is None)

        except Exception as exc:
            result["error"] = str(exc)[:200]

        results.append(result)

    return results


def _known_certs(vc) -> list:
    try:
        return list(vc.certificate_registry)
    except Exception:
        return []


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
        poe = r.get("proof_of_existence") or "signature timestamp"
        when = r.get("validation_time") or r["signature_timestamp"]
        if r["cert_expired"]:
            if r["valid_at_timestamp"]:
                flags.append(
                    f"{label}: certificate expired on {r['valid_until']}, but was valid at "
                    f"the trusted {poe} {when} (point-in-time validation)")
            else:
                flags.append(f"{label}: certificate EXPIRED (until {r['valid_until']})")
                issues += 2
                expired = True
        elif r["valid_at_timestamp"]:
            flags.append(
                f"{label}: certificate chain does not validate at the current time, but did "
                f"at the trusted {poe} {when} (point-in-time validation)")
        revoked = r.get("revoked")
        if revoked:
            at = f" on {revoked['revoked_at']}" if revoked.get("revoked_at") else ""
            flags.append(
                f"{label}: certificate REVOKED — {revoked['subject']}{at} "
                f"(per {revoked['source']})")
            issues += 3
        elif not r["cert_chain_ok"]:
            flags.append(f"{label}: certificate chain INVALID")
            issues += 2
        if r.get("ltv_validated"):
            flags.append(
                f"{label}: long-term validation at {r['validation_time']} (trusted {poe}) "
                f"with revocation data {r['revocation_source']}")
        flags.append(
            f"{label}: ltv_validated={str(bool(r.get('ltv_validated'))).lower()}, "
            f"validation_time={r.get('validation_time') or 'none'}, "
            f"revocation_status={r.get('revocation_status', 'unknown')}, "
            f"revocation_source={r.get('revocation_source', 'none')}")
        if r.get("revocation_required_unmet"):
            flags.append(
                f"{label}: revocation status could not be established "
                "(no embedded or fetchable CRL/OCSP; revocation_mode=hard-fail)")
            issues += 2
        if not r["covers_whole_doc"]:
            flags.append(f"{label}: signature does NOT cover the whole document")
            issues += 1
        if (r["integrity_ok"] and r["cert_chain_ok"] and not bad_update and not revoked
                and not r.get("revocation_required_unmet")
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
    revocation_mode: RevocationMode = Field(
        "soft-fail", description=REVOCATION_MODE_DESCRIPTION)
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
          - Point-in-time / long-term validation: a chain that no longer
            validates now (expired signer or intermediate certificate, or
            revocation data no longer fresh) is evaluated at the earliest
            time proven by a trusted RFC 3161 signature timestamp or a later
            document timestamp, with the certificates, CRLs and OCSP
            responses embedded in the PDF (DSS/VRI, Adobe revocation-info
            attribute)
          - Revocation: embedded data first, then the certificates' CRL /
            OCSP URLs. revocation_mode "soft-fail" (default) accepts a chain
            whose status cannot be established; "hard-fail" does not. A
            certificate found revoked in any CRL / OCSP response signed by
            its issuer gives SIGNATURE_INVALID in both modes.
          - Each signature reports ltv_validated, validation_time,
            revocation_status (good | revoked | unknown) and
            revocation_source (embedded | fetched | embedded+fetched | none);
            document timestamps are listed separately

        Verdicts:
          SIGNATURE_VALID               — all signatures intact and trusted;
                                          later updates (if any) only form
                                          filling, extra signatures, annotations
                                          or LTV/metadata
          SIGNATURE_INVALID             — certificate chain or trust failure,
                                          a revoked certificate, or (hard-fail)
                                          revocation status not established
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
            params.revocation_mode: soft-fail (default) | hard-fail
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

            # Verify (CRL / OCSP / issuer certificates fetched through httpx)
            doc_timestamps: list[dict] = []
            try:
                async with fetch_client("FakeSpotter/1.0 signature-verifier") as fetch:
                    sig_results = await _verify_signatures(
                        pdf_bytes, trust_roots, params.revocation_mode,
                        fetchers=httpx_fetchers(fetch), doc_timestamps=doc_timestamps)
            except ImportError:
                return (
                    "[FakeSpotter Error] pyhanko not installed. "
                    "Add pyhanko>=0.20,<1 and cryptography>=42,<44 to requirements.txt."
                )

            verdict, trust, flags = _aggregate_verdict(sig_results)
            for d in doc_timestamps if sig_results else ():
                state = "trusted" if d["trusted"] else "NOT trusted"
                flags.append(
                    f"Document timestamp '{d['field_name']}': {d['timestamp'] or 'unknown time'} "
                    f"({state}{', TSA ' + d['tsa_name'] if d['tsa_name'] else ''})")
            if sig_results:
                flags.append(f"Revocation mode: {params.revocation_mode}")
            if trust_roots is not None and sig_results:
                flags.append(describe_trust_roots(trust_roots))

            findings = {
                "verdict":           verdict,
                "trust_score":       trust,
                "signatures_found":  len(sig_results),
                "signatures":        sig_results,
                "document_timestamps": doc_timestamps,
                "revocation_mode":   params.revocation_mode,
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
