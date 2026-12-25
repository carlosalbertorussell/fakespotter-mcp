"""
FakeSpotter — tools/timestamp_tools.py
RFC 3161 Trusted Timestamp Verifier (tool #28)

Verifies RFC 3161 timestamp tokens (TST) issued by a Timestamp Authority (TSA).
A trusted timestamp cryptographically proves that a document existed at a
specific point in time, independently of the document signer.

Use cases:
  - Verify that a contract was timestamped before a disputed date
  - Confirm a receipt existed before a transaction was contested
  - Validate the timestamp on a digitally signed PDF
  - Check a standalone .tsr file accompanying a document

Input modes:
  1. pdf_url:    Extracts embedded timestamp tokens from a signed PDF
  2. tsr_url:    Raw RFC 3161 Timestamp Response (.tsr) file
  3. tsr_hex:    Hex-encoded timestamp token for inline verification

What is verified:
  - TSA certificate chain of trust
  - TSA certificate validity: at the current time, or, for a token in a PDF
    whose later document timestamp is trusted, at that timestamp's time
    with the DSS revocation data (long-term validation)
  - TSA certificate revocation (embedded DSS/VRI or token CRLs, or fetched),
    revocation_mode soft-fail / hard-fail; a revoked TSA chain is never valid
  - Timestamp token integrity (tamper detection)
  - Message Imprint: the hash algorithm and document digest covered
  - TSA policy OID
  - Trusted time (from the TSA, not the signer's clock)

Verdicts:
  TIMESTAMP_VALID     — token intact, TSA trusted, certificate valid
  TIMESTAMP_INVALID   — token tampered, TSA signature/chain invalid or
                        revoked, the token does not cover the given
                        document_hash, or (revocation_mode=hard-fail) the
                        TSA chain's revocation status is unknown
  TIMESTAMP_EXPIRED   — token intact and chain valid, but the TSA certificate
                        has expired and no later document timestamp proves
                        it was valid (the flags say whether before or after
                        the stamping time)
  NO_TIMESTAMP_FOUND  — no embedded timestamp in the document

Dependency: pyhanko (already in requirements from S12)
"""
from __future__ import annotations

import hashlib
import io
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
# Timestamp extraction and verification
# ---------------------------------------------------------------------------

def _empty_result(source: str) -> dict:
    return {
        "source":         source,
        "valid":          False,
        "intact":         False,
        "expired":        False,
        "trusted_time":   None,
        "tsa_name":       "",
        "tsa_cert_valid_until": "",
        "hash_algorithm": "",
        "message_imprint_hex": "",
        "policy_oid":     "",
        "serial_number":  "",
        # Long-term validation and revocation of the TSA certificate chain
        "ltv_validated":  False,   # validated at a later document timestamp with embedded revocation data
        "validation_time": "",     # time at which the TSA chain was found valid
        "proof_of_existence": "",  # the later document timestamp, when validation_time is in the past
        "valid_at_later_timestamp": False,  # not valid now, valid at the later document timestamp
        "revocation_status": "unknown",   # good | revoked | unknown
        "revocation_source": "none",      # embedded | fetched | embedded+fetched | none
        "revoked":        None,
        "revocation_required_unmet": False,
        "error":          "",
    }


def _tsa_signing_cert(signed_data):
    """The certificate matching the token's SignerInfo sid (falls back to the first one)."""
    certs = [c.chosen for c in (signed_data["certificates"] or []) if c.name == "certificate"]
    if not certs:
        return None
    try:
        sid = signed_data["signer_infos"][0]["sid"]
        if sid.name == "issuer_and_serial_number":
            want = sid.chosen
            for cert in certs:
                if (cert.issuer == want["issuer"]
                        and cert.serial_number == want["serial_number"].native):
                    return cert
        elif sid.name == "subject_key_identifier":
            for cert in certs:
                if cert.key_identifier == sid.chosen.native:
                    return cert
    except Exception:
        pass
    return certs[0]


async def _verify_tst(signed_data, source: str, expected_imprint=None,
                      trust_roots: list | None = None, *,
                      revocation_mode: str = "soft-fail", fetchers=None,
                      material=None, later_poe: tuple | None = None) -> dict:
    """
    Verify the SignedData of an RFC 3161 TimeStampToken with pyHanko.

    ``expected_imprint`` is a callable (hash algorithm name -> digest) giving
    the message imprint the token must cover, e.g. the digest of the PDF
    signature it timestamps. Without one (a standalone .tsr), the token's own
    imprint is used, so only the token's signature and chain are checked;
    the caller compares the imprint against ``document_hash`` separately.

    ``trust_roots`` (asn1crypto certificates) replace the host trust store
    as the anchors of the TSA chain; ``None`` keeps the host trust store.

    ``material`` (utils.pki_validation.ValidationMaterial): certificates and
    revocation data embedded in the PDF (DSS/VRI); the token's own SignedData
    is searched as well. ``fetchers`` allow downloading CRLs / OCSP. With
    ``revocation_mode`` "hard-fail" the revocation status of the TSA chain
    must be established for the token to be valid; a revoked TSA chain is
    never valid.

    ``later_poe`` is ``(datetime, label)`` of the earliest trusted document
    timestamp in a later revision of the PDF: it proves the token existed
    then, so a TSA certificate that has expired since is validated at that
    time, with the embedded revocation data (long-term validation).
    """
    from pyhanko.sign.ades.report import AdESIndeterminate
    from pyhanko.sign.validation.generic_cms import validate_tst_signed_data

    from utils.pki_validation import (
        ValidationMaterial, cms_validation_material, fetched_material, find_revocation,
        make_context, revocation_source, revoked_indications,
    )

    result = _empty_result(source)
    hard_fail = revocation_mode == "hard-fail"
    revoked_indics = revoked_indications()

    try:
        tst_info = signed_data["encap_content_info"]["content"].parsed
        gen_time = tst_info["gen_time"].native
        if isinstance(gen_time, datetime):
            if gen_time.tzinfo is None:
                gen_time = gen_time.replace(tzinfo=timezone.utc)
            result["trusted_time"] = gen_time.isoformat()
        result["policy_oid"]  = str(tst_info["policy"].native)
        result["serial_number"] = str(tst_info["serial_number"].native)

        # Message imprint
        msg_imprint = tst_info["message_imprint"]
        result["hash_algorithm"] = msg_imprint["hash_algorithm"]["algorithm"].native
        token_imprint = msg_imprint["hashed_message"].native
        result["message_imprint_hex"] = token_imprint.hex()
        imprint = expected_imprint or (lambda _algo: token_imprint)

        # TSA identity (the certificate that signed the token)
        tsa_cert = _tsa_signing_cert(signed_data)
        if tsa_cert is not None:
            result["tsa_name"] = tsa_cert.subject.human_friendly
            result["tsa_cert_valid_until"] = tsa_cert.not_valid_after.isoformat()

        embedded = (material or ValidationMaterial()) + cms_validation_material(signed_data)

        def context(**kwargs):
            return make_context(trust_roots, embedded, fetchers=fetchers, **kwargs)

        # Validate signature, imprint and TSA chain of trust (current time)
        status = await validate_tst_signed_data(signed_data, context(), imprint)
        intact = bool(status.get("intact"))
        valid  = bool(status.get("valid"))
        problem = status.get("trust_problem_indic")
        path = status.get("validation_path")
        trusted_now = intact and valid and problem is None and path is not None
        result["intact"] = intact
        revoked = problem in revoked_indics
        established = valid_past = False

        # Revocation status required (current time)
        # (embedded data first: certvalidator does not fall back to it when
        # a fetch fails; then with fetching)
        if trusted_now:
            result["validation_time"] = datetime.now(timezone.utc).isoformat()
            strict_contexts = [make_context(trust_roots, embedded, strict=True)] \
                if embedded.has_revinfo else []
            if fetchers is not None:
                strict_contexts.append(context(strict=True))
            for strict_vc in strict_contexts:
                strict = await validate_tst_signed_data(signed_data, strict_vc, imprint)
                revoked = revoked or strict.get("trust_problem_indic") in revoked_indics
                if strict.get("trust_problem_indic") is None and strict.get("validation_path"):
                    established = True
                    path = strict["validation_path"]
                if established or revoked:
                    break

        # Long-term validation at a later document timestamp: only for a
        # token issued while its TSA certificate was valid.
        issued_in_validity = (
            tsa_cert is not None and isinstance(gen_time, datetime)
            and tsa_cert.not_valid_before <= gen_time <= tsa_cert.not_valid_after)
        if (intact and valid and not established and not revoked
                and later_poe is not None and issued_in_validity):
            moment, _label = later_poe
            attempts = [True] if (hard_fail or trusted_now) else [True, False]
            for strict_rev in attempts:
                if strict_rev and not embedded.has_revinfo:
                    continue
                pit = await validate_tst_signed_data(
                    signed_data, context(moment=moment, strict=strict_rev), imprint)
                pit_problem = pit.get("trust_problem_indic")
                revoked = revoked or pit_problem in revoked_indics
                if pit_problem is None and pit.get("validation_path"):
                    path = pit["validation_path"]
                    established = established or strict_rev
                    valid_past = not trusted_now
                    result["ltv_validated"] = strict_rev
                    result["validation_time"] = moment.isoformat()
                    result["proof_of_existence"] = _label
                    break
                if revoked:
                    break

        # Revocation of any certificate of the TSA chain, at any time
        hit = find_revocation(path, embedded + fetched_material(fetchers))
        if hit is None and revoked:
            hit = {"subject": result["tsa_name"][:120] or "a certificate of the TSA chain",
                   "revoked_at": "", "source": "certificate validation"}
        if hit is not None:
            result["revoked"] = hit
            result["revocation_status"] = "revoked"
        elif established:
            result["revocation_status"] = "good"
        if hit is not None or established:
            result["revocation_source"] = revocation_source(
                path, embedded, fetched_material(fetchers))
        unmet = hard_fail and (trusted_now or valid_past) and not established and hit is None
        result["revocation_required_unmet"] = unmet
        result["valid"] = (trusted_now or valid_past) and hit is None and not unmet
        result["valid_at_later_timestamp"] = valid_past and result["valid"]

        if not intact:
            result["error"] = "Timestamp token integrity check failed — token may be tampered"
        elif not valid:
            result["error"] = "Timestamp token signature is invalid"
        elif hit is not None:
            at = f" on {hit['revoked_at']}" if hit.get("revoked_at") else ""
            result["error"] = f"TSA certificate chain REVOKED — {hit['subject']}{at} (per {hit['source']})"
        elif unmet:
            result["error"] = ("Revocation status of the TSA certificate chain could not be "
                               "established (no embedded or fetchable CRL/OCSP; "
                               "revocation_mode=hard-fail)")
        elif not result["valid"]:
            not_after = tsa_cert.not_valid_after if tsa_cert is not None else None
            if (
                problem in (AdESIndeterminate.OUT_OF_BOUNDS_NO_POE,
                            AdESIndeterminate.OUT_OF_BOUNDS_NOT_REVOKED,
                            AdESIndeterminate.EXPIRED)
                and not_after is not None
                and not_after < datetime.now(timezone.utc)
            ):
                result["expired"] = True
                when = (
                    "before the stamping time" if isinstance(gen_time, datetime) and not_after < gen_time
                    else "after the stamping time; no long-term validation data proves it was valid then"
                )
                result["error"] = f"TSA certificate expired on {not_after.isoformat()} ({when})"
            else:
                reason = getattr(problem, "name", None) or "no trusted path"
                result["error"] = f"TSA certificate chain validation failed ({reason})"

    except Exception as exc:
        result["error"] = str(exc)[:300] or type(exc).__name__

    return result


async def _verify_tsr_bytes(tsr_bytes: bytes, trust_roots: list | None = None, *,
                            revocation_mode: str = "soft-fail", fetchers=None) -> dict:
    """
    Verify an RFC 3161 TimeStampResp (.tsr) using pyhanko.
    Returns a dict with validity, time, TSA info, and any errors.
    """
    from asn1crypto import core, tsp

    def _fail(message: str) -> dict:
        result = _empty_result("tsr")
        result["error"] = message
        return result

    try:
        # Read PKIStatusInfo on its own first: a rejection carries no token,
        # and asn1crypto refuses to parse a TimeStampResp without one.
        status_info = tsp.PKIStatusInfo.load(core.Sequence.load(tsr_bytes)[0].dump())
        status = status_info["status"].native
    except Exception as exc:
        detail = " ".join((str(exc) or type(exc).__name__).split())[:200]
        return _fail(f"Not a valid RFC 3161 TimeStampResp: {detail}")
    if status not in ("granted", "granted_with_mods"):
        return _fail(f"TSA returned status: {status}")

    try:
        signed_data = tsp.TimeStampResp.load(tsr_bytes)["time_stamp_token"]["content"]
    except Exception as exc:
        detail = " ".join((str(exc) or type(exc).__name__).split())[:200]
        return _fail(f"Not a valid RFC 3161 TimeStampResp: {detail}")

    return await _verify_tst(signed_data, "tsr", trust_roots=trust_roots,
                             revocation_mode=revocation_mode, fetchers=fetchers)


def _extract_timestamps_from_pdf(pdf_bytes: bytes) -> tuple[list[tuple], object]:
    """
    Extract RFC 3161 timestamp tokens embedded in a PDF.

    Returns ``(tokens, material)``: ``(source, SignedData, expected_imprint,
    revision, is_document_timestamp)`` tuples for
      - signature timestamps (unsigned attribute signatureTimeStampToken),
        which must cover the digest of the signature value;
      - content timestamps (signed attribute content-time-stamp), which must
        cover the signed byte range;
      - document timestamps (/DocTimeStamp, ETSI.RFC3161), whose SignedData
        is itself the token and must cover the signed byte range;
    and the validation material of the PDF's DSS (utils.pki_validation).
    """
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.general import find_cms_attribute_iter
    from pyhanko.sign.validation.generic_cms import message_imprint_checker

    from utils.pki_validation import pdf_validation_material

    found: list[tuple] = []
    doc = PdfFileReader(io.BytesIO(pdf_bytes))

    for sig in doc.embedded_signatures:
        name = sig.field_name or "signature"
        try:
            revision = sig.signed_revision
            if sig.sig_object_type == "/DocTimeStamp":
                found.append((f"document timestamp '{name}'", sig.signed_data,
                              sig.compute_digest, revision, True))
                continue
            signer_info = sig.signer_info
            for token in find_cms_attribute_iter(signer_info["unsigned_attrs"],
                                                 "signature_time_stamp_token"):
                found.append((f"signature timestamp of '{name}'", token["content"],
                              message_imprint_checker(signer_info), revision, False))
            for token in find_cms_attribute_iter(signer_info["signed_attrs"],
                                                 "content_time_stamp"):
                found.append((f"content timestamp of '{name}'", token["content"],
                              sig.compute_digest, revision, False))
        except Exception:
            # Malformed or absent attributes: nothing to extract for this field.
            pass

    return found, pdf_validation_material(doc)


async def _verify_pdf_tokens(tokens: list[tuple], material, trust_roots, *,
                             revocation_mode: str, fetchers) -> list[dict]:
    """Verify PDF tokens, latest revision first, so that each valid document
    timestamp can serve as proof of existence for the tokens of earlier
    revisions. Results are returned in the order of ``tokens``."""
    order = sorted(range(len(tokens)), key=lambda i: tokens[i][3], reverse=True)
    results: dict[int, dict] = {}
    poes: list[tuple] = []   # (revision, datetime, label) of valid document timestamps
    for i in order:
        source, signed_data, imprint, revision, is_doc_ts = tokens[i]
        later = [(t, label) for rev, t, label in poes if rev > revision]
        later_poe = min(later, key=lambda p: p[0]) if later else None
        r = await _verify_tst(signed_data, source, imprint, trust_roots,
                              revocation_mode=revocation_mode, fetchers=fetchers,
                              material=material, later_poe=later_poe)
        if is_doc_ts and r["valid"] and r["trusted_time"]:
            poes.append((revision, datetime.fromisoformat(r["trusted_time"]), source))
        results[i] = r
    return [results[i] for i in range(len(tokens))]


# ---------------------------------------------------------------------------
# Tool: verify_rfc3161_timestamp
# ---------------------------------------------------------------------------

class VerifyRFC3161TimestampInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    pdf_url: str = Field(
        "",
        description=(
            "Public URL of a signed PDF. FakeSpotter will extract and verify "
            "all embedded RFC 3161 timestamp tokens."
        ),
    )
    tsr_url: str = Field(
        "",
        description=(
            "Public URL of a raw RFC 3161 Timestamp Response file (.tsr). "
            "Used when the timestamp accompanies the document as a separate file."
        ),
    )
    tsr_hex: str = Field(
        "",
        description=(
            "Hex-encoded RFC 3161 Timestamp Response for inline verification. "
            "Useful when the token is embedded in another system."
        ),
    )
    document_hash: str = Field(
        "",
        description=(
            "Optional. SHA-256 hash (hex) of the original document. "
            "When provided, FakeSpotter verifies that the timestamp covers this exact document."
        ),
    )
    trust_roots_pem: str = Field(
        "",
        max_length=MAX_TRUST_ROOTS_PEM_CHARS,
        description=(
            "Optional PEM bundle of trust-root certificates (one or more "
            "'-----BEGIN CERTIFICATE-----' blocks, at most "
            f"{MAX_TRUST_ROOTS}). When given, the TSA certificate chain is "
            "validated against these roots only instead of the host trust store. "
            "Empty: host trust store."
        ),
    )
    revocation_mode: RevocationMode = Field(
        "soft-fail", description=REVOCATION_MODE_DESCRIPTION)
    lang:        Literal["en", "es"] = Field("en")
    report_mode: Literal["quick", "full"] = Field("quick")


def register_verify_rfc3161_timestamp(mcp: MCPServer) -> None:

    @mcp.tool(
        name="verify_rfc3161_timestamp",
        annotations={
            "title": "RFC 3161 Timestamp Verifier",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def verify_rfc3161_timestamp(params: VerifyRFC3161TimestampInput) -> str:
        """
        Verifies RFC 3161 trusted timestamp tokens issued by a Timestamp Authority.

        A trusted timestamp proves a document existed at a specific time,
        independently of the document signer. This is stronger than the
        signer's clock: the TSA is a neutral third party whose time is
        cryptographically bound to the token.

        Verified fields:
          - Token integrity (tamper detection via signature)
          - TSA certificate chain of trust
          - TSA certificate validity at signing time
          - Trusted generation time (from TSA, not signer clock)
          - Message Imprint: hash algorithm + document digest covered
          - Optional: whether the token covers a specific document hash
          - Optional trust_roots_pem: PEM bundle of trust roots that replaces
            the host trust store for the TSA chain
          - TSA revocation: CRLs / OCSP responses embedded in the PDF's DSS
            (VRI included) or in the token, then fetched from the
            certificates' URLs. revocation_mode "soft-fail" (default) accepts
            a TSA chain whose status cannot be established; "hard-fail" gives
            TIMESTAMP_INVALID. A revoked TSA chain is TIMESTAMP_INVALID in
            both modes.
          - Long-term validation: a PDF token whose TSA certificate has
            expired is validated at the time of a later trusted document
            timestamp of the same PDF (with the DSS revocation data), so it
            is not TIMESTAMP_EXPIRED; a standalone .tsr has no such proof
          - Each token reports ltv_validated, validation_time,
            revocation_status and revocation_source

        Input modes (provide one):
          pdf_url:   signed PDF — timestamps extracted automatically
          tsr_url:   raw .tsr file URL
          tsr_hex:   hex-encoded timestamp token

        Verdicts:
          TIMESTAMP_VALID     — token intact, TSA trusted
          TIMESTAMP_INVALID   — tampered token, invalid or revoked TSA chain,
                                token does not cover document_hash, or
                                (hard-fail) TSA revocation status unknown
          TIMESTAMP_EXPIRED   — TSA certificate has expired (at or after
                                stamping time; see flags)
          NO_TIMESTAMP_FOUND  — no embedded timestamp in the document

        Requires: pyhanko (already in requirements from S12)
        """
        try:
            import pyhanko  # noqa — trigger ImportError if missing
        except ImportError:
            return "[FakeSpotter Error] pyhanko not installed. Add pyhanko>=0.37.0,<1 to requirements.txt."

        trust_roots = None
        if params.trust_roots_pem:
            try:
                trust_roots = parse_trust_roots_pem(params.trust_roots_pem)
            except TrustRootsError as exc:
                return f"[FakeSpotter Error] Invalid trust_roots_pem: {exc}"

        flags:  list[str] = []
        tsr_inputs: list[bytes] = []
        pdf_tokens: list[tuple] = []
        pdf_material = None

        async with httpx.AsyncClient(
            follow_redirects=True, timeout=30,
            headers={"User-Agent": "FakeSpotter/1.0 rfc3161-verifier"},
        ) as client:

            if params.tsr_hex:
                try:
                    tsr_inputs.append(bytes.fromhex(params.tsr_hex.strip()))
                    flags.append("Input: hex-encoded TSR")
                except ValueError as e:
                    return f"[FakeSpotter Error] Invalid hex: {e}"

            elif params.tsr_url:
                resp = await client.get(params.tsr_url)
                resp.raise_for_status()
                tsr_inputs.append(resp.content)
                flags.append(f"Input: .tsr file ({len(resp.content)} bytes)")

            elif params.pdf_url:
                resp = await client.get(params.pdf_url)
                resp.raise_for_status()
                pdf_bytes = resp.content
                if pdf_bytes[:4] != b"%PDF":
                    return "[FakeSpotter Error] File is not a PDF"
                pdf_tokens, pdf_material = _extract_timestamps_from_pdf(pdf_bytes)
                flags.append(f"Input: PDF ({len(pdf_bytes)} bytes, {len(pdf_tokens)} timestamp(s) found)")
            else:
                return "[FakeSpotter Error] Provide pdf_url, tsr_url, or tsr_hex."

        token_count = len(tsr_inputs) + len(pdf_tokens)
        if not token_count:
            verdict = "NO_TIMESTAMP_FOUND"
            trust   = 50
            flags.append("No RFC 3161 timestamp tokens found in the document")
            findings = {
                "verdict": verdict, "trust_score": trust,
                "timestamps_found": 0, "forensic_flags": flags,
            }
        else:
            # CRL / OCSP / issuer certificates are fetched through httpx.
            async with fetch_client("FakeSpotter/1.0 rfc3161-verifier") as fetch:
                fetchers = httpx_fetchers(fetch)
                results = [await _verify_tsr_bytes(tsr, trust_roots,
                                                   revocation_mode=params.revocation_mode,
                                                   fetchers=fetchers)
                           for tsr in tsr_inputs]
                results += await _verify_pdf_tokens(
                    pdf_tokens, pdf_material, trust_roots,
                    revocation_mode=params.revocation_mode, fetchers=fetchers)

            hash_mismatch = False
            for i, r in enumerate(results, 1):
                label = f"Timestamp {i}"
                if r["source"] != "tsr":
                    flags.append(f"{label}: {r['source']}")
                if r["trusted_time"]:
                    flags.append(f"{label}: trusted time = {r['trusted_time']}")
                if r["tsa_name"]:
                    flags.append(f"{label}: TSA = {r['tsa_name'][:80]}")
                if r["hash_algorithm"]:
                    flags.append(f"{label}: algorithm = {r['hash_algorithm']}")
                if r["error"]:
                    flags.append(f"⚠ {label}: {r['error']}")
                if r["valid_at_later_timestamp"]:
                    flags.append(
                        f"{label}: TSA certificate chain no longer valid at the current time "
                        f"(certificate valid until {r['tsa_cert_valid_until']}), but valid at the "
                        f"later trusted {r['proof_of_existence']} {r['validation_time']} "
                        "(point-in-time validation)")
                if r["intact"]:
                    flags.append(
                        f"{label}: ltv_validated={str(r['ltv_validated']).lower()}, "
                        f"validation_time={r['validation_time'] or 'none'}, "
                        f"revocation_status={r['revocation_status']}, "
                        f"revocation_source={r['revocation_source']}")
                # Document hash verification (document_hash is SHA-256)
                if params.document_hash and r["message_imprint_hex"]:
                    expected = params.document_hash.lower().strip()
                    actual   = r["message_imprint_hex"].lower()
                    if r["hash_algorithm"] != "sha256":
                        flags.append(
                            f"⚠ {label}: token imprint uses {r['hash_algorithm']}, "
                            "cannot compare with the SHA-256 document_hash")
                    elif expected == actual:
                        flags.append(f"{label}: document hash MATCHES ✓")
                    else:
                        hash_mismatch = True
                        flags.append(f"⚠ {label}: document hash MISMATCH — token covers different document")

            flags.append(f"Revocation mode: {params.revocation_mode}")
            if trust_roots is not None:
                flags.append(describe_trust_roots(trust_roots))

            if all(r["valid"] for r in results) and not hash_mismatch:
                verdict = "TIMESTAMP_VALID"
                trust   = 100
            elif not hash_mismatch and all(r["valid"] or r["expired"] for r in results):
                verdict = "TIMESTAMP_EXPIRED"
                trust   = 20
            else:
                verdict = "TIMESTAMP_INVALID"
                trust   = 0

            findings = {
                "verdict":          verdict,
                "trust_score":      trust,
                "timestamps_found": token_count,
                "timestamp_results": results,
                "revocation_mode":  params.revocation_mode,
                "forensic_flags":   flags,
            }

        if params.report_mode == "quick":
            label = (
                i18n.t("verdict_authentic", params.lang) if verdict == "TIMESTAMP_VALID"
                else i18n.t("verdict_fake", params.lang)
                if verdict in ("TIMESTAMP_INVALID", "TIMESTAMP_EXPIRED")
                else i18n.t("verdict_uncertain", params.lang)
            )
            return f"{label} ({trust}/100) — {verdict} | {' | '.join(flags[:3])}"

        report = ForensicReporter.generate_report("verify_rfc3161_timestamp", findings, params.lang)
        return ForensicReporter.format_certificate(report, findings)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_all(mcp: MCPServer) -> None:
    register_verify_rfc3161_timestamp(mcp)
