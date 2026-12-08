"""
FakeSpotter — utils/trust_roots.py
Caller-supplied trust roots for the PKI tools (verify_digital_signature,
verify_rfc3161_timestamp).

Both tools accept ``trust_roots_pem``: one PEM bundle (one or more
``-----BEGIN CERTIFICATE-----`` blocks, as ``cat a.pem b.pem`` produces).
When given, those certificates *replace* the host trust store as the
anchors of chain validation; when empty, the host trust store is used.
"""
from __future__ import annotations

# Bounds on the input. A real-world bundle (e.g. the EU trusted list roots
# for one member state, or Adobe AATL) is a few dozen certificates.
MAX_TRUST_ROOTS_PEM_CHARS = 256_000
MAX_TRUST_ROOTS = 64


class TrustRootsError(ValueError):
    """``trust_roots_pem`` could not be used; the message says why."""


def parse_trust_roots_pem(pem_text: str) -> list:
    """
    Parse a PEM bundle into asn1crypto ``x509.Certificate`` objects.

    Raises :class:`TrustRootsError` with a caller-facing message when the
    text holds no certificate, a block is not a certificate, a certificate
    does not parse, or there are more than ``MAX_TRUST_ROOTS`` of them.
    """
    from asn1crypto import pem, x509

    data = pem_text.encode("utf-8", errors="replace")
    if not pem.detect(data):
        raise TrustRootsError(
            "no PEM block found (expected one or more "
            "'-----BEGIN CERTIFICATE-----' blocks)")

    certs = []
    try:
        blocks = list(pem.unarmor(data, multiple=True))
    except Exception as exc:  # truncated armour, bad base64, ...
        raise TrustRootsError(f"malformed PEM: {' '.join(str(exc).split())[:160]}") from None

    for n, (kind, _headers, der) in enumerate(blocks, 1):
        if kind not in ("CERTIFICATE", "X509 CERTIFICATE"):
            raise TrustRootsError(f"block {n} is '{kind}', expected CERTIFICATE")
        if len(certs) >= MAX_TRUST_ROOTS:
            raise TrustRootsError(f"more than {MAX_TRUST_ROOTS} certificates")
        try:
            cert = x509.Certificate.load(der)
            # Force a full parse: asn1crypto is lazy and would otherwise
            # only fail later, inside path validation.
            cert.native  # noqa: B018
            cert.public_key.native  # noqa: B018
        except Exception as exc:
            detail = " ".join((str(exc) or type(exc).__name__).split())[:160]
            raise TrustRootsError(f"block {n} is not a valid X.509 certificate: {detail}") from None
        certs.append(cert)

    if not certs:
        raise TrustRootsError("no certificate found")
    return certs


def describe_trust_roots(certs: list) -> str:
    """One flag line naming the supplied anchors (host store not used)."""
    names = ", ".join(c.subject.human_friendly[:60] for c in certs[:3])
    more = f" (+{len(certs) - 3} more)" if len(certs) > 3 else ""
    return (f"Trust roots: {len(certs)} certificate(s) supplied by the caller, "
            f"host trust store not used — {names}{more}")
