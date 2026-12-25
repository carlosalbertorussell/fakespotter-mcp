"""
FakeSpotter — utils/pki_validation.py
Shared long-term-validation helpers for the PKI tools
(verify_digital_signature, verify_rfc3161_timestamp).

  - ``revocation_mode`` (soft-fail / hard-fail) and the certvalidator
    settings behind it;
  - validation material embedded in a PDF (DSS and its VRI entries) or in a
    CMS SignedData (the Adobe revocation-info-archival attribute and the
    SignedData ``crls`` field);
  - an httpx-based fetcher backend for pyhanko-certvalidator, so CRL, OCSP
    and issuer-certificate downloads go through the same HTTP client as the
    rest of FakeSpotter (timeouts, User-Agent) instead of a separate aiohttp
    session. The URLs come from certificates inside untrusted documents, so
    only http(s) is fetched, redirects are capped and re-checked, response
    bodies are size-capped while streaming, and requests per call are
    bounded;
  - an independent scan of all known CRLs / OCSP responses for a revocation
    of any certificate of a validated path: a revoked certificate never
    yields a valid verdict, whatever the validation time.

pyhanko / pyhanko-certvalidator are imported lazily (scripts/regression_test.py
stubs them at import time).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

import httpx

RevocationMode = Literal["soft-fail", "hard-fail"]

REVOCATION_MODE_DESCRIPTION = (
    "How to treat certificates whose revocation status cannot be established. "
    "'soft-fail' (default): revocation data embedded in the document (DSS/VRI, "
    "signature attributes) or fetched from the certificate's CRL/OCSP URLs is "
    "used when available, and a certificate without any is still accepted. "
    "'hard-fail': every certificate of the chain must have its status "
    "established from embedded or fetched data, otherwise the result is not "
    "valid. A revoked certificate is never valid in either mode."
)

# Revocation information sources reported to the caller.
SOURCE_EMBEDDED = "embedded"
SOURCE_FETCHED = "fetched"
SOURCE_BOTH = "embedded+fetched"
SOURCE_NONE = "none"

FETCH_TIMEOUT_SECONDS = 15
MAX_FETCH_REQUESTS = 64       # CRL + OCSP + certificate downloads per tool call
MAX_FETCH_CERT_REQUESTS = 16  # issuer-certificate (AIA caIssuers) downloads per tool call
MAX_FETCH_BYTES = 10 * 1024 * 1024  # per response: CRLs of large CAs run to a few MB
MAX_FETCH_REDIRECTS = 5


def revoked_indications() -> frozenset:
    """AdES (sub)indications that mean "a certificate of the path is revoked"."""
    from pyhanko.sign.ades.report import AdESFailure, AdESIndeterminate

    return frozenset({
        AdESFailure.REVOKED,
        AdESIndeterminate.REVOKED_NO_POE,
        AdESIndeterminate.REVOKED_CA_NO_POE,
    })


# ---------------------------------------------------------------------------
# Embedded validation material
# ---------------------------------------------------------------------------

@dataclass
class ValidationMaterial:
    """Certificates, CRLs and OCSP responses (asn1crypto objects)."""

    certs: list = field(default_factory=list)
    crls: list = field(default_factory=list)
    ocsps: list = field(default_factory=list)

    def __add__(self, other: "ValidationMaterial") -> "ValidationMaterial":
        return ValidationMaterial(self.certs + other.certs, self.crls + other.crls,
                                  self.ocsps + other.ocsps)

    @property
    def has_revinfo(self) -> bool:
        return bool(self.crls or self.ocsps)


def _stream_list(container, key: str) -> list[bytes]:
    from pyhanko.pdf_utils.misc import get_and_apply

    out = []
    for ref in get_and_apply(container, key, list, default=[]):
        try:
            out.append(ref.get_object().data)
        except Exception:
            continue
    return out


def pdf_validation_material(reader) -> ValidationMaterial:
    """Certificates, CRLs and OCSP responses of the PDF's DSS, VRI entries included.

    pyHanko's writer always puts VRI material into the global arrays too,
    but other producers may not, so both are read. Unparseable entries are
    skipped.
    """
    from asn1crypto import crl as asn1_crl, ocsp as asn1_ocsp, x509 as asn1_x509

    material = ValidationMaterial()
    try:
        dss = reader.root["/DSS"]
    except Exception:
        return material

    containers = [(dss, "/Certs", "/CRLs", "/OCSPs")]
    try:
        for vri in dict(dss.get("/VRI", {}) or {}).values():
            containers.append((vri.get_object(), "/Cert", "/CRL", "/OCSP"))
    except Exception:
        pass

    seen: set[bytes] = set()

    def _load(raw_items, loader, dest):
        for raw in raw_items:
            if raw in seen:
                continue
            seen.add(raw)
            try:
                obj = loader(raw)
                obj.native  # noqa: B018 — force a full parse now
            except Exception:
                continue
            dest.append(obj)

    for container, k_certs, k_crls, k_ocsps in containers:
        _load(_stream_list(container, k_certs), asn1_x509.Certificate.load, material.certs)
        _load(_stream_list(container, k_crls), asn1_crl.CertificateList.load, material.crls)
        _load(_stream_list(container, k_ocsps), asn1_ocsp.OCSPResponse.load, material.ocsps)
    return material


def cms_validation_material(signed_data) -> ValidationMaterial:
    """Revocation data carried by a CMS SignedData itself.

    The Adobe ``revocationInfoArchival`` signed attribute (CAdES/Adobe-style
    LTV) and CRLs in the SignedData ``crls`` field.
    """
    material = ValidationMaterial()
    try:
        from pyhanko.sign.general import find_unique_cms_attribute

        signer_info = signed_data["signer_infos"][0]
        archival = find_unique_cms_attribute(signer_info["signed_attrs"],
                                             "adobe_revocation_info_archival")
        material.crls.extend(c for c in (archival["crl"] or []))
        material.ocsps.extend(o for o in (archival["ocsp"] or []))
    except Exception:
        pass
    try:
        for choice in signed_data["crls"] or []:
            if choice.name == "crl":
                material.crls.append(choice.chosen)
    except Exception:
        pass
    return material


# ---------------------------------------------------------------------------
# Fetching through httpx
# ---------------------------------------------------------------------------

class FetchRefused(httpx.HTTPError):
    """A download refused before or while it was made (scheme, size, redirects)."""


def fetchable_url(url: str) -> bool:
    """Only absolute http(s) URLs are fetched (no ldap:, file:, data:, ...)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname)


async def bounded_fetch(client: httpx.AsyncClient, method: str, url: str, *,
                        max_bytes: int | None = None, max_redirects: int | None = None,
                        **kwargs) -> tuple[bytes, httpx.Headers]:
    """Download ``url`` with the safeguards untrusted URLs need.

    The URL and every redirect target must be http(s); at most
    ``max_redirects`` redirects are followed (manually, so each hop is
    checked); the body is streamed and the download aborted once it exceeds
    ``max_bytes`` (a larger Content-Length is refused without reading).
    Every refusal raises :class:`FetchRefused` (an ``httpx.HTTPError``).
    """
    max_bytes = MAX_FETCH_BYTES if max_bytes is None else max_bytes
    max_redirects = MAX_FETCH_REDIRECTS if max_redirects is None else max_redirects
    for _hop in range(max_redirects + 1):
        if not fetchable_url(url):
            raise FetchRefused(f"refused non-http(s) URL {url[:120]!r}")
        async with client.stream(method, url, follow_redirects=False, **kwargs) as resp:
            if resp.is_redirect:
                location = resp.headers.get("location", "")
                url = str(resp.url.join(location))
                if method.upper() != "GET":
                    raise FetchRefused(f"refused redirect of a {method} request")
                continue
            resp.raise_for_status()
            declared = resp.headers.get("content-length")
            if declared is not None and declared.strip().isdigit() and int(declared) > max_bytes:
                raise FetchRefused(f"response of {declared} bytes exceeds {max_bytes}")
            chunks: list[bytes] = []
            size = 0
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > max_bytes:
                    raise FetchRefused(f"response exceeds {max_bytes} bytes")
                chunks.append(chunk)
            return b"".join(chunks), resp.headers
    raise FetchRefused(f"more than {max_redirects} redirects")


class _HttpxMixin:
    def __init__(self, client: httpx.AsyncClient, budget):
        self._client = client
        self._budget = budget
        self._results: dict = {}
        self._events: dict = {}

    def _ok_results(self):
        return [(k, v) for k, v in self._results.items() if not isinstance(v, Exception)]

    async def _request(self, kind, url: str, method: str = "GET",
                       **kwargs) -> tuple[bytes, httpx.Headers]:
        if not fetchable_url(url):
            # Refused without a request (and without spending the budget).
            raise kind.value(f"Refused to fetch non-http(s) URL {url[:120]!r}")
        self._budget.charge(kind)
        try:
            return await bounded_fetch(self._client, method, url,
                                       timeout=FETCH_TIMEOUT_SECONDS, **kwargs)
        except httpx.HTTPError as exc:
            raise kind.value(f"Failed to fetch {url}: {exc}") from exc


def _crl_fetcher_cls():
    from asn1crypto import crl, pem
    from pyhanko_certvalidator import errors
    from pyhanko_certvalidator.fetchers.api import CRLFetcher
    from pyhanko_certvalidator.fetchers.common_utils import (
        FetchKind, crl_fetch_url_groups, crl_job_results_as_completed,
        first_successful_fetch, queue_fetch_task,
    )
    from pyhanko_certvalidator.util import issuer_serial

    class HttpxCRLFetcher(_HttpxMixin, CRLFetcher):
        def __init__(self, client, budget):
            super().__init__(client, budget)
            self._by_cert: dict = {}

        async def fetch(self, cert, *, use_deltas=True):
            key = issuer_serial(cert)
            if key in self._by_cert:
                return self._by_cert[key]
            results = []
            groups = crl_fetch_url_groups(cert, use_deltas=use_deltas)
            if groups:
                jobs = (first_successful_fetch((self._one(u) for u in urls), FetchKind.CRL)
                        for urls in groups)
                async for fetched in crl_job_results_as_completed(jobs):
                    results.append(fetched)
            self._by_cert[key] = results
            return results

        async def _one(self, url):
            async def task():
                data, _headers = await self._request(
                    FetchKind.CRL, url, headers={"Accept": "application/pkix-crl"})
                try:
                    if pem.detect(data):
                        _, _, data = pem.unarmor(data)
                    return crl.CertificateList.load(data)
                except ValueError as exc:
                    raise errors.CRLFetchError(f"Unparseable CRL from {url}") from exc

            return await queue_fetch_task(self._results, self._events, url, task)

        def fetched_crls(self):
            return [v for _, v in self._ok_results()]

        def fetched_crls_for_cert(self, cert):
            return self._by_cert[issuer_serial(cert)]

    return HttpxCRLFetcher


def _ocsp_fetcher_cls():
    from pyhanko_certvalidator import errors
    from pyhanko_certvalidator.fetchers.api import OCSPFetcher
    from pyhanko_certvalidator.fetchers.common_utils import (
        FetchKind, format_ocsp_request, ocsp_job_get_earliest,
        process_ocsp_response_data, queue_fetch_task,
    )
    from pyhanko_certvalidator.util import get_ocsp_urls, issuer_serial

    class HttpxOCSPFetcher(_HttpxMixin, OCSPFetcher):
        async def fetch(self, cert, authority):
            tag = (issuer_serial(cert), authority.hashable)
            return await queue_fetch_task(self._results, self._events, tag,
                                          lambda: self._fetch(cert, authority))

        async def _fetch(self, cert, authority):
            request = format_ocsp_request(cert, authority, certid_hash_algo="sha1",
                                          request_nonces=True)
            urls = get_ocsp_urls(cert)
            if not urls:
                raise errors.OCSPFetchError("No URLs to fetch OCSP responses from")

            async def one(url):
                data, _headers = await self._request(
                    FetchKind.OCSP, url, method="POST", content=request.dump(),
                    headers={"Accept": "application/ocsp-response",
                             "Content-Type": "application/ocsp-request"})
                try:
                    return process_ocsp_response_data(data, ocsp_request=request,
                                                      ocsp_url=url)
                except errors.OCSPValidationError as exc:
                    raise errors.OCSPFetchError(str(exc)) from exc

            return await ocsp_job_get_earliest(one(u) for u in urls)

        def fetched_responses(self):
            return [v for _, v in self._ok_results()]

        def fetched_responses_for_cert(self, cert):
            target = issuer_serial(cert)
            return [v for (subj, _), v in self._ok_results() if subj == target]

    return HttpxOCSPFetcher


def _cert_fetcher_cls():
    from pyhanko_certvalidator import errors
    from pyhanko_certvalidator.fetchers.api import CertificateFetcher
    from pyhanko_certvalidator.fetchers.common_utils import (
        FetchKind, cap_aia_urls, complete_certificate_fetch_jobs,
        gather_aia_issuer_urls, queue_fetch_task, unpack_cert_content,
    )

    class HttpxCertificateFetcher(_HttpxMixin, CertificateFetcher):
        async def fetch_certs(self, url, url_origin_type):
            async def task():
                data, headers = await self._request(FetchKind.CERT, url)
                ctype = headers.get("content-type")
                ctype = ctype.split(";")[0].strip() if ctype else None
                try:
                    return list(unpack_cert_content(data, ctype, url, True))
                except ValueError as exc:
                    raise errors.CertificateFetchError(
                        f"Failed to fetch certificate(s) from {url} ({url_origin_type})") from exc

            return await queue_fetch_task(self._results, self._events, url, task)

        def fetch_cert_issuers(self, cert):
            jobs = [self.fetch_certs(u, "certificate")
                    for u in cap_aia_urls(self._budget, gather_aia_issuer_urls(cert))]
            return complete_certificate_fetch_jobs(jobs)

        def fetch_crl_issuers(self, certificate_list):
            jobs = [self.fetch_certs(u, "CRL")
                    for u in cap_aia_urls(self._budget, certificate_list.issuer_cert_urls)]
            return complete_certificate_fetch_jobs(jobs)

        def fetched_certs(self):
            return [c for _, certs in self._ok_results() for c in certs]

    return HttpxCertificateFetcher


def httpx_fetchers(client: httpx.AsyncClient):
    """pyhanko-certvalidator ``Fetchers`` that download through ``client``.

    One instance is shared by every validation context of a tool call, so a
    CRL or OCSP response is fetched at most once per call. The URLs come
    from the (untrusted) document, so the number of requests per call is
    bounded well below pyhanko-certvalidator's defaults (1000 / 200).
    """
    from pyhanko_certvalidator.fetchers.api import Fetchers, FetchLimits
    from pyhanko_certvalidator.fetchers.common_utils import FetchBudget

    budget = FetchBudget(FetchLimits(max_requests=MAX_FETCH_REQUESTS,
                                     max_cert_requests=MAX_FETCH_CERT_REQUESTS,
                                     max_aia_urls_per_object=4))
    return Fetchers(
        ocsp_fetcher=_ocsp_fetcher_cls()(client, budget),
        crl_fetcher=_crl_fetcher_cls()(client, budget),
        cert_fetcher=_cert_fetcher_cls()(client, budget),
    )


def fetched_material(fetchers) -> ValidationMaterial:
    """Revocation data downloaded so far through ``fetchers``."""
    if fetchers is None:
        return ValidationMaterial()
    return ValidationMaterial(crls=list(fetchers.crl_fetcher.fetched_crls()),
                              ocsps=list(fetchers.ocsp_fetcher.fetched_responses()))


# ---------------------------------------------------------------------------
# Revocation scan
# ---------------------------------------------------------------------------

def _signature_ok(signature: bytes, signed: bytes, public_key, algorithm) -> bool:
    from pyhanko_certvalidator.sig_validate import DefaultSignatureValidator

    try:
        DefaultSignatureValidator().validate_signature(signature, signed, public_key, algorithm)
        return True
    except Exception:
        return False


def _issued_by(cert, authority) -> bool:
    return (cert.issuer == authority.name
            and _signature_ok(cert["signature_value"].native, cert["tbs_certificate"].dump(),
                              authority.public_key, cert["signature_algorithm"]))


def _crl_revocation(cert, authority, certificate_list):
    tbs = certificate_list["tbs_cert_list"]
    if tbs["issuer"] != authority.name:
        return None
    if not _signature_ok(certificate_list["signature"].native, tbs.dump(),
                         authority.public_key, certificate_list["signature_algorithm"]):
        return None
    for entry in tbs["revoked_certificates"] or []:
        if entry["user_certificate"].native == cert.serial_number:
            return entry["revocation_date"].native, "CRL"
    return None


def _ocsp_revocation(cert, authority, response):
    if response["response_status"].native != "successful":
        return None
    basic = response["response_bytes"]["response"].parsed
    tbs = basic["tbs_response_data"]
    relevant = []
    for single in tbs["responses"]:
        cert_id = single["cert_id"]
        algo = cert_id["hash_algorithm"]["algorithm"].native
        try:
            key_hash = getattr(authority.public_key, algo)
        except AttributeError:
            continue
        if (cert_id["serial_number"].native == cert.serial_number
                and cert_id["issuer_key_hash"].native == key_hash
                and single["cert_status"].name == "revoked"):
            relevant.append(single)
    if not relevant:
        return None
    # Signed by the issuer itself, or by a delegated responder it certified.
    keys = [authority.public_key]
    for responder in basic["certs"] or []:
        eku = responder.extended_key_usage_value
        if eku is not None and "ocsp_signing" in eku.native and _issued_by(responder, authority):
            keys.append(responder.public_key)
    if not any(_signature_ok(basic["signature"].native, tbs.dump(), key,
                             basic["signature_algorithm"]) for key in keys):
        return None
    return relevant[0]["cert_status"].chosen["revocation_time"].native, "OCSP response"


def find_revocation(path, material: ValidationMaterial) -> dict | None:
    """First revocation of a certificate of ``path`` found in ``material``.

    Only CRLs / OCSP responses whose signature verifies against the issuer
    in the path (or a delegated OCSP responder it certified) count. The
    revocation time is not compared with any validation time: a certificate
    revoked at any point is reported.
    """
    if path is None or not material.has_revinfo:
        return None
    for cert in path.iter_certs(include_root=False):
        try:
            authority = path.find_issuing_authority(cert)
        except Exception:
            continue
        for certificate_list in material.crls:
            try:
                hit = _crl_revocation(cert, authority, certificate_list)
            except Exception:
                hit = None
            if hit:
                return _revocation_record(cert, *hit)
        for response in material.ocsps:
            try:
                hit = _ocsp_revocation(cert, authority, response)
            except Exception:
                hit = None
            if hit:
                return _revocation_record(cert, *hit)
    return None


def _revocation_record(cert, when, source: str) -> dict:
    return {
        "subject": cert.subject.human_friendly[:120],
        "revoked_at": when.isoformat() if when else "",
        "source": source,
    }


def material_covers_path(path, material: ValidationMaterial) -> bool:
    """Whether ``material`` holds a CRL or OCSP response from an issuer in ``path``."""
    if path is None or not material.has_revinfo:
        return False
    names = []
    keys = []
    for cert in path.iter_certs(include_root=False):
        try:
            authority = path.find_issuing_authority(cert)
        except Exception:
            continue
        names.append(authority.name)
        keys.append(authority.public_key)
    for certificate_list in material.crls:
        try:
            if certificate_list["tbs_cert_list"]["issuer"] in names:
                return True
        except Exception:
            continue
    for response in material.ocsps:
        try:
            basic = response["response_bytes"]["response"].parsed
            for single in basic["tbs_response_data"]["responses"]:
                cert_id = single["cert_id"]
                algo = cert_id["hash_algorithm"]["algorithm"].native
                if any(cert_id["issuer_key_hash"].native == getattr(k, algo) for k in keys):
                    return True
        except Exception:
            continue
    return False


def revocation_source(path, embedded: ValidationMaterial, fetched: ValidationMaterial) -> str:
    """Where the revocation data that covers ``path`` came from."""
    used_embedded = material_covers_path(path, embedded)
    used_fetched = material_covers_path(path, fetched)
    if used_embedded and used_fetched:
        return SOURCE_BOTH
    if used_embedded:
        return SOURCE_EMBEDDED
    if used_fetched:
        return SOURCE_FETCHED
    return SOURCE_NONE


def make_context(trust_roots: list | None, material: ValidationMaterial, *,
                 moment=None, strict: bool = False, fetchers=None, extra_certs=()):
    """A pyhanko-certvalidator ``ValidationContext`` preloaded with ``material``.

    ``strict``: every non-root certificate needs established revocation
    status (certvalidator "require"); otherwise revocation problems are
    tolerated (certvalidator "soft-fail"). ``moment``: point-in-time
    validation at that time, using only ``material`` (no fetching) and
    accepting revocation data issued after ``moment`` (it still proves the
    certificate was not revoked at ``moment``). Without ``moment``,
    validation is at the current time and may fetch through ``fetchers``.
    ``trust_roots`` ``None`` keeps the host trust store.
    """
    from pyhanko_certvalidator.context import ValidationContext

    kwargs = dict(
        other_certs=list(extra_certs) + list(material.certs),
        crls=list(material.crls), ocsps=list(material.ocsps),
        revocation_mode="require" if strict else "soft-fail",
    )
    if moment is not None:
        kwargs.update(moment=moment, retroactive_revinfo=True, allow_fetching=False)
    else:
        kwargs.update(allow_fetching=fetchers is not None, fetchers=fetchers)
    if trust_roots is not None:
        kwargs["trust_roots"] = trust_roots
    return ValidationContext(**kwargs)


def fetch_client(user_agent: str) -> httpx.AsyncClient:
    """HTTP client for CRL / OCSP / issuer-certificate downloads."""
    return httpx.AsyncClient(follow_redirects=False, max_redirects=MAX_FETCH_REDIRECTS,
                             timeout=FETCH_TIMEOUT_SECONDS,
                             headers={"User-Agent": user_agent})
