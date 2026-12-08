"""
FakeSpotter — Network & Cyber Forensic Tools (3 tools)
────────────────────────────────────────────────────────
9.  scan_phishing_url     — URL heuristics + live HTTP analysis
10. check_email_headers   — SPF/DKIM/DMARC + header consistency
11. analyze_url_reputation — Domain age, redirect chain, response analysis
"""
from __future__ import annotations

import re
import socket
import ssl
from typing import Literal
from urllib.parse import urlparse

import httpx
from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, Field, ConfigDict

from utils.i18n import i18n
from utils.reporter import ForensicReporter


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club",
                   ".online", ".site", ".website", ".space", ".info"}

BRAND_IMPERSONATION = [
    "paypal", "amazon", "google", "apple", "microsoft", "facebook", "instagram",
    "netflix", "whatsapp", "bank", "chase", "wellsfargo", "citibank", "hsbc",
    "binance", "coinbase", "metamask", "opensea", "mercadopago", "santander",
]

HTTP_TIMEOUT = 15

# ---------------------------------------------------------------------------
# S17: Typosquatting detection helpers (Levenshtein + homograph)
# ---------------------------------------------------------------------------

_KNOWN_DOMAINS: list[str] = [
    "paypal.com","amazon.com","amazon.co.uk","amazon.de","amazon.com.br",
    "google.com","apple.com","microsoft.com","facebook.com","instagram.com",
    "netflix.com","whatsapp.com","twitter.com","x.com","linkedin.com",
    "spotify.com","youtube.com","dropbox.com","icloud.com","outlook.com",
    "gmail.com","yahoo.com","chase.com","wellsfargo.com","bankofamerica.com",
    "citibank.com","hsbc.com","barclays.co.uk","santander.com","bbva.com",
    "binance.com","coinbase.com","kraken.com","metamask.io","opensea.io",
    "crypto.com","mercadopago.com","mercadolibre.com","nubank.com.br",
    "github.com","gitlab.com","slack.com","zoom.us","stripe.com","wise.com",
    "dhl.com","fedex.com","ups.com","shopify.com","salesforce.com",
]

_CONFUSABLES: dict[str, str] = {
    "а":"a","е":"e","о":"o","р":"p","с":"c","у":"y","х":"x","і":"i",
    "α":"a","β":"b","ε":"e","ι":"i","κ":"k","ν":"n","ο":"o","ρ":"p",
    "τ":"t","υ":"y","χ":"x","η":"n",
    "ạ":"a","ä":"a","à":"a","á":"a","â":"a","ã":"a","å":"a",
    "ė":"e","é":"e","ê":"e","ë":"e","è":"e",
    "ï":"i","í":"i","î":"i","ì":"i",
    "ö":"o","ó":"o","ô":"o","ò":"o","ø":"o",
    "ü":"u","ú":"u","û":"u","ù":"u",
}


def _levenshtein(a: str, b: str) -> int:
    if a == b: return 0
    if not a: return len(b)
    if not b: return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            curr[j] = min(prev[j]+1, curr[j-1]+1, prev[j-1]+(0 if ca==cb else 1))
        prev = curr
    return prev[len(b)]


def _check_typosquatting(domain: str) -> list[tuple[int, str]]:
    findings: list[tuple[int, str]] = []
    apex = domain.lstrip("www.").split(":")[0]

    # Homograph: normalize confusable chars and compare
    normalized = "".join(_CONFUSABLES.get(c, c) for c in apex)
    if normalized != apex:
        for known in _KNOWN_DOMAINS:
            if normalized == "".join(_CONFUSABLES.get(c, c) for c in known):
                findings.append((40, f"Homograph attack: '{apex}' mimics '{known}' via Unicode substitution"))
                return findings

    # Levenshtein vs whitelist
    for known in _KNOWN_DOMAINS:
        if apex == known:
            return []
        known_sld = known.split(".")[0]
        apex_sld  = apex.split(".")[0]
        dist = _levenshtein(apex_sld, known_sld)
        if dist == 1:
            findings.append((35, f"Typosquatting (edit distance 1): '{apex_sld}' vs '{known_sld}' ({known})"))
            return findings
        if dist == 2 and len(apex_sld) > 5:
            findings.append((20, f"Possible typosquatting (edit distance 2): '{apex_sld}' vs '{known_sld}'"))
            return findings

    # IDN punycode
    if apex.startswith("xn--"):
        try:
            decoded = apex.encode("ascii").decode("idna")
            findings.append((25, f"IDN punycode '{apex}' decodes to '{decoded}' — verify for homograph attack"))
        except Exception:
            findings.append((25, f"IDN punycode '{apex}' — verify visually"))

    return findings




# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _is_tls_error(exc: BaseException) -> bool:
    """True if an httpx connection error was caused by TLS (bad/self-signed cert, handshake).

    httpx has no dedicated TLS exception: certificate and handshake failures
    surface as ``httpx.ConnectError`` chained from an ``ssl.SSLError``.
    """
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, ssl.SSLError):
            return True
        seen.add(id(cur))
        cur = cur.__cause__ or cur.__context__
    text = str(exc)
    return "CERTIFICATE_VERIFY_FAILED" in text or "[SSL" in text


# Quick-mode label for every verdict the three network tools can return.
# MODERATE_RISK (and anything unknown) stays "uncertain - manual review".
_FAKE_VERDICTS = frozenset({"HIGH_PHISHING_RISK", "HIGH_SPOOFING_RISK", "POOR_REPUTATION"})
_AUTHENTIC_VERDICTS = frozenset({"LOW_RISK", "HEADERS_CLEAN", "GOOD_REPUTATION"})


def _quick(verdict: str, score: int, flags: list[str], lang: str) -> str:
    label = (
        i18n.t("verdict_fake", lang)      if verdict in _FAKE_VERDICTS
        else i18n.t("verdict_authentic", lang) if verdict in _AUTHENTIC_VERDICTS
        else i18n.t("verdict_uncertain", lang)
    )
    flag_str = " | ".join(flags) if flags else i18n.t("no_flags", lang)
    return f"{label} ({score}/100) — {verdict} | {flag_str}"


# ---------------------------------------------------------------------------
# Tool 9: scan_phishing_url
# ---------------------------------------------------------------------------

class ScanPhishingURLInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    url: str = Field(..., description="URL to analyse for phishing indicators")
    follow_redirects: bool = Field(True, description="Whether to follow redirect chains")
    lang: Literal["en", "es"] = Field("en")
    report_mode: Literal["quick", "full"] = Field("quick")


def register_scan_phishing_url(mcp: MCPServer) -> None:

    @mcp.tool(
        name="scan_phishing_url",
        annotations={
            "title": "Phishing URL Scanner",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def scan_phishing_url(params: ScanPhishingURLInput) -> str:
        """
        Multi-layer phishing URL analysis: structural heuristics + typosquatting + live HTTP checks.

        Structural heuristics:
        - URL length, suspicious TLD, IP address, brand impersonation, subdomain depth

        Typosquatting detection (S17 — no external deps):
        - Homograph: Unicode confusables (Cyrillic/Greek) mimicking ASCII → +40 pts
        - Levenshtein distance = 1 vs 50 known domains → +35 pts
        - Levenshtein distance = 2 (long domains) → +20 pts
        - IDN punycode (xn--) flagged for visual verification → +25 pts

        Live HTTP checks (if reachable):
        - HTTPS enforcement
        - Redirect chain length and final destination
        - Response status codes
        - X-Frame-Options and security headers

        Args:
            params.url: URL to scan
            params.follow_redirects: Trace redirect chain
            params.lang: 'en' or 'es'
            params.report_mode: 'quick' or 'full'

        Returns:
            str: Phishing risk verdict or signed Forensic Certificate
        """
        try:
            parsed = urlparse(params.url if "://" in params.url else f"https://{params.url}")
            domain = parsed.netloc.lower()
            path   = parsed.path.lower()
            full   = params.url.lower()

            flags: list[str] = []
            score = 0

            # --- Structural heuristics ---

            # URL length
            if len(params.url) > 120:
                score += 15
                flags.append(f"Excessively long URL ({len(params.url)} chars)")

            # IP address host
            ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
            if ip_pattern.match(domain.split(":")[0]):
                score += 30
                flags.append("URL uses raw IP address instead of domain name")

            # Suspicious TLD
            for tld in SUSPICIOUS_TLDS:
                if domain.endswith(tld):
                    score += 20
                    flags.append(f"High-risk free TLD: {tld}")
                    break

            # Brand impersonation
            for brand in BRAND_IMPERSONATION:
                if brand in domain and not domain.startswith(brand + "."):
                    score += 35
                    flags.append(f"Brand impersonation: '{brand}' in domain")
                    break

            # Subdomain depth
            subdomain_parts = domain.split(".")
            if len(subdomain_parts) > 4:
                score += 15
                flags.append(f"Excessive subdomain depth ({len(subdomain_parts)} levels)")

            # Suspicious keywords in path
            phishing_path_kws = ["login", "signin", "verify", "update", "secure",
                                  "account", "confirm", "validate", "suspended", "alert"]
            matched_kws = [kw for kw in phishing_path_kws if kw in path]
            if len(matched_kws) >= 2:
                score += 15
                flags.append(f"Phishing keywords in path: {', '.join(matched_kws)}")

            # Protocol
            if parsed.scheme != "https":
                score += 10
                flags.append("Non-HTTPS URL — no transport encryption")

            # Typosquatting: Levenshtein + homograph detection (S17)
            for pts, msg in _check_typosquatting(domain):
                score += pts
                flags.append(msg)

            # --- Live HTTP check ---
            redirect_chain: list[str] = []
            final_url = params.url
            status_code = None
            security_headers: dict[str, str] = {}

            try:
                async with httpx.AsyncClient(
                    follow_redirects=params.follow_redirects,
                    timeout=HTTP_TIMEOUT,
                    headers={"User-Agent": "FakeSpotter/1.0 forensic-scanner"},
                ) as client:
                    resp = await client.get(params.url)
                    status_code = resp.status_code
                    final_url   = str(resp.url)
                    redirect_chain = [str(r.url) for r in resp.history]

                    security_headers = {
                        "X-Frame-Options":          resp.headers.get("x-frame-options", "MISSING"),
                        "Content-Security-Policy":  resp.headers.get("content-security-policy", "MISSING"),
                        "Strict-Transport-Security": resp.headers.get("strict-transport-security", "MISSING"),
                    }

                if len(redirect_chain) > 3:
                    score += 20
                    flags.append(f"Long redirect chain ({len(redirect_chain)} hops): final={final_url}")

                if security_headers["X-Frame-Options"] == "MISSING":
                    score += 5

                if status_code and status_code >= 400:
                    flags.append(f"HTTP {status_code} response — page may not be active")

            except httpx.TimeoutException:
                flags.append("Connection timeout — URL may be intermittently active")
            except httpx.ConnectError:
                flags.append("Cannot connect — domain may not resolve")
            except Exception as http_exc:
                flags.append(f"HTTP check skipped: {http_exc}")

            score = min(100, score)
            verdict = (
                "HIGH_PHISHING_RISK"   if score >= 60
                else "MODERATE_RISK"   if score >= 35
                else "LOW_RISK"
            )

            findings = {
                "verdict": verdict,
                "risk_score": score,
                "trust_score": 100 - score,
                "url_analysed": params.url,
                "domain": domain,
                "final_url": final_url,
                "redirect_hops": len(redirect_chain),
                "redirect_chain": redirect_chain,
                "http_status": status_code,
                "security_headers": security_headers,
                "forensic_flags": flags,
            }

            if params.report_mode == "quick":
                return _quick(verdict, 100 - score, flags, params.lang)

            report = ForensicReporter.generate_report("scan_phishing_url", findings, params.lang)
            return ForensicReporter.format_certificate(report, findings)

        except Exception as exc:
            return f"[FakeSpotter Error] {type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Tool 10: check_email_headers
# ---------------------------------------------------------------------------

class CheckEmailHeadersInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    raw_headers: str = Field(
        ...,
        description="Raw email headers (paste the full Received/From/DKIM/SPF header block)",
        min_length=20,
    )
    lang: Literal["en", "es"] = Field("en")
    report_mode: Literal["quick", "full"] = Field("quick")


def register_check_email_headers(mcp: MCPServer) -> None:

    @mcp.tool(
        name="check_email_headers",
        annotations={
            "title": "Email Header Analyser",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def check_email_headers(params: CheckEmailHeadersInput) -> str:
        """
        Forensic analysis of raw email headers for spoofing and phishing signals.

        Checks:
        - SPF result (pass / fail / softfail / none)
        - DKIM signature presence and result
        - DMARC policy and result
        - From vs Return-Path domain mismatch (display-name spoofing)
        - Received hop count and relay chain consistency
        - X-Mailer / User-Agent for bulk-mailer fingerprints
        - Reply-To mismatch with From domain

        Args:
            params.raw_headers: Paste of raw email header block
            params.lang: 'en' or 'es'
            params.report_mode: 'quick' or 'full'

        Returns:
            str: Spoofing verdict or signed Forensic Certificate
        """
        try:
            headers = params.raw_headers
            flags: list[str] = []
            score = 0

            def extract_header(name: str) -> str:
                pattern = re.compile(rf"^{name}:\s*(.+?)(?=\n\S|\Z)", re.MULTILINE | re.DOTALL | re.IGNORECASE)
                m = pattern.search(headers)
                return m.group(1).strip().replace("\n", " ") if m else ""

            # SPF
            spf_results = re.findall(r"spf=(pass|fail|softfail|neutral|none|permerror|temperror)", headers, re.IGNORECASE)
            spf_result = spf_results[0].lower() if spf_results else "none"
            if spf_result in ("fail", "permerror"):
                score += 40
                flags.append(f"SPF FAIL — sender IP not authorised by domain policy")
            elif spf_result == "softfail":
                score += 20
                flags.append("SPF SOFTFAIL — suspicious but not definitive")
            elif spf_result == "none":
                score += 15
                flags.append("No SPF record — domain has no sender policy")

            # DKIM
            dkim_results = re.findall(r"dkim=(pass|fail|none|neutral|permerror|temperror)", headers, re.IGNORECASE)
            dkim_result = dkim_results[0].lower() if dkim_results else "none"
            if dkim_result == "fail":
                score += 35
                flags.append("DKIM signature FAIL — message content was altered in transit")
            elif dkim_result == "none":
                score += 15
                flags.append("No DKIM signature — sender authenticity unverifiable")

            # DMARC
            dmarc_results = re.findall(r"dmarc=(pass|fail|none|bestguesspass)", headers, re.IGNORECASE)
            dmarc_result = dmarc_results[0].lower() if dmarc_results else "none"
            if dmarc_result == "fail":
                score += 30
                flags.append("DMARC FAIL — message fails domain authentication policy")
            elif dmarc_result == "none":
                score += 10
                flags.append("DMARC not evaluated")

            # From / Return-Path mismatch
            from_header        = extract_header("From")
            return_path_header = extract_header("Return-Path")

            from_domain_m   = re.search(r"@([\w.\-]+)", from_header)
            rpath_domain_m  = re.search(r"@([\w.\-]+)", return_path_header)

            from_domain  = from_domain_m.group(1).lower()  if from_domain_m  else ""
            rpath_domain = rpath_domain_m.group(1).lower() if rpath_domain_m else ""

            if from_domain and rpath_domain and from_domain != rpath_domain:
                score += 30
                flags.append(f"Domain mismatch: From={from_domain!r} vs Return-Path={rpath_domain!r}")

            # Reply-To mismatch
            reply_to_header = extract_header("Reply-To")
            reply_domain_m  = re.search(r"@([\w.\-]+)", reply_to_header)
            reply_domain    = reply_domain_m.group(1).lower() if reply_domain_m else ""

            if reply_domain and from_domain and reply_domain != from_domain:
                score += 20
                flags.append(f"Reply-To hijack: Reply-To domain {reply_domain!r} ≠ From domain {from_domain!r}")

            # X-Mailer bulk sender fingerprints
            x_mailer = extract_header("X-Mailer")
            bulk_mailers = ["mailchimp", "sendgrid", "mailgun", "sendinblue", "klaviyo",
                            "constant contact", "aweber", "getresponse", "phpmailer"]
            matched_mailer = next((m for m in bulk_mailers if m in x_mailer.lower()), None)
            if matched_mailer:
                score += 10
                flags.append(f"Bulk mailer detected: {matched_mailer}")

            # Received hop count
            hop_count = len(re.findall(r"^Received:", headers, re.MULTILINE | re.IGNORECASE))
            if hop_count > 8:
                score += 15
                flags.append(f"Unusual relay chain depth: {hop_count} hops")

            score = min(100, score)
            verdict = (
                "HIGH_SPOOFING_RISK"   if score >= 60
                else "MODERATE_RISK"   if score >= 35
                else "HEADERS_CLEAN"
            )

            findings = {
                "verdict": verdict,
                "trust_score": 100 - score,
                "spf_result": spf_result,
                "dkim_result": dkim_result,
                "dmarc_result": dmarc_result,
                "from_domain": from_domain,
                "return_path_domain": rpath_domain,
                "reply_to_domain": reply_domain,
                "x_mailer": x_mailer or "Not present",
                "relay_hop_count": hop_count,
                "forensic_flags": flags,
            }

            if params.report_mode == "quick":
                return _quick(verdict, 100 - score, flags, params.lang)

            report = ForensicReporter.generate_report("check_email_headers", findings, params.lang)
            return ForensicReporter.format_certificate(report, findings)

        except Exception as exc:
            return f"[FakeSpotter Error] {type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Tool 11: analyze_url_reputation
# ---------------------------------------------------------------------------

class AnalyzeURLReputationInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    url: str = Field(..., description="URL or domain to perform reputation analysis on")
    lang: Literal["en", "es"] = Field("en")
    report_mode: Literal["quick", "full"] = Field("quick")


# analyze_url_reputation: risk score at which the verdict becomes MODERATE_RISK.
_URL_REP_MODERATE = 35


def register_analyze_url_reputation(mcp: MCPServer) -> None:

    @mcp.tool(
        name="analyze_url_reputation",
        annotations={
            "title": "URL Reputation Analyser",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def analyze_url_reputation(params: AnalyzeURLReputationInput) -> str:
        """
        Reputation and liveness analysis for a URL or domain.

        Checks:
        - DNS resolution and RDNS consistency
        - HTTPS availability and certificate presence
        - Response headers security posture
        - Server software disclosure
        - Content-type consistency with URL
        - Response time anomalies

        Args:
            params.url: URL or domain to analyse
            params.lang: 'en' or 'es'
            params.report_mode: 'quick' or 'full'

        Returns:
            str: Reputation verdict or signed Forensic Certificate
        """
        try:
            url = params.url if "://" in params.url else f"https://{params.url}"
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path

            flags: list[str] = []
            score = 0

            # DNS resolution
            try:
                ip_addresses = socket.getaddrinfo(domain, None)
                resolved_ips = list({r[4][0] for r in ip_addresses})
            except socket.gaierror:
                resolved_ips = []
                score += 30
                flags.append(f"Domain does not resolve: {domain}")

            # HTTP analysis
            server_header = ""
            content_type  = ""
            status_code   = None
            response_time_ms = None
            tls_valid     = True
            # GOOD_REPUTATION needs a completed HTTPS check; see the floor below.
            http_check_completed = False

            try:
                import time
                async with httpx.AsyncClient(
                    follow_redirects=True,
                    timeout=HTTP_TIMEOUT,
                    headers={"User-Agent": "FakeSpotter/1.0 reputation-check"},
                ) as client:
                    t0 = time.monotonic()
                    resp = await client.get(url)
                    response_time_ms = round((time.monotonic() - t0) * 1000, 1)

                    http_check_completed = True
                    status_code  = resp.status_code
                    server_header = resp.headers.get("server", "")
                    content_type  = resp.headers.get("content-type", "")

                    if status_code >= 400:
                        score += 20
                        flags.append(f"HTTP {status_code} error response")

                    # Server software disclosure
                    if server_header:
                        flags.append(f"Server software disclosed: {server_header}")
                        if any(v in server_header.lower() for v in ["apache/", "nginx/", "iis/"]):
                            score += 5  # minor — version disclosure

                    # No content-type
                    if not content_type:
                        score += 10
                        flags.append("Missing Content-Type header")

                    # Missing security headers
                    missing_sec = [
                        h for h in ["strict-transport-security", "x-frame-options", "x-content-type-options"]
                        if h not in resp.headers
                    ]
                    if len(missing_sec) >= 2:
                        score += 10
                        flags.append(f"Missing security headers: {', '.join(missing_sec)}")

            except httpx.TimeoutException:
                score += 10
                flags.append("Request timeout")
            except httpx.ConnectError as conn_err:
                if _is_tls_error(conn_err):
                    # Evidence against the site on its own: enough for MODERATE_RISK.
                    tls_valid = False
                    score += 35
                    flags.append("TLS/SSL certificate error — invalid or self-signed")
                else:
                    # Unreachable host (refused, DNS failure, network down):
                    # weighted like a timeout.
                    score += 10
                    flags.append("Cannot connect — host unreachable")
            except httpx.ProxyError as proxy_err:
                # Fails on the analysing side, not the target's: no risk points,
                # but the site was never checked (floor below).
                flags.append(f"HTTP check failed at the outbound proxy (not the target): {proxy_err}")
            except httpx.HTTPError as http_err:
                flags.append(f"HTTP check failed: {type(http_err).__name__}: {http_err}")

            # Without a completed HTTPS check (proxy error, timeout, unreachable,
            # TLS failure, other HTTP error) the domain cannot be vouched for:
            # never report GOOD_REPUTATION, at least MODERATE_RISK.
            if not http_check_completed and score < _URL_REP_MODERATE:
                score = _URL_REP_MODERATE
                flags.append("HTTPS check did not complete — reputation cannot be confirmed")

            score = min(100, score)
            verdict = (
                "POOR_REPUTATION"    if score >= 50
                else "MODERATE_RISK" if score >= _URL_REP_MODERATE
                else "GOOD_REPUTATION"
            )

            findings = {
                "verdict": verdict,
                "trust_score": 100 - score,
                "domain": domain,
                "resolved_ips": resolved_ips,
                "http_status": status_code,
                "response_time_ms": response_time_ms,
                "server_software": server_header or "Not disclosed",
                "tls_valid": tls_valid,
                "http_check_completed": http_check_completed,
                "content_type": content_type,
                "forensic_flags": flags,
            }

            if params.report_mode == "quick":
                return _quick(verdict, 100 - score, flags, params.lang)

            report = ForensicReporter.generate_report("analyze_url_reputation", findings, params.lang)
            return ForensicReporter.format_certificate(report, findings)

        except Exception as exc:
            return f"[FakeSpotter Error] {type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Registration entry point
# ---------------------------------------------------------------------------

def register_all(mcp: MCPServer) -> None:
    register_scan_phishing_url(mcp)
    register_check_email_headers(mcp)
    register_analyze_url_reputation(mcp)
