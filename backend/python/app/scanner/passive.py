from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPSConnection
import ipaddress
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True)
class ScanCheck:
    check_id: str
    name: str
    category: str
    status: str
    severity: str
    description: str
    evidence: str
    remediation: str
    feature_observations: dict[str, bool | None] = field(default_factory=dict)


class _PinnedHTTPConnection(HTTPConnection):
    def __init__(self, host: str, port: int, resolved_ip: str, timeout: float):
        super().__init__(host, port=port, timeout=timeout)
        self.resolved_ip = resolved_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self.resolved_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(HTTPSConnection):
    def __init__(self, host: str, port: int, resolved_ip: str, timeout: float):
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self.resolved_ip = resolved_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection((self.resolved_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


def _resolve_safe_addresses(hostname: str) -> list[str]:
    try:
        addresses = sorted({
            result[4][0].split("%", 1)[0]
            for result in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        })
    except socket.gaierror as exc:
        raise ValueError(f"Target hostname could not be resolved: {exc}") from exc

    if not addresses:
        raise ValueError("Target hostname did not resolve to an address.")

    is_loopback_name = hostname.lower() == "localhost"
    try:
        literal_is_loopback = ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        literal_is_loopback = False
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if ip.is_loopback and (is_loopback_name or literal_is_loopback):
            continue
        if not ip.is_global:
            raise ValueError("Target resolves to a private, reserved, or non-public address.")
    return addresses


def validate_scan_url(url: str) -> tuple[Any, list[str]]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Use a valid HTTP or HTTPS target URL.")
    if parsed.username or parsed.password:
        raise ValueError("Target URLs must not contain credentials.")
    if parsed.fragment:
        raise ValueError("Target URLs must not contain a fragment.")
    if parsed.query:
        raise ValueError("Target URLs must not contain query parameters.")

    hostname = parsed.hostname.lower()
    if hostname in {"metadata.google.internal", "metadata"}:
        raise ValueError("Cloud metadata hosts are not valid assessment targets.")
    addresses = _resolve_safe_addresses(hostname)
    return parsed, addresses


def _fetch_headers(parsed: Any, addresses: list[str], timeout_seconds: float = 6.0) -> tuple[int, dict[str, str], list[str], int]:
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    connection_class = _PinnedHTTPSConnection if parsed.scheme == "https" else _PinnedHTTPConnection
    last_error: OSError | ssl.SSLError | TimeoutError | None = None
    started = time.monotonic()
    for address in addresses:
        connection = connection_class(parsed.hostname, port, address, timeout_seconds)
        try:
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            connection.request(
                "HEAD",
                path,
                headers={
                    "Host": parsed.netloc,
                    "User-Agent": "SentinelAI-College-Assessment/1.0",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            status_code = response.status
            headers: dict[str, str] = {}
            for name, value in response.getheaders():
                key = name.lower()
                headers[key] = f"{headers[key]}, {value}" if key in headers else value
            cookies = response.msg.get_all("Set-Cookie", [])
            return status_code, headers, cookies, round((time.monotonic() - started) * 1000)
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            last_error = exc
        finally:
            connection.close()

    if last_error:
        raise last_error
    raise OSError("Could not connect to the target.")


def analyze_headers(
    url: str,
    status_code: int,
    headers: dict[str, str],
    cookies: list[str],
) -> list[ScanCheck]:
    parsed = urlsplit(url)
    is_https = parsed.scheme == "https"
    checks: list[ScanCheck] = []

    def add(
        check_id: str,
        name: str,
        category: str,
        status: str,
        severity: str,
        description: str,
        evidence: str,
        remediation: str,
        feature_observations: dict[str, bool | None] | None = None,
    ) -> None:
        checks.append(
            ScanCheck(
                check_id,
                name,
                category,
                status,
                severity,
                description,
                evidence,
                remediation,
                feature_observations or {},
            )
        )

    add(
        "HTTPS-001",
        "HTTPS availability",
        "Transport",
        "PASS" if is_https else "FAIL",
        "informational" if is_https else "high",
        "The requested assessment URL uses HTTPS." if is_https else "The requested assessment URL uses unencrypted HTTP.",
        parsed.scheme.upper(),
        "Serve the application over HTTPS and redirect HTTP requests to HTTPS.",
        {"https_enabled": is_https},
    )

    if not is_https:
        location = headers.get("location", "")
        redirects_to_https = status_code in {301, 302, 307, 308} and location.lower().startswith("https://")
        add(
            "HTTPS-002",
            "HTTP to HTTPS redirection",
            "Transport",
            "PASS" if redirects_to_https else "FAIL",
            "informational" if redirects_to_https else "medium",
            "HTTP response redirects to HTTPS." if redirects_to_https else "HTTP response does not redirect to an HTTPS URL.",
            f"HTTP {status_code}; Location: {location or '(not set)'}",
            "Configure a permanent redirect from HTTP to the same approved HTTPS host.",
        )
    else:
        add("HTTPS-002", "HTTP to HTTPS redirection", "Transport", "NOT_APPLICABLE", "informational",
            "The supplied target already uses HTTPS; no separate HTTP request was made.",
            "No additional HTTP request was performed.", "No action required for this check.")

    required_headers = [
        ("CSP-001", "Content-Security-Policy", "csp_enabled", "high", "Define a restrictive Content-Security-Policy appropriate for the application."),
        ("HSTS-001", "Strict-Transport-Security", "hsts_enabled", "medium", "On HTTPS responses, set an appropriate Strict-Transport-Security max-age."),
        ("XCTO-001", "X-Content-Type-Options", "x_content_type_options_enabled", "low", "Set X-Content-Type-Options: nosniff."),
        ("XFO-001", "X-Frame-Options", "x_frame_options_enabled", "medium", "Set X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors."),
        ("REF-001", "Referrer-Policy", None, "low", "Set a privacy-conscious Referrer-Policy such as strict-origin-when-cross-origin."),
        ("PERM-001", "Permissions-Policy", None, "low", "Explicitly disable browser features the application does not need."),
    ]
    for check_id, header_name, feature_name, missing_severity, remediation in required_headers:
        value = headers.get(header_name.lower())
        not_applicable = header_name == "Strict-Transport-Security" and not is_https
        covered_by_csp = (
            header_name == "X-Frame-Options"
            and "frame-ancestors" in headers.get("content-security-policy", "").lower()
        )
        if not_applicable:
            check_status = "NOT_APPLICABLE"
            severity = "informational"
            evidence = "HSTS is evaluated only on HTTPS responses."
        elif value:
            check_status = "PASS"
            severity = "informational"
            evidence = f"{header_name}: {value[:500]}"
        else:
            if covered_by_csp:
                check_status = "PASS"
                severity = "informational"
                evidence = "CSP frame-ancestors directive is present."
            else:
                check_status = "FAIL"
                severity = missing_severity
                evidence = f"{header_name} response header is missing."
        add(check_id, header_name, "HTTP Headers", check_status, severity,
            f"{header_name} is {'present' if value else 'missing'} in the observed response.", evidence, remediation,
            {feature_name: None if not_applicable else check_status == "PASS"} if feature_name else None)

    if cookies:
        missing_by_cookie = []
        cookie_flags: list[set[str]] = []
        for index, cookie in enumerate(cookies, start=1):
            flags = {
                part.strip().split("=", 1)[0].lower()
                for part in cookie.split(";")[1:]
                if part.strip()
            }
            cookie_flags.append(flags)
            missing = [
                flag for flag in ("secure", "httponly", "samesite")
                if flag not in flags
            ]
            if missing:
                missing_by_cookie.append(f"cookie {index}: {', '.join(missing)}")
        add(
            "COOKIE-001",
            "Cookie security flags",
            "Cookies",
            "FAIL" if missing_by_cookie else "PASS",
            "medium" if missing_by_cookie else "informational",
            "Cookie response flags were inspected without retaining cookie values.",
            f"Missing flags by cookie: {'; '.join(missing_by_cookie) if missing_by_cookie else 'none'}",
            "Set Secure, HttpOnly, and an appropriate SameSite attribute on session cookies.",
            {
                "secure_cookie_enabled": all("secure" in flags for flags in cookie_flags),
                "httponly_cookie_enabled": all("httponly" in flags for flags in cookie_flags),
                "samesite_cookie_enabled": all("samesite" in flags for flags in cookie_flags),
            },
        )
    else:
        add("COOKIE-001", "Cookie security flags", "Cookies", "NOT_APPLICABLE", "informational",
            "The response did not set a cookie.", "No Set-Cookie header observed.", "Review authenticated routes separately.",
            {
                "secure_cookie_enabled": None,
                "httponly_cookie_enabled": None,
                "samesite_cookie_enabled": None,
            })

    server_header = headers.get("server")
    powered_by = headers.get("x-powered-by")
    exposed = [f"Server: {server_header}" for _ in [0] if server_header]
    exposed.extend([f"X-Powered-By: {powered_by}" for _ in [0] if powered_by])
    add(
        "INFO-001",
        "Server information exposure",
        "Information Exposure",
        "WARNING" if exposed else "PASS",
        "low" if exposed else "informational",
        "Server response headers disclose technology details." if exposed else "No common server technology headers were observed.",
        "; ".join(exposed) if exposed else "Server and X-Powered-By headers are absent.",
        "Remove unnecessary product and version details from response headers.",
    )
    return checks


class ScanOutcome(tuple):
    headers: dict[str, str]

    def __new__(
        cls,
        checks: list[ScanCheck],
        status_code: int,
        final_url: str,
        duration_ms: int,
        headers: dict[str, str] | None = None,
    ):
        inst = super().__new__(cls, (checks, status_code, final_url, duration_ms))
        inst.headers = headers or {}
        return inst


def run_passive_scan(url: str) -> ScanOutcome:
    parsed, addresses = validate_scan_url(url)
    status_code, headers, cookies, duration_ms = _fetch_headers(parsed, addresses)
    final_url = parsed.geturl()
    return ScanOutcome(
        analyze_headers(final_url, status_code, headers, cookies),
        status_code,
        final_url,
        duration_ms,
        headers=headers,
    )
