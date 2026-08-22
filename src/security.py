"""
Guards against feeding attacker-controlled URLs into our own network stack.

Because we perform DNS/WHOIS/SSL/HTTP lookups on user-submitted URLs, a public
deployment of this app is a classic SSRF vector: someone could submit a URL
that resolves to an internal/private address (localhost, cloud metadata
endpoint, internal service, etc.) and use our server as a proxy to probe
infrastructure it shouldn't be able to reach.

This module provides a single check: `is_url_safe_to_fetch(url)`.
"""

import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}

# Hosts we refuse to resolve/connect to under any circumstance.
BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal"}


def _is_private_or_reserved(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparsable -> treat as unsafe
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        # AWS/GCP/Azure metadata endpoint
        or str(ip) == "169.254.169.254"
    )


def normalize_url(raw_url: str) -> str:
    raw_url = (raw_url or "").strip()
    if not raw_url:
        return raw_url
    if "://" not in raw_url:
        # Default to https, not http: almost all legitimate sites serve over
        # HTTPS today, and defaulting to http here was silently making every
        # scheme-less input (e.g. "vedanshgupta.me" typed without a prefix)
        # look insecure to the model even when the real site uses HTTPS -
        # actively skewing predictions toward "phishing" for no real reason.
        raw_url = "https://" + raw_url
    return raw_url


def is_url_safe_to_fetch(
    raw_url: str, check_dns: bool = False
) -> tuple[bool, str | None]:
    """
    Returns (is_safe, reason_if_unsafe).

    Literal IP addresses embedded directly in the URL (e.g. http://127.0.0.1/x)
    are always checked and blocked if private/reserved - this needs no DNS
    lookup and has no false-positive risk.

    check_dns additionally resolves the hostname and blocks it if it resolves
    to a private/reserved address. This only matters when the app itself is
    going to connect to the submitted URL directly (e.g. INCLUDE_NETWORK_FEATURES
    mode, which fetches DNS/WHOIS/SSL/HTTP data from the target). It is off by
    default because local DNS interception (common with antivirus HTTPS-scanning
    proxies, VPNs, or corporate DNS filtering) can cause a normal public domain
    to appear to resolve to a private address on some machines, which would
    otherwise incorrectly block completely legitimate URLs. When the app only
    forwards the URL to VirusTotal's own servers (the default), we never
    connect to the target ourselves, so this check isn't needed.
    """
    url = normalize_url(raw_url)
    if not url:
        return False, "Empty URL."

    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        return False, f"Unsupported scheme '{parsed.scheme}'."

    hostname = parsed.hostname
    if not hostname:
        return False, "Could not parse a hostname from the URL."

    hostname_lower = hostname.lower()
    if hostname_lower in BLOCKED_HOSTNAMES:
        return False, "This host is not allowed."

    # If the hostname is itself a literal IP, check it directly - no DNS
    # involved, always safe to enforce.
    try:
        ipaddress.ip_address(hostname_lower)
        if _is_private_or_reserved(hostname_lower):
            return False, "URLs pointing at private/internal IP ranges are not allowed."
        return True, None
    except ValueError:
        pass  # not a literal IP - fall through

    if not check_dns:
        return True, None

    # Resolve DNS and check every returned address (defends against DNS
    # rebinding style tricks where the hostname simply resolves to a private IP).
    try:
        infos = socket.getaddrinfo(hostname_lower, None)
    except socket.gaierror:
        # Can't resolve - not inherently unsafe, just won't be reachable.
        return True, None

    resolved_ips = {info[4][0] for info in infos}
    for ip_str in resolved_ips:
        if _is_private_or_reserved(ip_str):
            return (
                False,
                "This URL resolves to a private/internal address and cannot be checked.",
            )

    return True, None
