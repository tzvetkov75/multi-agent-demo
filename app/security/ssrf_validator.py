"""Server-Side Request Forgery (SSRF) Defense & External URL Validator.

Implements strict AppSec controls for any user-supplied architecture specification URL:
- Enforces HTTPS-only scheme (rejects http://, file://, ftp://, gopher://, data:).
- Enforces strict hostname allowlist.
- Rejects raw IP literals and resolved IP addresses in loopback, RFC 1918 private ranges,
  link-local / cloud metadata endpoints (169.254.169.254), multicast, and reserved ranges.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

DEFAULT_ALLOWED_DOMAINS: frozenset[str] = frozenset(
    {
        "raw.githubusercontent.com",
        "github.com",
        "specs.cloudfortress.example.com",
        "csrc.nist.gov",
        "owasp.org",
    }
)

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)


class SsrfValidationError(ValueError):
    """Raised when a URL violates SSRF network boundary rules."""


def _is_restricted_ip(ip_str: str) -> bool:
    """Return True if an IPv4 or IPv6 address belongs to any private/restricted range."""
    addr = ipaddress.ip_address(ip_str)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or str(addr) == "169.254.169.254"
    )


def validate_external_https_url(
    url: str,
    *,
    allowed_domains: frozenset[str] = DEFAULT_ALLOWED_DOMAINS,
    resolve_dns: bool = False,
) -> str:
    """Validate an external reference URL against strict SSRF protections.

    Args:
        url: Untrusted URL supplied by a user or agent tool parameter.
        allowed_domains: Explicit allowlist of permitted HTTPS hostnames.
        resolve_dns: When True, resolves DNS and verifies every returned IP is public.

    Returns:
        The normalized safe HTTPS URL.

    Raises:
        SsrfValidationError: If the URL fails scheme, hostname, IP, or allowlist checks.
    """
    if not isinstance(url, str) or not url.strip():
        raise SsrfValidationError("URL must be a non-empty string.")

    cleaned = url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() != "https":
        raise SsrfValidationError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only 'https' URLs are permitted."
        )

    if parsed.username or parsed.password:
        raise SsrfValidationError("Embedded credentials in URLs are strictly prohibited.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SsrfValidationError("URL must include a valid hostname.")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".internal") or hostname.endswith(".local"):
        raise SsrfValidationError(f"Access to internal or metadata host '{hostname}' is blocked.")

    # Reject any direct IP literal (loopback, RFC 1918, metadata, IPv6 ::1, etc.)
    try:
        ipaddress.ip_address(hostname)
        raise SsrfValidationError(
            f"Direct IP address URLs ('{hostname}') are prohibited by SSRF policy."
        )
    except ValueError:
        pass

    if hostname not in allowed_domains:
        raise SsrfValidationError(
            f"Hostname '{hostname}' is not in the approved reference domain allowlist: "
            f"{sorted(allowed_domains)}."
        )

    if resolve_dns:
        try:
            addr_infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SsrfValidationError(f"DNS resolution failed for '{hostname}'.") from exc
        for info in addr_infos:
            resolved_ip = str(info[4][0])
            if _is_restricted_ip(resolved_ip):
                raise SsrfValidationError(
                    f"Hostname '{hostname}' resolved to restricted IP '{resolved_ip}'."
                )

    return cleaned
