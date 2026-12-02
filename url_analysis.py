"""url_analysis.py - Offline URL analysis for phishing indicator detection.

This module consumes already-extracted URLs from Person 1's email_parser
output (data["urls"]) and evaluates the agreed URL indicator:
- url_uses_ip (weight: 3): Detects URLs whose hostname is an IP address.

Security note:
All inspection is strictly offline using URL parsing and IP validation.
This module never makes HTTP requests, resolves DNS, or fetches URL content.
"""

from collections.abc import Iterable, Mapping
import ipaddress
from typing import Any
from urllib.parse import urlsplit

INDICATOR_URL_USES_IP = "url_uses_ip"
WEIGHT_URL_USES_IP = 3


def extract_hostname(url: str) -> str | None:
    """Extract and normalize the hostname from a URL string safely.

    Uses urllib.parse.urlsplit() so ports, userinfo (user@host), and
    square brackets around IPv6 literals are stripped automatically.
    Returns None if the URL is malformed or has no hostname.
    """
    try:
        parsed = urlsplit(url)
        # Accessing .hostname can raise ValueError for malformed IPv6 or ports.
        hostname = parsed.hostname
    except ValueError:
        return None

    if not hostname:
        return None

    return hostname


def is_ip_address(hostname: str | None) -> bool:
    """Return True if hostname is a valid standard IPv4 or IPv6 address.

    Uses Python's ipaddress.ip_address() offline; does not perform DNS
    lookups or accept integer/hex/octal obfuscated IP strings.
    """
    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _collect_valid_urls(data: Any) -> list[str]:
    """Safely extract non-empty, trimmed URL strings from parser output."""
    if not isinstance(data, Mapping):
        return []

    raw_urls = data.get("urls")
    if not raw_urls or isinstance(raw_urls, (str, bytes)):
        return []

    if not isinstance(raw_urls, Iterable):
        return []

    urls_checked: list[str] = []
    for item in raw_urls:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if cleaned:
            urls_checked.append(cleaned)

    return urls_checked


def analyze_urls(data: Mapping[str, Any] | None) -> dict[str, Any]:
    """Analyze extracted email URLs for the url_uses_ip phishing indicator.

    Args:
        data: Dictionary returned by email_parser.parse_email(), expected to
            contain a "urls" list of extracted URL strings.

    Returns:
        Structured dictionary with checked URLs, detected IP-based URLs,
        indicator status (always included with weight 3), and findings.
    """
    urls_checked = _collect_valid_urls(data)

    # Check only the parsed hostname so IP strings in paths or query params
    # (e.g., https://example.com/check?ip=192.168.1.5) do not trigger false positives.
    ip_urls = [
        url for url in urls_checked if is_ip_address(extract_hostname(url))
    ]
    detected = len(ip_urls) > 0

    indicators = [
        {
            "name": INDICATOR_URL_USES_IP,
            "detected": detected,
            "weight": WEIGHT_URL_USES_IP,
            "matched_urls": list(ip_urls),
        }
    ]

    findings: list[dict[str, Any]] = []
    if detected:
        # Emit one finding per email so the indicator weight (3) is counted once.
        findings.append(
            {
                "code": "URL_USES_IP",
                "indicator": INDICATOR_URL_USES_IP,
                "weight": WEIGHT_URL_USES_IP,
                "severity": "MEDIUM",
                "message": (
                    "URL uses an IP address instead of a domain name: "
                    + ", ".join(ip_urls)
                ),
            }
        )

    return {
        "urls_checked": urls_checked,
        "total_urls": len(urls_checked),
        "ip_urls": ip_urls,
        "url_uses_ip": detected,
        "indicators": indicators,
        "findings": findings,
    }


def analyze_urls_indicators(data):
    """Return [(name, weight)] for the detected URL indicators."""
    result = analyze_urls(data)
    return [(i["name"], i["weight"]) for i in result["indicators"] if i["detected"]]