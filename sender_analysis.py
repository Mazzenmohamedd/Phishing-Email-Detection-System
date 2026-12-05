
"""Analyze sender identity and email authentication."""

import re
from email.utils import parseaddr
from difflib import SequenceMatcher


KNOWN_BRANDS = [
    "paypal", "microsoft", "google", "amazon",
    "apple", "facebook", "netflix", "instagram",
    "linkedin"
]


def extract_domain(address):
    """Extract the domain from an email address."""
    if not address:
        return None

    _, address = parseaddr(address)

    if not re.fullmatch(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        address
    ):
        return None

    return address.rsplit("@", 1)[1].lower()


def check_sender_format(address):
    """Check basic sender email format."""
    return extract_domain(address) is not None


def check_domain_spoofing(domain):
    """Check if domain resembles a known brand."""
    if not domain:
        return {
            "status": "UNKNOWN",
            "matched_brand": None,
            "suspicious": False
        }

    label = domain.split(".")[-2]

   
    normalized = label.translate(str.maketrans("0135", "ol es".replace(" ", "")))

    for brand in KNOWN_BRANDS:
        similarity = SequenceMatcher(
            None, normalized, brand
        ).ratio()

        if normalized == brand and label != brand:
            return {
                "status": "LOOKALIKE",
                "matched_brand": brand,
                "suspicious": True
            }

        if 0.85 <= similarity < 1:
            return {
                "status": "LOOKALIKE",
                "matched_brand": brand,
                "suspicious": True
            }

    return {
        "status": "NO_MATCH",
        "matched_brand": None,
        "suspicious": False
    }


def compare_domains(address1, address2):
    """Compare domains of two email addresses."""
    if not address2:
        return {
            "status": "NOT_PROVIDED",
            "suspicious": False
        }

    domain1 = extract_domain(address1)
    domain2 = extract_domain(address2)

    if not domain1 or not domain2:
        return {
            "status": "INVALID_ADDRESS",
            "suspicious": True
        }

    mismatch = domain1 != domain2

    return {
        "status": "MISMATCH" if mismatch else "MATCH",
        "suspicious": mismatch
    }


def analyze_authentication(auth):
    """Check SPF, DKIM and DMARC results."""
    results = {}

    for protocol in ("spf", "dkim", "dmarc"):
        value = auth.get(protocol)

        if value is None:
            results[protocol] = "UNKNOWN"
        else:
            value = str(value).strip().lower()

            allowed = [
                "pass", "fail", "softfail",
                "neutral", "none", "temperror",
                "permerror"
            ]

            results[protocol] = (
                value.upper() if value in allowed else "UNKNOWN"
            )

    return results


def analyze_sender(data):
    """Generate sender analysis and suspicious findings."""

    sender = data.get("from_address")
    domain = extract_domain(sender)

    reply = compare_domains(sender, data.get("reply_to"))
    return_path = compare_domains(sender, data.get("return_path"))

    domain_result = check_domain_spoofing(domain)
    authentication = analyze_authentication(data.get("auth") or {})
    suspicious_sender = (not check_sender_format(sender) or
                        domain_result["suspicious"] or
                        reply["suspicious"])
    auth_failures = any(
        status == "FAIL" for status in authentication.values())
    indicators={"suspicious_sender": suspicious_sender, "auth_failure": auth_failures}
    weights={"suspicious_sender": 2, "auth_failure": 2}
    indicator_score={name: weights[name] if detected else 0 for name, detected in indicators.items()}
                       
    findings = []

    if not check_sender_format(sender):
        findings.append({
            "code": "INVALID_SENDER_FORMAT",
            "severity": "HIGH",
            "message": "Invalid sender email format."
        })

    if domain_result["suspicious"]:
        findings.append({
            "code": "POSSIBLE_DOMAIN_SPOOFING",
            "severity": "HIGH",
            "message": "Sender domain resembles " +
                       domain_result["matched_brand"]
        })

    if reply["suspicious"]:
        findings.append({
            "code": "REPLY_TO_MISMATCH",
            "severity": "MEDIUM",
            "message": "Reply-To domain differs from sender domain."
        })

    if return_path["suspicious"]:
        findings.append({
            "code": "RETURN_PATH_MISMATCH",
            "severity": "MEDIUM",
            "message": "Return-Path domain differs from sender domain."
        })

    for protocol, status in authentication.items():
        if status == "FAIL":
            findings.append({
                "code": protocol.upper() + "_FAILED",
                "severity": "MEDIUM",
                "message": protocol.upper() + " authentication failed."
            })

        elif status == "SOFTFAIL":
            findings.append({
                "code": protocol.upper() + "_SOFTFAIL",
                "severity": "LOW",
                "message": protocol.upper() + " returned softfail."
            })

    return {
        "sender": sender,
        "domain": domain,
        "valid_format": check_sender_format(sender),
        "domain_analysis": domain_result,
        "reply_to_analysis": reply,
        "return_path_analysis": return_path,
        "authentication": authentication,
        "findings": findings,
        "indicator_scores": indicator_score,
        "indicators": indicators,
        "weights": weights
    }


def analyze_sender_indicators(data):
    """Return [(name, weight)] for the detected sender indicators."""
    result = analyze_sender(data or {})
    found = []
    if result["indicators"]["suspicious_sender"]:
        found.append(("suspicious_sender", 2))
    if result["indicators"]["auth_failure"]:
        found.append(("auth_failures", 2))
    return found