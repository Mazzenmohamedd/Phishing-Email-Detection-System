"""email_parser.py - reads an .eml file and returns a clean dictionary.

This module only EXTRACTS data. It never judges whether an email is phishing,
and it never opens or runs attachments.
"""
import os
import re
import email
from email import policy

from bs4 import BeautifulSoup

URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)


def get_address(msg, header):
    """Return (display_name, address) of a header, or (None, None)."""
    value = msg[header]
    if value is None:
        return None, None
    addrs = getattr(value, "addresses", None)
    if not addrs:
        return None, None
    return addrs[0].display_name or None, addrs[0].addr_spec or None


def get_body(msg, kind):
    """Return the 'plain' or 'html' body as text, or '' if missing."""
    part = msg.get_body(preferencelist=(kind,))
    if part is None:
        return ""
    return part.get_content()


def get_urls(body_text, body_html):
    """Return unique URLs found in the text and hidden in the HTML."""
    urls = []

    for url in URL_PATTERN.findall(body_text):
        urls.append(url.rstrip(".,;:!?)"))

    if body_html:
        soup = BeautifulSoup(body_html, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.lower().startswith(("http://", "https://")):
                urls.append(href)
        for url in URL_PATTERN.findall(soup.get_text(" ")):
            urls.append(url.rstrip(".,;:!?)"))

    seen = set()
    unique = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            unique.append(u)
    return unique


def get_attachments(msg):
    """Return a list of attachments (name, type, size, raw bytes)."""
    attachments = []
    for part in msg.iter_attachments():
        data = part.get_payload(decode=True) or b""
        attachments.append({
            "filename": part.get_filename(),
            "content_type": part.get_content_type(),
            "size": len(data),
            "data": data,
        })
    return attachments


def get_auth(msg):
    """Return SPF / DKIM / DMARC results, or None for each one missing."""
    headers = msg.get_all("Authentication-Results") or []
    text = " ".join(str(h) for h in headers).lower()
    result = {}
    for name in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{name}=(\w+)", text)
        result[name] = match.group(1) if match else None
    return result


def parse_email(path):
    """Read an .eml file and return the agreed dictionary. Never crashes."""
    result = {
        "file": os.path.basename(str(path)),
        "from_name": None,
        "from_address": None,
        "reply_to": None,
        "return_path": None,
        "subject": "",
        "body_text": "",
        "body_html": "",
        "urls": [],
        "attachments": [],
        "auth": {"spf": None, "dkim": None, "dmarc": None},
        "errors": [],
    }

    try:
        with open(path, "rb") as f:
            msg = email.message_from_binary_file(f, policy=policy.default)
    except Exception as e:
        result["errors"].append(f"could not read file: {e}")
        return result

    def attempt(label, func):
        """Run one step; if it fails, record the error and continue."""
        try:
            return func()
        except Exception as e:
            result["errors"].append(f"{label}: {e}")
            return None

    name, address = attempt("from", lambda: get_address(msg, "From")) or (None, None)
    result["from_name"], result["from_address"] = name, address

    reply = attempt("reply_to", lambda: get_address(msg, "Reply-To"))
    result["reply_to"] = reply[1] if reply else None

    ret = attempt("return_path", lambda: get_address(msg, "Return-Path"))
    result["return_path"] = ret[1] if ret else None

    subject = attempt("subject", lambda: str(msg["Subject"] or ""))
    result["subject"] = subject or ""

    result["body_text"] = attempt("body_text", lambda: get_body(msg, "plain")) or ""
    result["body_html"] = attempt("body_html", lambda: get_body(msg, "html")) or ""

    result["urls"] = attempt(
        "urls", lambda: get_urls(result["body_text"], result["body_html"])
    ) or []

    result["attachments"] = attempt("attachments", lambda: get_attachments(msg)) or []

    auth = attempt("auth", lambda: get_auth(msg))
    if auth:
        result["auth"] = auth

    # A real email always has at least a sender or a subject.
    if not result["from_address"] and not result["subject"]:
        result["errors"].append("file does not look like a valid email")

    return result
