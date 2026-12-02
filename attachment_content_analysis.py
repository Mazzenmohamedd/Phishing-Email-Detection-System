import re

from bs4 import BeautifulSoup

try:
    import magic
except Exception:
    magic = None  # without python-magic the type-mismatch check is skipped

URGENCY_KEYWORDS = [
    "urgent", "urgently", "immediately", "act now", "action required",
    "verify now", "verify your account", "confirm your account",
    "as soon as possible", "within 24 hours", "final notice", "last warning",
    "account suspended", "will be suspended", "has been suspended",
    "account locked", "unauthorized access", "unusual activity",
    "suspicious activity", "legal action",
]

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "dll", "cpl",
    "vbs", "vbe", "js", "jse", "wsf", "hta", "ps1", "jar", "lnk", "reg",
    "iso", "img", "docm", "xlsm", "pptm",
}

EXECUTABLE_TYPES = {
    "application/x-dosexec", "application/x-msdownload",
    "application/x-executable",
}

# The real types each extension is allowed to have.
EXPECTED_TYPES = {
    "pdf": {"application/pdf"},
    "jpg": {"image/jpeg"},
    "jpeg": {"image/jpeg"},
    "png": {"image/png"},
    "gif": {"image/gif"},
    "txt": {"text/plain"},
    "zip": {"application/zip"},
    "docx": {"application/zip",
             "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    "xlsx": {"application/zip",
             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    "pptx": {"application/zip",
             "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
    "doc": {"application/msword", "application/CDFV2", "application/x-ole-storage"},
    "xls": {"application/vnd.ms-excel", "application/CDFV2", "application/x-ole-storage"},
}


def get_extension(filename):
    """Return the last extension in lowercase, e.g. 'invoice.pdf.exe' -> 'exe'."""
    if not filename:
        return ""
    name = filename.strip().rstrip(".")
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[1].lower()


def get_real_type(data):
    """Return the MIME type detected from the file bytes, or None."""
    if magic is None or not data:
        return None
    try:
        return magic.from_buffer(data[:2048], mime=True)
    except Exception:
        return None


def check_attachment(attachment):
    """Return a list of reasons why an attachment is dangerous (empty if safe)."""
    extension = get_extension(attachment.get("filename"))
    real_type = get_real_type(attachment.get("data"))
    reasons = []

    if extension in DANGEROUS_EXTENSIONS:
        reasons.append(f"dangerous extension .{extension}")

    if real_type in EXECUTABLE_TYPES:
        reasons.append("file is an executable")
    elif real_type and extension in EXPECTED_TYPES:
        if real_type not in EXPECTED_TYPES[extension]:
            reasons.append(f"real type {real_type} does not match .{extension}")

    return reasons


def analyze_attachments(data):
    """Check all attachments. The weight is counted once per email."""
    dangerous = {}
    for attachment in (data or {}).get("attachments") or []:
        reasons = check_attachment(attachment)
        if reasons:
            dangerous[attachment.get("filename")] = reasons

    indicators = [("dangerous_attachment", 3)] if dangerous else []
    return {"dangerous_attachments": dangerous, "indicators": indicators}


def analyze_content(data):
    """Look for urgency or threatening words in the subject and body."""
    data = data or {}
    html_text = BeautifulSoup(data.get("body_html") or "", "html.parser").get_text(" ")
    text = " ".join([data.get("subject") or "", data.get("body_text") or "", html_text])
    text = " ".join(text.lower().split())  # lowercase and collapse spaces/newlines

    matched = [word for word in URGENCY_KEYWORDS
               if re.search(r"\b" + re.escape(word) + r"\b", text)]

    indicators = [("contains_urgency", 1)] if matched else []
    return {"matched_keywords": matched, "indicators": indicators}


def analyze_attachments_and_content(data):
    """Return Person 4's indicators, e.g. [("dangerous_attachment", 3), ("contains_urgency", 1)]."""
    return analyze_attachments(data)["indicators"] + analyze_content(data)["indicators"]
