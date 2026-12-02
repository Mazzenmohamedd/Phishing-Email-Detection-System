import unittest

from attachment_content_analysis import (
    analyze_attachments,
    analyze_attachments_and_content,
    analyze_content,
    get_extension,
    magic,
)
from email_parser import parse_email

PDF_BYTES = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
EXE_BYTES = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 100


def email_with(*attachments):
    return {"attachments": [{"filename": name, "data": data} for name, data in attachments]}


class TestAttachments(unittest.TestCase):
    def test_get_extension(self):
        self.assertEqual(get_extension("invoice.pdf.exe"), "exe")
        self.assertEqual(get_extension("Report.PDF"), "pdf")
        self.assertEqual(get_extension("evil.exe."), "exe")
        self.assertEqual(get_extension("README"), "")
        self.assertEqual(get_extension(None), "")

    def test_no_attachments(self):
        for data in ({}, None, {"attachments": []}, {"attachments": None}):
            self.assertEqual(analyze_attachments(data)["indicators"], [])

    def test_dangerous_extension(self):
        for name in ("setup.exe", "script.js", "macro.docm", "invoice.pdf.exe"):
            result = analyze_attachments(email_with((name, b"hello")))
            self.assertEqual(result["indicators"], [("dangerous_attachment", 3)], name)

    def test_weight_counted_once(self):
        result = analyze_attachments(email_with(("a.exe", b"x"), ("b.bat", b"y")))
        self.assertEqual(result["indicators"], [("dangerous_attachment", 3)])
        self.assertEqual(len(result["dangerous_attachments"]), 2)


@unittest.skipIf(magic is None, "python-magic is not installed")
class TestRealFileType(unittest.TestCase):
    def test_matching_file_is_safe(self):
        result = analyze_attachments(email_with(("doc.pdf", PDF_BYTES), ("notes.txt", b"hi")))
        self.assertEqual(result["indicators"], [])

    def test_executable_disguised_as_pdf(self):
        result = analyze_attachments(email_with(("invoice.pdf", EXE_BYTES)))
        self.assertEqual(result["indicators"], [("dangerous_attachment", 3)])
        self.assertIn("file is an executable", result["dangerous_attachments"]["invoice.pdf"])

    def test_type_mismatch(self):
        result = analyze_attachments(email_with(("photo.jpg", PDF_BYTES)))
        self.assertEqual(result["indicators"], [("dangerous_attachment", 3)])


class TestContent(unittest.TestCase):
    def test_required_phrases(self):
        for text in ("This is urgent", "Reply immediately",
                     "Your account suspended", "Please verify now"):
            self.assertEqual(analyze_content({"body_text": text})["indicators"],
                             [("contains_urgency", 1)], text)

    def test_case_and_spacing(self):
        result = analyze_content({"body_text": "VERIFY\n   NOW"})
        self.assertEqual(result["matched_keywords"], ["verify now"])

    def test_whole_words_only(self):
        self.assertEqual(analyze_content({"body_text": "A resurgent team"})["indicators"], [])

    def test_subject_and_html_are_scanned(self):
        self.assertTrue(analyze_content({"subject": "Verify now"})["matched_keywords"])
        html = "<p>Your account <b>will be suspended</b></p>"
        self.assertTrue(analyze_content({"body_html": html})["matched_keywords"])

    def test_empty_content(self):
        for data in ({}, None, {"subject": None, "body_text": "", "body_html": None}):
            self.assertEqual(analyze_content(data)["indicators"], [])

    def test_weight_counted_once(self):
        result = analyze_content({"body_text": "Urgent! Act now or account suspended."})
        self.assertEqual(result["indicators"], [("contains_urgency", 1)])


class TestSampleEmails(unittest.TestCase):
    def check(self, filename, expected):
        self.assertEqual(analyze_attachments_and_content(parse_email(filename)), expected)

    def test_samples(self):
        self.check("sample1.eml", [("contains_urgency", 1)])
        self.check("sample2.eml", [])
        self.check("sample3.eml", [("dangerous_attachment", 3)])
        self.check("sample4.eml", [("contains_urgency", 1)])
        self.check("sample5.eml", [("contains_urgency", 1)])

    def test_both_indicators(self):
        data = {"subject": "URGENT", "attachments": [{"filename": "run.exe", "data": b"x"}]}
        self.assertEqual(analyze_attachments_and_content(data),
                         [("dangerous_attachment", 3), ("contains_urgency", 1)])

    def test_missing_file(self):
        self.check("does_not_exist.eml", [])


if __name__ == "__main__":
    unittest.main()
