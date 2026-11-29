"""Unit and integration tests for url_analysis.py."""

from pathlib import Path
import unittest

from url_analysis import (
    INDICATOR_URL_USES_IP,
    WEIGHT_URL_USES_IP,
    analyze_urls,
)

try:
    from email_parser import parse_email
except ModuleNotFoundError as exc:
    parse_email = None
    _EMAIL_PARSER_IMPORT_ERROR = str(exc)
else:
    _EMAIL_PARSER_IMPORT_ERROR = ""

REPO_ROOT = Path(__file__).resolve().parent


class TestUrlAnalysisUnit(unittest.TestCase):
    """Unit tests for analyze_urls() using offline mock parser outputs."""

    def test_ipv4_detection(self):
        result = analyze_urls({"urls": ["http://192.168.1.5/login"]})
        self.assertTrue(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], ["http://192.168.1.5/login"])
        self.assertEqual(result["total_urls"], 1)

    def test_ipv4_with_port(self):
        result = analyze_urls({"urls": ["http://192.168.1.5:8080/admin"]})
        self.assertTrue(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], ["http://192.168.1.5:8080/admin"])

    def test_ipv6_detection(self):
        result = analyze_urls({"urls": ["http://[::1]/login"]})
        self.assertTrue(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], ["http://[::1]/login"])

    def test_ipv6_with_port(self):
        result = analyze_urls({"urls": ["https://[2001:db8::1]:8443/path"]})
        self.assertTrue(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], ["https://[2001:db8::1]:8443/path"])

    def test_url_with_userinfo_and_ip(self):
        url = "http://paypal.com@192.168.1.5/login"
        result = analyze_urls({"urls": [url]})
        self.assertTrue(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], [url])

    def test_normal_domain_names_not_flagged(self):
        urls = [
            "https://paypal.com",
            "https://paypa1-secure.com",
            "http://bit.ly/abc123",
            "https://evil-site.com/login",
        ]
        result = analyze_urls({"urls": urls})
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], [])
        self.assertEqual(result["total_urls"], 4)
        self.assertEqual(result["findings"], [])

    def test_domain_names_containing_numbers_not_flagged(self):
        result = analyze_urls({"urls": ["https://123example.com"]})
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], [])

    def test_ip_in_url_path_not_flagged(self):
        result = analyze_urls({"urls": ["https://example.com/192.168.1.5/login"]})
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], [])

    def test_ip_in_query_parameter_not_flagged(self):
        result = analyze_urls({"urls": ["https://example.com/check?ip=192.168.1.5"]})
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], [])

    def test_multiple_urls_with_one_matching_ip(self):
        urls = [
            "https://paypal.com/help",
            "  http://192.168.1.5/login  ",
            "http://bit.ly/abc123",
        ]
        result = analyze_urls({"urls": urls})
        self.assertTrue(result["url_uses_ip"])
        self.assertEqual(result["total_urls"], 3)
        self.assertEqual(result["ip_urls"], ["http://192.168.1.5/login"])

    def test_multiple_matching_ip_urls(self):
        urls = [
            "http://192.168.1.5/login",
            "https://[2001:db8::1]:8443/path",
        ]
        result = analyze_urls({"urls": urls})
        self.assertTrue(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], urls)
        self.assertEqual(result["total_urls"], 2)

    def test_empty_url_list(self):
        result = analyze_urls({"urls": []})
        self.assertEqual(result["urls_checked"], [])
        self.assertEqual(result["total_urls"], 0)
        self.assertEqual(result["ip_urls"], [])
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["findings"], [])

    def test_missing_urls_key(self):
        result = analyze_urls({"subject": "Hello"})
        self.assertEqual(result["urls_checked"], [])
        self.assertEqual(result["total_urls"], 0)
        self.assertFalse(result["url_uses_ip"])

    def test_none_input(self):
        result = analyze_urls(None)
        self.assertEqual(result["urls_checked"], [])
        self.assertEqual(result["total_urls"], 0)
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(len(result["indicators"]), 1)
        self.assertFalse(result["indicators"][0]["detected"])

    def test_none_and_non_string_url_entries_ignored(self):
        result = analyze_urls(
            {"urls": [None, 123, "", "   ", {"u": "x"}, "http://10.0.0.1/a"]}
        )
        self.assertEqual(result["urls_checked"], ["http://10.0.0.1/a"])
        self.assertEqual(result["total_urls"], 1)
        self.assertTrue(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], ["http://10.0.0.1/a"])

    def test_malformed_urls_do_not_crash(self):
        malformed = [
            "not-a-url",
            "://broken",
            "http://[::1/unclosed",
            "http://example.com:notaport/path",
        ]
        result = analyze_urls({"urls": malformed})
        self.assertEqual(result["urls_checked"], malformed)
        self.assertEqual(result["total_urls"], len(malformed))
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["ip_urls"], [])

    def test_correct_indicator_name(self):
        result = analyze_urls({"urls": []})
        self.assertEqual(len(result["indicators"]), 1)
        self.assertEqual(result["indicators"][0]["name"], INDICATOR_URL_USES_IP)
        self.assertEqual(result["indicators"][0]["name"], "url_uses_ip")

    def test_correct_weight_of_3(self):
        result_false = analyze_urls({"urls": ["https://paypal.com"]})
        result_true = analyze_urls({"urls": ["http://192.168.1.5/login"]})
        self.assertEqual(result_false["indicators"][0]["weight"], WEIGHT_URL_USES_IP)
        self.assertEqual(result_false["indicators"][0]["weight"], 3)
        self.assertEqual(result_true["indicators"][0]["weight"], 3)
        self.assertEqual(result_true["findings"][0]["weight"], 3)

    def test_weight_counted_only_once_per_email(self):
        urls = [
            "http://192.168.1.5/login",
            "http://10.0.0.1:8080/verify",
            "http://[::1]/reset",
        ]
        result = analyze_urls({"urls": urls})
        self.assertEqual(len(result["indicators"]), 1)
        self.assertEqual(len(result["findings"]), 1)
        total_weight = sum(f["weight"] for f in result["findings"])
        self.assertEqual(total_weight, 3)

    def test_correct_findings_structure(self):
        result = analyze_urls({"urls": ["http://192.168.1.5/login"]})
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(
            set(finding.keys()),
            {"code", "indicator", "weight", "severity", "message"},
        )
        self.assertEqual(finding["code"], "URL_USES_IP")
        self.assertEqual(finding["indicator"], "url_uses_ip")
        self.assertEqual(finding["weight"], 3)
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertIsInstance(finding["message"], str)
        self.assertIn("192.168.1.5", finding["message"])


@unittest.skipIf(
    parse_email is None,
    f"Integration tests require email_parser dependencies: {_EMAIL_PARSER_IMPORT_ERROR}",
)
class TestUrlAnalysisIntegration(unittest.TestCase):
    """Integration tests chaining email_parser.parse_email() with analyze_urls()."""

    def test_sample1_detects_ip_url(self):
        data = parse_email(str(REPO_ROOT / "sample1.eml"))
        result = analyze_urls(data)
        self.assertTrue(result["url_uses_ip"])
        self.assertIn("http://192.168.1.5/login", result["ip_urls"])
        self.assertEqual(result["indicators"][0]["weight"], 3)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["weight"], 3)

    def test_sample2_no_ip_url(self):
        data = parse_email(str(REPO_ROOT / "sample2.eml"))
        result = analyze_urls(data)
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["findings"], [])

    def test_sample3_no_ip_url(self):
        data = parse_email(str(REPO_ROOT / "sample3.eml"))
        result = analyze_urls(data)
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["findings"], [])

    def test_sample4_no_ip_url(self):
        data = parse_email(str(REPO_ROOT / "sample4.eml"))
        result = analyze_urls(data)
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["findings"], [])

    def test_sample5_no_ip_url(self):
        data = parse_email(str(REPO_ROOT / "sample5.eml"))
        result = analyze_urls(data)
        self.assertFalse(result["url_uses_ip"])
        self.assertEqual(result["findings"], [])

    def test_sample2_extracted_url_count(self):
        data = parse_email(str(REPO_ROOT / "sample2.eml"))
        result = analyze_urls(data)
        self.assertEqual(len(data["urls"]), 1)
        self.assertEqual(result["total_urls"], 1)

    def test_sample5_extracted_url_count(self):
        data = parse_email(str(REPO_ROOT / "sample5.eml"))
        result = analyze_urls(data)
        self.assertEqual(len(data["urls"]), 2)
        self.assertEqual(result["total_urls"], 2)

    def test_nonexistent_eml_handled_gracefully(self):
        data = parse_email(str(REPO_ROOT / "nonexistent_sample.eml"))
        self.assertTrue(data["errors"])
        result = analyze_urls(data)
        self.assertEqual(result["total_urls"], 0)
        self.assertEqual(result["ip_urls"], [])
        self.assertFalse(result["url_uses_ip"])
        self.assertFalse(result["indicators"][0]["detected"])
        self.assertEqual(result["findings"], [])


if __name__ == "__main__":
    unittest.main()
