"""Tests for rules.pl and prolog_bridge.py.

Run:  python -m unittest test_prolog -v

The engine tests run on the Python fallback always, and on real SWI-Prolog too
when pyswip + SWI-Prolog are installed (otherwise those tests are skipped).
"""
import itertools
import unittest
from pathlib import Path

from email_parser import parse_email
from prolog_bridge import (
    PrologEngine,
    PythonEngine,
    assess,
    assess_indicators,
    collect_indicators,
    load_rules,
)

HERE = Path(__file__).resolve().parent
RULES = load_rules()
KNOWN = sorted(RULES["weights"])


def _prolog_or_none():
    try:
        return PrologEngine()
    except Exception:
        return None


PROLOG = _prolog_or_none()


class TestRulesFile(unittest.TestCase):
    def test_every_indicator_has_a_reason(self):
        self.assertEqual(set(RULES["weights"]), set(RULES["reasons"]))

    def test_aliases_point_to_known_indicators(self):
        for old, current in RULES["aliases"].items():
            self.assertIn(current, RULES["weights"], old)

    def test_every_possible_score_has_exactly_one_level(self):
        for score in range(sum(RULES["weights"].values()) + 1):
            matching = [name for name, low, high in RULES["levels"] if low <= score <= high]
            self.assertEqual(len(matching), 1, score)


class TestAnalysersMatchRules(unittest.TestCase):
    """The bug this catches: an analyser name that rules.pl does not know."""

    def test_names_and_weights_match(self):
        data = {
            "from_address": "support@paypa1.com",
            "auth": {"spf": "fail"},
            "urls": ["http://192.168.1.5/login"],
            "subject": "Urgent: verify now",
            "attachments": [{"filename": "invoice.pdf.exe", "data": b"x"}],
        }
        found, warnings = collect_indicators(data)
        self.assertEqual(warnings, [])
        self.assertEqual({name for name, _ in found}, set(RULES["weights"]))
        for name, weight in found:
            self.assertEqual(weight, RULES["weights"][name], name)

    def test_assess_reports_no_warning_for_a_clean_pipeline(self):
        data = {"from_address": "support@paypa1.com", "auth": {"spf": "fail"}}
        result = assess(data, PythonEngine())
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["score"], 4)


class EngineContract:
    """Behaviour every engine must have (not collected by itself)."""

    engine = None

    def score(self, names):
        return assess_indicators(names, self.engine)

    def test_no_indicators_is_low(self):
        result = self.score([])
        self.assertEqual((result["score"], result["risk"]), (0, "LOW"))
        self.assertEqual(result["reasons"], [])

    def test_risk_boundaries(self):
        cases = [
            (["contains_urgency"], 1, "LOW"),
            (["suspicious_sender"], 2, "LOW"),
            (["url_uses_ip"], 3, "MEDIUM"),
            (["suspicious_sender", "auth_failures", "contains_urgency"], 5, "MEDIUM"),
            (["url_uses_ip", "dangerous_attachment"], 6, "HIGH"),
            (KNOWN, 11, "HIGH"),
        ]
        for names, score, risk in cases:
            with self.subTest(names=names):
                result = self.score(names)
                self.assertEqual((result["score"], result["risk"]), (score, risk))

    def test_duplicates_are_counted_once(self):
        self.assertEqual(self.score(["url_uses_ip", "url_uses_ip"])["score"], 3)

    def test_old_name_is_accepted(self):
        result = self.score(["auth_failure"])
        self.assertEqual(result["score"], 2)
        self.assertEqual([i["name"] for i in result["indicators"]], ["auth_failures"])

    def test_old_and_new_name_count_once(self):
        self.assertEqual(self.score(["auth_failure", "auth_failures"])["score"], 2)

    def test_unknown_indicator_is_reported_not_counted(self):
        result = self.score(["url_uses_ip", "mystery_flag"])
        self.assertEqual(result["score"], 3)
        self.assertEqual(result["unknown_indicators"], ["mystery_flag"])
        self.assertTrue(any("mystery_flag" in w for w in result["warnings"]))

    def test_invalid_names_never_reach_the_query(self):
        result = self.score(["url_uses_ip", "x'; halt; '", None, "Auth", "has space", ""])
        self.assertEqual((result["score"], result["risk"]), (3, "MEDIUM"))
        self.assertTrue(any("ignored invalid" in w for w in result["warnings"]))

    def test_details_have_weight_and_reason(self):
        result = self.score(["url_uses_ip", "contains_urgency"])
        by_name = {i["name"]: i for i in result["indicators"]}
        self.assertEqual(by_name["url_uses_ip"]["weight"], 3)
        self.assertEqual(by_name["url_uses_ip"]["reason"], "The URL uses an IP address")
        self.assertEqual(len(result["reasons"]), 2)


class TestPythonEngine(EngineContract, unittest.TestCase):
    def setUp(self):
        self.engine = PythonEngine()


@unittest.skipIf(PROLOG is None, "pyswip / SWI-Prolog is not available")
class TestPrologEngine(EngineContract, unittest.TestCase):
    def setUp(self):
        self.engine = PROLOG


@unittest.skipIf(PROLOG is None, "pyswip / SWI-Prolog is not available")
class TestEnginesAgree(unittest.TestCase):
    def test_every_combination_gives_the_same_answer(self):
        python = PythonEngine()
        names = KNOWN + ["auth_failure", "mystery_flag"]
        for size in range(len(names) + 1):
            for combo in itertools.combinations(names, size):
                with self.subTest(combo=combo):
                    self.assertEqual(python.analyze(list(combo)), PROLOG.analyze(list(combo)))


class TestSampleEmails(unittest.TestCase):
    """Snapshot of the five sample emails. Update it if an analyser is improved."""

    EXPECTED = {
        "sample1.eml": (6, "HIGH"),
        "sample2.eml": (0, "LOW"),
        "sample3.eml": (3, "MEDIUM"),
        "sample4.eml": (5, "MEDIUM"),
        "sample5.eml": (3, "MEDIUM"),
    }

    def test_samples(self):
        engine = PROLOG or PythonEngine()
        for filename, expected in self.EXPECTED.items():
            path = HERE / filename
            if not path.exists():
                continue
            with self.subTest(filename):
                result = assess(parse_email(str(path)), engine)
                self.assertEqual((result["score"], result["risk"]), expected)
                self.assertEqual(result["warnings"], [])

    def test_missing_file_does_not_crash(self):
        result = assess(parse_email(str(HERE / "does_not_exist.eml")), PythonEngine())
        self.assertEqual((result["score"], result["risk"]), (0, "UNKNOWN"))
        self.assertTrue(any("could not read file" in w for w in result["warnings"]))

    def test_none_does_not_crash(self):
        self.assertEqual(assess(None, PythonEngine())["risk"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
