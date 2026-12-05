"""prolog_bridge.py - connects the Python analysers to the Prolog rules.

    parse_email() -> analysers -> indicator NAMES -> rules.pl -> score / risk / reasons

rules.pl owns the weights, the risk levels and the reasons. This module only
sends indicator names, then checks that the weights reported by the analysers
match the ones in rules.pl (a mismatch becomes a warning, never a silent error).

Two engines run the same rules:
  PrologEngine - real SWI-Prolog through pyswip (SWI-Prolog must be installed).
  PythonEngine - fallback that reads the facts of rules.pl and applies the same
                 rules, so the project also works without SWI-Prolog.

Usage:
    from prolog_bridge import assess
    result = assess(parse_email("sample1.eml"))
    result["risk"], result["score"], result["reasons"]
"""
import re
from pathlib import Path

try:
    from pyswip import Prolog
except Exception:  # pyswip or SWI-Prolog is missing
    Prolog = None

from attachment_content_analysis import analyze_attachments_and_content
from sender_analysis import analyze_sender_indicators
from url_analysis import analyze_urls_indicators

RULES_FILE = Path(__file__).with_name("rules.pl")

# Each analyser returns a list of (indicator_name, weight).
ANALYSERS = (
    ("sender", analyze_sender_indicators),
    ("url", analyze_urls_indicators),
    ("attachment/content", analyze_attachments_and_content),
)

# A Prolog atom that is safe to put inside a query (lowercase start, no quotes).
_VALID_NAME = re.compile(r"[a-z][a-z0-9_]*")


# ---------------------------------------------------------------
# Reading rules.pl (used by PythonEngine)
# ---------------------------------------------------------------
def load_rules(rules_file=RULES_FILE):
    """Read the facts of rules.pl: weights, aliases, reasons and risk levels."""
    text = Path(rules_file).read_text(encoding="utf-8")
    text = re.sub(r"%[^\n]*", "", text)  # remove comments

    weights = {n: int(w) for n, w in re.findall(
        r"indicator_weight\(\s*(\w+)\s*,\s*(\d+)\s*\)\s*\.", text)}
    aliases = dict(re.findall(
        r"indicator_alias\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*\.", text))
    reasons = dict(re.findall(
        r"indicator_reason\(\s*(\w+)\s*,\s*'([^']*)'\s*\)\s*\.", text))
    levels = [(name, int(low), int(high)) for name, low, high in re.findall(
        r"risk_threshold\(\s*(\w+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)\s*\.", text)]

    if not weights or not levels:
        raise ValueError(f"{rules_file}: no indicator_weight or risk_threshold facts found")
    return {"weights": weights, "aliases": aliases, "reasons": reasons, "levels": levels}


# ---------------------------------------------------------------
# Engines
# ---------------------------------------------------------------
def _text(value):
    """pyswip can return str, bytes or Atom objects; always give a str."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


class PrologEngine:
    """Runs rules.pl in SWI-Prolog through pyswip."""

    name = "prolog"
    note = ""

    def __init__(self, rules_file=RULES_FILE):
        if Prolog is None:
            raise RuntimeError("pyswip or SWI-Prolog was not found")
        self._prolog = Prolog()
        self._prolog.consult(Path(rules_file).as_posix())

    def analyze(self, names):
        """names must already be safe atoms (see _clean_names)."""
        query = f"analyze_email_full([{','.join(names)}], Score, Risk, Details, Unknown)"
        rows = list(self._prolog.query(query, maxresult=1))
        if not rows:
            raise RuntimeError("rules.pl returned no result")
        row = rows[0]
        return {
            "score": int(row["Score"]),
            "risk": _text(row["Risk"]),
            "details": [(_text(n), int(w), _text(r)) for n, w, r in row["Details"]],
            "unknown": [_text(u) for u in row["Unknown"]],
        }


class PythonEngine:
    """Applies the facts of rules.pl without SWI-Prolog (same results)."""

    name = "python"
    note = ""

    def __init__(self, rules_file=RULES_FILE):
        self.rules = load_rules(rules_file)

    def analyze(self, names):
        rules = self.rules
        unique = sorted({rules["aliases"].get(n, n) for n in names})
        score = sum(rules["weights"].get(n, 0) for n in unique)
        risk = next((level for level, low, high in rules["levels"]
                     if low <= score <= high), None)
        if risk is None:
            raise ValueError(f"no risk level for score {score}")
        details = [(n, rules["weights"][n], rules["reasons"][n]) for n in unique
                   if n in rules["weights"] and n in rules["reasons"]]
        unknown = [n for n in unique if n not in rules["weights"]]
        return {"score": score, "risk": risk, "details": details, "unknown": unknown}


def make_engine(prefer="auto", rules_file=RULES_FILE):
    """prefer: 'auto' (Prolog if possible), 'prolog' (or fail) or 'python'."""
    if prefer not in ("auto", "prolog", "python"):
        raise ValueError(f"unknown engine: {prefer!r}")
    if prefer in ("auto", "prolog"):
        try:
            return PrologEngine(rules_file)
        except Exception as exc:
            if prefer == "prolog":
                raise
            engine = PythonEngine(rules_file)
            engine.note = f"{exc}; using the Python fallback engine"
            return engine
    return PythonEngine(rules_file)


_default_engine = None


def get_default_engine():
    """Create the engine once (consulting rules.pl every time would be slow)."""
    global _default_engine
    if _default_engine is None:
        _default_engine = make_engine()
    return _default_engine


# ---------------------------------------------------------------
# Public functions
# ---------------------------------------------------------------
def _clean_names(names):
    """Keep only safe atoms. Anything else could break (or inject into) the query."""
    valid, rejected = [], []
    for name in names:
        if isinstance(name, str) and _VALID_NAME.fullmatch(name):
            valid.append(name)
        else:
            rejected.append(name)
    return valid, rejected


def collect_indicators(data):
    """Run every analyser. Returns ([(name, weight)], [warnings]).

    One analyser failing never stops the others; the failure becomes a warning.
    """
    found, warnings = [], []
    for label, analyse in ANALYSERS:
        try:
            found.extend(analyse(data))
        except Exception as exc:
            warnings.append(f"{label} analysis failed: {exc}")
    return found, warnings


def assess_indicators(names, engine=None):
    """Score a list of indicator names with rules.pl."""
    engine = engine or get_default_engine()
    valid, rejected = _clean_names(names)
    out = engine.analyze(valid)

    warnings = []
    if rejected:
        warnings.append(f"ignored invalid indicator names: {rejected!r}")
    if out["unknown"]:
        warnings.append("indicators not in rules.pl (counted as 0): "
                        + ", ".join(out["unknown"]))

    return {
        "score": out["score"],
        "risk": out["risk"].upper(),  # LOW / MEDIUM / HIGH, as in the README
        "engine": engine.name,
        "indicators": [{"name": n, "weight": w, "reason": r} for n, w, r in out["details"]],
        "reasons": [r for _, _, r in out["details"]],
        "unknown_indicators": out["unknown"],
        "warnings": warnings,
    }


def _is_empty_email(data):
    """True when the parser got nothing at all (missing file, not an email)."""
    if not isinstance(data, dict):
        return True
    parts = ("from_address", "subject", "body_text", "body_html", "urls", "attachments")
    return not any(data.get(part) for part in parts)


def assess(data, engine=None):
    """Full pipeline: parsed email dict -> analysers -> rules.pl -> result.

    If the parser could not read the email, the risk is "UNKNOWN" (score 0):
    an empty email would otherwise look like "no sender", which is not a verdict.
    """
    engine = engine or get_default_engine()

    if _is_empty_email(data):
        errors = data.get("errors") if isinstance(data, dict) else None
        return {
            "score": 0,
            "risk": "UNKNOWN",
            "engine": engine.name,
            "indicators": [],
            "reasons": [],
            "unknown_indicators": [],
            "warnings": ["email could not be analysed: " + ("; ".join(errors) if errors else "it is empty")],
        }

    found, warnings = collect_indicators(data)
    result = assess_indicators([name for name, _ in found], engine)

    # The analysers also report a weight; rules.pl decides, so a difference is a warning.
    rule_weights = {i["name"]: i["weight"] for i in result["indicators"]}
    for name, weight in found:
        if name in rule_weights and rule_weights[name] != weight:
            warnings.append(f"weight of {name} differs: analyser={weight}, rules.pl={rule_weights[name]}")

    if engine.note:
        warnings.append(engine.note)
    result["warnings"] = warnings + result["warnings"]
    return result


if __name__ == "__main__":
    import sys
    from email_parser import parse_email

    for path in sys.argv[1:]:
        outcome = assess(parse_email(path))
        print(f"{path}: {outcome['risk']} (score {outcome['score']}, engine {outcome['engine']})")
        for reason in outcome["reasons"]:
            print("  -", reason)
        for warning in outcome["warnings"]:
            print("  !", warning)
