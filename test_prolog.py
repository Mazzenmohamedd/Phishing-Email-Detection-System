
from pathlib import Path
from pyswip import Prolog

# Load the Prolog rules from this project folder
rules_file = Path(__file__).with_name("rules.pl")

prolog = Prolog()
prolog.consult(str(rules_file))

# Test the Prolog rules through Python
query = """
analyze_email_with_reasons(
    [url_uses_ip, contains_urgency],
    Score,
    Risk,
    Reasons
)
"""

results = list(prolog.query(query))

if results:
    result = results[0]
    print("Score:", result["Score"])
    print("Risk:", result["Risk"])
    print("Reasons:", result["Reasons"])
else:
    print("No result returned by Prolog.")
