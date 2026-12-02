
from sender_analysis import analyze_sender


test_cases = [
    {
        "name": "Missing Sender",
        "data": {
            "from_address": None,
            "reply_to": None,
            "return_path": None,
            "auth": {}
        }
    },
    {
        "name": "Normal Sender",
        "data": {
            "from_address": "user@gmail.com",
            "reply_to": "user@gmail.com",
            "return_path": "user@gmail.com",
            "auth": {
                "spf": "pass",
                "dkim": "pass",
                "dmarc": "pass"
            }
        }
    },
    {
        "name": "Different Return Path",
        "data": {
            "from_address": "support@example.com",
            "reply_to": "support@example.com",
            "return_path": "attacker@gmail.com",
            "auth": {}
        }
    }
]

for test in test_cases:
    print("\nTesting:", test["name"])

    result = analyze_sender(test["data"])

    print("Domain:", result["domain"])
    print("Valid:", result["valid_format"])
    print("Findings:", result["findings"])
