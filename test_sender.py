
from email_parser import parse_email
from sender_analysis import analyze_sender

for i in range(1, 6):

    filename = f"sample{i}.eml"

    print("\n" + "=" * 55)
    print("Testing:", filename)
    print("=" * 55)

    data = parse_email(filename)
    report = analyze_sender(data)
    print("indicators:", report["indicators"])
    print("indicator_scores:", report["indicator_scores"])
    print("weights:", report["weights"])

    print("Sender:", report["sender"])
    print("Domain:", report["domain"])
    print("Valid Format:", report["valid_format"])

    print("\nDomain Analysis:")
    print(report["domain_analysis"])

    print("\nAuthentication:")
    print(report["authentication"])

    print("\nFindings:")

    if report["findings"]:
        for finding in report["findings"]:
            print(
                f"[{finding['severity']}] "
                f"{finding['code']}: {finding['message']}"
            )
    else:
        print("No suspicious indicators found.")
