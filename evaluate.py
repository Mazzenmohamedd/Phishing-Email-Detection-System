"""evaluate.py - runs a classifier on dataset/ and prints the accuracy."""
import os
from email_parser import parse_email

DATASET_DIR = "dataset"


def dummy_classifier(parsed):
    """Temporary classifier until the Prolog part is ready.

    Returns "phishing" or "legit". Replace it later with the real one.
    """
    score = 0
    auth = parsed["auth"]
    if "fail" in (auth["spf"], auth["dkim"], auth["dmarc"]):
        score += 2
    if parsed["attachments"]:
        score += 2
    if parsed["urls"]:
        score += 1
    return "phishing" if score >= 2 else "legit"


def evaluate(classify):
    """Run `classify` on every .eml in dataset/ and print the results."""
    total = 0
    correct = 0
    wrong = []

    for label in ("legit", "phishing"):
        folder = os.path.join(DATASET_DIR, label)
        if not os.path.isdir(folder):
            print(f"folder not found: {folder}")
            continue

        for name in sorted(os.listdir(folder)):
            if not name.lower().endswith(".eml"):
                continue
            parsed = parse_email(os.path.join(folder, name))
            if parsed["errors"]:
                print(f"skipped {label}/{name}: {parsed['errors']}")
                continue

            predicted = classify(parsed)
            total += 1
            if predicted == label:
                correct += 1
            else:
                wrong.append((label, name, predicted))

    print()
    if total == 0:
        print("No emails found. Check the dataset/ folder.")
        return
    print(f"Total emails : {total}")
    print(f"Correct      : {correct}")
    print(f"Accuracy     : {correct / total * 100:.1f}%")

    if wrong:
        print("\nWrong predictions:")
        for label, name, predicted in wrong:
            print(f"  {label}/{name}  ->  predicted {predicted}")


if __name__ == "__main__":
    evaluate(dummy_classifier)