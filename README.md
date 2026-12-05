# 🛡️ Phishing Email Detection System

A lightweight cybersecurity project designed to analyze suspicious emails, identify potential phishing indicators, and classify emails based on their risk level.

## 📌 Project Overview

The **Phishing Email Detection System** is a Python-based tool that examines email messages and extracts important security indicators to help detect phishing attempts.

The system analyzes different email components, evaluates suspicious characteristics, and generates a risk assessment to help users identify potentially malicious emails.

## 🎯 Main Features

- **Email Parsing:** Extract sender, recipient, subject, body, URLs, and attachments.
- **Sender Analysis:** Examine sender addresses and domain information to identify suspicious identities.
- **Email Authentication:** Analyze SPF, DKIM, and DMARC authentication results.
- **Content Analysis:** Identify suspicious words, misleading messages, and phishing-related patterns.
- **URL Analysis:** Inspect links for potentially malicious or suspicious destinations.
- **Risk Assessment:** Assign a risk level based on detected indicators.
- **Graphical User Interface:** Upload email files and display analysis results through a simple interface.

## 🔍 Sender Analysis Module

This module focuses on evaluating the sender's identity and email authenticity.

Key analysis areas:

- Sender email address inspection.
- Sender domain extraction and examination.
- SPF (Sender Policy Framework) verification.
- DKIM (DomainKeys Identified Mail) result analysis.
- DMARC (Domain-based Message Authentication, Reporting and Conformance) result analysis.
- Identification of suspicious sender information.

## 🔗 URL Analysis Module

Implemented in `url_analysis.py` (Person 3), this module inspects URLs already extracted by `email_parser.parse_email()` (`data["urls"]`) to detect IP-based links without performing URL extraction itself.

- **Public Function:** `analyze_urls(data)` — accepts the dictionary returned by `parse_email()`.
- **Implemented Indicator:** `url_uses_ip` (weight: `3`) — detects URLs whose hostname is a standard IPv4 or IPv6 address instead of a domain name.
- **Weighting Rule:** The weight (`3`) is counted at most once per email, even when multiple IP-based URLs are present.
- **Offline Operation:** Performs strictly offline analysis using `urllib.parse` and `ipaddress` — no DNS lookups, network requests, URL visits, or downloads.
- **Output Structure:** Returns a dictionary with:
  - `urls_checked` — valid, trimmed URL strings evaluated.
  - `total_urls` — number of URLs evaluated.
  - `ip_urls` — URLs whose hostnames are valid IP addresses.
  - `url_uses_ip` — `True` if at least one IP-based URL was detected, otherwise `False`.
  - `indicators` — always contains the `url_uses_ip` record (`name`, `detected`, `weight`, `matched_urls`).
  - `findings` — empty when clean, or a single finding (`code`, `indicator`, `weight`, `severity`, `message`) when `url_uses_ip` is detected.
- **Tests (`test_url_analysis.py`):** 20 unit tests and 8 integration tests (28 total). Run with Python 3.13:

```bash
py -3.13 -m unittest test_url_analysis.py -v
```

## ⚙️ System Workflow

1. Upload an email file (`.eml`).
2. Extract email headers and content.
3. Analyze sender information and authentication results.
4. Examine email content and URLs.
5. Evaluate suspicious indicators.
6. Generate a final risk level: LOW, MEDIUM, or HIGH.

## 🧰 Technologies

- Python
- Email Parsing
- SPF / DKIM / DMARC
- Prolog
- Graphical User Interface (GUI)

## 👥 Project Team

Developed as a collaborative cybersecurity project.

## ⚠️ Disclaimer

This project is developed for educational purposes and cybersecurity awareness. It is not intended to replace professional email security solutions.

## 🚀 How to Run

1. Install Python 3.10 or newer and SWI-Prolog (SWI-Prolog is not installed by pip).
2. Install the Python packages:
   ```bash
   pip install -r requirements.txt
   ```
3. Start the interface:
   ```bash
   streamlit run gui.py
   ```
4. Upload an `.eml` file. Three examples are in `demo/`:
   - `legit.eml` → LOW
   - `suspicious.eml` → MEDIUM
   - `phishing.eml` → HIGH

The page shows `Engine: prolog` when SWI-Prolog is working. If SWI-Prolog is missing, the project falls back to a Python engine that applies the same rules.

## ⚠️ Known Limitations

- Urgency keywords are English only.
- A different Reply-To domain raises the suspicious sender indicator, so some mailing-list emails get a false alarm.
- IP addresses written in decimal or hex form are not detected.
- The phishing demo email is a fake example made for the presentation.