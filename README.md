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
