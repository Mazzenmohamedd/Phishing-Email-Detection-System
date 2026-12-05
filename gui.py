import os
import tempfile

import streamlit as st

from email_parser import parse_email
from prolog_bridge import assess

st.set_page_config(page_title="Phishing Email Detection System", layout="wide")

st.title("Phishing Email Detection System")
st.write("Upload an email file (.eml) to analyze it.")
st.divider()

uploaded_file = st.file_uploader("Choose an Email File", type=["eml"])

if uploaded_file is not None and st.button("Analyze Email"):
    with tempfile.NamedTemporaryFile(delete=False, suffix=".eml") as tmp:
        tmp.write(uploaded_file.getvalue())
        path = tmp.name
    try:
        data = parse_email(path)
    finally:
        os.remove(path)

    if data["errors"]:
        st.error("Could not analyze this file. Is it a valid .eml email?")
        for error in data["errors"]:
            st.text(error)
    else:
        outcome = assess(data)

        st.subheader("Risk Assessment")
        show = {"LOW": st.success, "MEDIUM": st.warning,
                "HIGH": st.error}.get(outcome["risk"], st.info)
        show(f"Risk: {outcome['risk']}  (score {outcome['score']})")
        for reason in outcome["reasons"]:
            st.text("- " + reason)
        st.caption(f"Engine: {outcome['engine']}")
        for warning in outcome["warnings"]:
            st.caption(warning)

        st.divider()
        st.subheader("Email Information")
        col1, col2 = st.columns(2)
        with col1:
            st.write("**Sender:**")
            st.text(data["from_address"] or "-")
            st.write("**Subject:**")
            st.text(data["subject"] or "-")
        with col2:
            st.write("**Reply To:**")
            st.text(data["reply_to"] or "-")
            st.write("**Return Path:**")
            st.text(data["return_path"] or "-")

        st.subheader("Authentication Results")
        auth = data["auth"]
        c1, c2, c3 = st.columns(3)
        c1.metric("SPF", auth["spf"] or "none")
        c2.metric("DKIM", auth["dkim"] or "none")
        c3.metric("DMARC", auth["dmarc"] or "none")

        st.subheader("URLs")
        if data["urls"]:
            for url in data["urls"]:
                st.text(url)
        else:
            st.info("No URLs found.")

        st.subheader("Attachments")
        if data["attachments"]:
            for a in data["attachments"]:
                st.text(f"{a['filename']}  ({a['content_type']}, {a['size']} bytes)")
        else:
            st.info("No attachments found.")

        st.subheader("Email Content")
        st.text(data["body_text"] or "-")