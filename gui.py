
import streamlit as st
from email_parser import parse_email


st.set_page_config(
    page_title="Phishing Email Detection System",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Phishing Email Detection System")
st.write("Upload an email file to analyze its content.")

st.divider()

uploaded_file = st.file_uploader(
    "Choose an Email File",
    type=["eml"]
)

if uploaded_file is not None:

    st.success("Email uploaded successfully!")

    if st.button("Analyze Email"):

        with open("temp_email.eml", "wb") as file:
            file.write(uploaded_file.getvalue())

        result = parse_email("temp_email.eml")

        if result["errors"]:
            st.error("An error occurred while reading the email.")

            for error in result["errors"]:
                st.write(error)

        else:
            st.subheader("Email Information")

            col1, col2 = st.columns(2)

            with col1:
                st.write("**Sender:**")
                st.write(result["from_address"])

                st.write("**Subject:**")
                st.write(result["subject"])

            with col2:
                st.write("**Reply To:**")
                st.write(result["reply_to"])

                st.write("**Return Path:**")
                st.write(result["return_path"])

            st.divider()

            st.subheader("Authentication Results")

            auth = result["auth"]

            col1, col2, col3 = st.columns(3)

            with col1:
                st.metric("SPF", auth["spf"])

            with col2:
                st.metric("DKIM", auth["dkim"])

            with col3:
                st.metric("DMARC", auth["dmarc"])

            st.divider()

            st.subheader("Email Content")
            st.write(result["body_text"])

            st.subheader("URLs")

            if result["urls"]:
                for url in result["urls"]:
                    st.write(url)
            else:
                st.info("No URLs found.")

            st.subheader("Attachments")

            if result["attachments"]:
                for attachment in result["attachments"]:
                    st.write(attachment)
            else:
                st.info("No attachments found.")

            st.divider()

            st.info(
                "Email parsing completed. "
                "Final phishing classification is not integrated yet."
            )
