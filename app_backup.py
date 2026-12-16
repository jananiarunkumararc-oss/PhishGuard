
import streamlit as st
from urllib.parse import urlsplit
from analyzer import analyze_url
from safe_browsing import check_url
# Page configuration
st.set_page_config(
    page_title="PhishGuard | Cybersecurity",
    page_icon="🛡️",
    layout="wide"
)

# Custom styling
st.markdown("""
<style>
.main {
    background-color: #0e1117;
}
.block-container {
    padding-top: 2rem;
}
</style>
""", unsafe_allow_html=True)

# Header
st.title("🛡️ PhishGuard")
st.caption("URL Security & Phishing Detection System")

st.markdown("---")

st.markdown(
    "Analyze website URLs and identify potentially "
    "suspicious characteristics."
)

st.info(
    "PhishGuard performs basic URL analysis. "
    "It does not guarantee that a website is safe."
)

# URL input
url = st.text_input(
    "Enter website URL",
    placeholder="https://example.com"
)

# Analysis button
if st.button("🔍 Analyze URL", type="primary"):

    if not url.strip():
        st.error("Please enter a URL.")

    else:
        try:
            parsed = urlsplit(url.strip())

            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                st.error("Invalid URL. Enter a complete URL starting with http:// or https://")

            else:
                with st.spinner("Running PhishGuard security checks..."):
                    result = analyze_url(url.strip())
                    google_result = check_url(url.strip())

                # Validate analyzer response
                required_keys = {"risk", "score", "findings"}

                if not isinstance(result, dict):
                    raise ValueError("Analyzer returned an invalid result.")

                if not required_keys.issubset(result):
                    raise ValueError("Analyzer response is missing required fields.")

                risk = result["risk"]
                score = result["score"]
                findings = result["findings"]

                if not isinstance(score, (int, float)):
                    raise ValueError("Invalid risk score.")

                if not isinstance(findings, list):
                    raise ValueError("Invalid findings format.")

                # Security Analysis Results
                st.markdown("---")
                st.subheader("📊 Security Analysis Results")

                col1, col2 = st.columns(2)

                with col1:
                    st.metric("Risk Level", str(risk))

                with col2:
                    st.metric("Risk Score", f"{score}/100")

                risk_level = str(risk).lower()

                if risk_level == "high":
                    st.error("⚠️ High Risk Indicators Detected")
                elif risk_level == "medium":
                    st.warning("⚡ Medium Risk Indicators Detected")
                elif risk_level == "low":
                    st.success("✅ Low Risk Indicators Detected")
                else:
                    st.info("Review the analysis findings.")

                # Google Safe Browsing Results
                st.markdown("---")
                st.subheader("🌐 Google Safe Browsing Intelligence")

                google_status = google_result.get("status", "error")

                if google_status == "malicious":
                    st.error("🚨 Google Safe Browsing detected a potential threat!")
                elif google_status == "safe":
                    st.success("✅ No threats detected by Google Safe Browsing.")
                else:
                    st.warning(
                        "Google Safe Browsing could not complete the check: "
                        + google_result.get("message", "Unknown error")
                    )

                # Security Findings
                st.subheader("🔎 Security Findings")

                if findings:
                    for finding in findings:
                        st.write("•", finding)
                else:
                    st.write("No findings returned.")

                st.caption(
                    "A low-risk result does not prove that a "
                    "website is legitimate or safe."
                )

        except Exception as error:
            st.error(f"Analysis failed: {error}")


# Footer
st.markdown("---")
st.caption(
    "PhishGuard | Cybersecurity Portfolio Project | Version 1.0"
)
