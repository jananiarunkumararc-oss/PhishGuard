
import streamlit as st
from urllib.parse import urlsplit
from datetime import datetime
from html import escape
from analyzer import analyze_url
from safe_browsing import check_url

# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="PhishGuard | Security Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# Scan history storage
if "scan_history" not in st.session_state:
    st.session_state.scan_history = []
# --------------------------------------------------
# CUSTOM DESIGN
# --------------------------------------------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background: #080D18;
    color: #E5EAF3;
}

.block-container {
    max-width: 1200px;
    padding-top: 2.5rem;
    padding-bottom: 3rem;
}

header[data-testid="stHeader"] {
    background: transparent;
}

.pg-header {
    background: linear-gradient(120deg, #111D35, #14294A);
    border: 1px solid #263B5D;
    border-radius: 18px;
    padding: 28px 30px;
    margin-bottom: 25px;
}

.pg-brand {
    font-size: 30px;
    font-weight: 800;
    color: #FFFFFF;
    letter-spacing: -1px;
}

.pg-subtitle {
    color: #A8B8D1;
    font-size: 14px;
    margin-top: 7px;
}

.pg-status {
    display: inline-block;
    background: #123C35;
    color: #62E6B5;
    border: 1px solid #246B57;
    border-radius: 30px;
    padding: 7px 13px;
    font-size: 12px;
    font-weight: 600;
    margin-top: 15px;
}

.pg-section {
    color: #F0F4FC;
    font-size: 19px;
    font-weight: 700;
    margin-top: 25px;
    margin-bottom: 13px;
}

.pg-card {
    background: #111A2B;
    border: 1px solid #26364F;
    border-radius: 15px;
    padding: 22px;
    min-height: 135px;
}

.pg-label {
    color: #9BAEC8;
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 1px;
}

.pg-value {
    color: #FFFFFF;
    font-size: 29px;
    font-weight: 800;
    margin-top: 13px;
}

.pg-description {
    color: #9BAEC8;
    font-size: 12px;
    margin-top: 7px;
}

.pg-finding {
    background: #111A2B;
    border: 1px solid #26364F;
    border-radius: 10px;
    padding: 13px 16px;
    margin: 8px 0;
    color: #DCE6F5;
    font-size: 13px;
}

.pg-footer {
    border-top: 1px solid #26364F;
    margin-top: 40px;
    padding-top: 20px;
    text-align: center;
    color: #71839F;
    font-size: 12px;
}

div[data-testid="stTextInput"] input {
    background: #111A2B !important;
    color: #FFFFFF !important;
    border: 1px solid #344866 !important;
    border-radius: 10px;
    padding: 13px;
}

div[data-testid="stTextInput"] input::placeholder {
    color: #A8B8D1 !important;
    opacity: 1;
}

div[data-testid="stFormSubmitButton"] button {
    background: #2868E8 !important;
    color: #FFFFFF !important;
    border: none !important;
    border-radius: 9px;
    font-weight: 700;
    min-height: 48px;
}

div[data-testid="stFormSubmitButton"] button:hover {
    background: #3D7DF5 !important;
    color: #FFFFFF !important;
}

div[data-testid="stButton"] button:hover {
    background: #3D7DF5;
    color: white;
    border: none;
}

div[data-testid="stAlert"] {
    border-radius: 10px;
}

hr {
    border-color: #26364F;
}

</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.markdown("""
<div class="pg-header">
    <div class="pg-brand">🛡️ PHISHGUARD</div>
    <div class="pg-subtitle">
        URL SECURITY & PHISHING DETECTION INTELLIGENCE
    </div>
    <div class="pg-status">
        ● SECURITY ENGINE ONLINE
    </div>
</div>
""", unsafe_allow_html=True)


# --------------------------------------------------
# URL ANALYSIS INPUT
# --------------------------------------------------

st.markdown(
    '<div class="pg-section">🔍 Website Security Scanner</div>',
    unsafe_allow_html=True
)

st.write(
    "Analyze a website URL using static security checks "
    "and Google Safe Browsing intelligence."
)

with st.form("url_analysis_form"):
    url = st.text_input(
        "Website URL",
        placeholder="https://example.com"
    )

    submitted = st.form_submit_button(
        "🔍  ANALYZE WEBSITE",
        use_container_width=True
    )


# --------------------------------------------------
# ANALYSIS ENGINE
# --------------------------------------------------

if submitted:

    if not url.strip():
        st.error("Please enter a website URL.")

    else:
        clean_url = url.strip()

        try:
            parsed = urlsplit(clean_url)

            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
            ):
                st.error(
                    "Invalid URL. Enter a complete URL "
                    "starting with http:// or https://"
                )

            else:
                with st.spinner(
                    "Running security intelligence checks..."
                ):
                    result = analyze_url(clean_url)
                    google_result = check_url(clean_url)

                # Validate analyzer output

                required_keys = {"risk", "score", "findings"}

                if not isinstance(result, dict):
                    raise ValueError("Invalid analyzer response.")

                if not required_keys.issubset(result):
                    raise ValueError("Missing analyzer response fields.")

                risk = str(result["risk"])
                score = result["score"]
                findings = result["findings"]

                if (
                    not isinstance(score, (int, float))
                    or isinstance(score, bool)
                    or not 0 <= score <= 100
                ):
                    raise ValueError("Invalid risk score.")

                if not isinstance(findings, list):
                    raise ValueError("Invalid findings format.")

                # Save scan to history
                st.session_state.scan_history.insert(0, {
                    "URL": clean_url,
                    "Risk Level": risk,
                    "Score": score,
                    "Scanned At": datetime.now().strftime("%d-%m-%Y %I:%M:%S %p")
                })

                # Keep only the latest 20 scans
                st.session_state.scan_history = st.session_state.scan_history[:20]
                if not isinstance(google_result, dict):
                    google_result = {
                        "status": "error",
                        "message": "Invalid Google Safe Browsing response."
                    }

                risk_level = risk.lower()

                # Determine risk display

                if risk_level == "high":
                    risk_color = "#FF6B75"
                    risk_icon = "🚨"
                    risk_description = "High risk indicators detected"

                elif risk_level == "medium":
                    risk_color = "#FFC66D"
                    risk_icon = "⚠️"
                    risk_description = "Suspicious indicators detected"

                elif risk_level == "low":
                    risk_color = "#62E6B5"
                    risk_icon = "✓"
                    risk_description = "Low risk indicators detected"

                else:
                    risk_color = "#8CB8FF"
                    risk_icon = "ℹ️"
                    risk_description = "Review security findings"

                st.markdown("---")

                # --------------------------------------------------
                # RESULTS HEADER
                # --------------------------------------------------

                st.markdown(
                    '<div class="pg-section">📊 Security Analysis Results</div>',
                    unsafe_allow_html=True
                )

                safe_url = escape(clean_url)

                st.markdown(
                    f"""
                    <div class="pg-card" style="min-height: auto;">
                        <div class="pg-label">Scanned Website</div>
                        <div style="color:#FFFFFF; font-size:15px;
                                    font-weight:600; margin-top:10px;
                                    overflow-wrap:anywhere;">
                            {safe_url}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

                st.write("")

                col1, col2, col3 = st.columns(3)

                with col1:
                    st.markdown(
                        f"""
                        <div class="pg-card">
                            <div class="pg-label">Risk Level</div>
                            <div class="pg-value"
                                 style="color:{risk_color};">
                                {escape(risk.upper())}
                            </div>
                            <div class="pg-description">
                                {risk_description}
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                with col2:
                    st.markdown(
                        f"""
                        <div class="pg-card">
                            <div class="pg-label">Risk Score</div>
                            <div class="pg-value">{score}/100</div>
                            <div class="pg-description">
                                Security risk score
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                with col3:
                    st.markdown(
                        f"""
                        <div class="pg-card">
                            <div class="pg-label">Security Findings</div>
                            <div class="pg-value">{len(findings)}</div>
                            <div class="pg-description">
                                Indicators identified
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                st.write("")

                st.markdown(
                    f"""
                    <div class="pg-card"
                         style="min-height:auto; border-left:4px solid {risk_color};">
                        <div style="font-size:15px; font-weight:700;
                                    color:{risk_color};">
                            {risk_icon} {escape(risk_description)}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

                # --------------------------------------------------
                # GOOGLE SAFE BROWSING
                # --------------------------------------------------

                st.markdown(
                    '<div class="pg-section">🌐 Google Safe Browsing Intelligence</div>',
                    unsafe_allow_html=True
                )

                google_status = google_result.get("status", "error")

                if google_status == "malicious":
                    st.error(
                        "🚨 Google Safe Browsing detected a potential threat!"
                    )

                elif google_status == "safe":
                    st.success(
                        "✓ No threats detected by Google Safe Browsing."
                    )

                else:
                    message = escape(
                        str(google_result.get("message", "Unknown error"))
                    )
                    st.warning(
                        f"Google Safe Browsing check unavailable: {message}"
                    )

                # --------------------------------------------------
                # SECURITY FINDINGS
                # --------------------------------------------------

                st.markdown(
                    '<div class="pg-section">🔎 Security Findings</div>',
                    unsafe_allow_html=True
                )

                if findings:
                    for finding in findings:
                        safe_finding = escape(str(finding))

                        st.markdown(
                            f"""
                            <div class="pg-finding">
                                ⚡ {safe_finding}
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                else:
                    st.success("No suspicious indicators detected.")

                # --------------------------------------------------
                # DISCLAIMER
                # --------------------------------------------------

                st.info(
                    "Security notice: PhishGuard performs static URL "
                    "analysis and checks Google Safe Browsing. "
                    "A low-risk result does not guarantee that a website "
                    "is legitimate or safe."
                )

        except Exception as error:
            st.error(f"Analysis failed: {error}")


# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.markdown("""
<div class="pg-footer">
    <b>PHISHGUARD</b> · Cybersecurity Portfolio Project<br><br>
    Static URL Analysis · Google Safe Browsing Intelligence<br>
    Version 2.0
</div>
""", unsafe_allow_html=True)
