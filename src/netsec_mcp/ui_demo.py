import os
from csv import Error as CSVError

import streamlit as st
from openai import OpenAIError
from PIL.Image import DecompressionBombError

from netsec_mcp import agent, grc_guard, server
from netsec_mcp.architect import CLI, PROFILES
from netsec_mcp.ingest import IMAGES, MAX_BYTES, TYPES, image

st.set_page_config(page_title="Financial network security", layout="wide")
st.caption("FINANCIAL SERVICES   /   NETWORK SECURITY")
st.title("Zero Trust investigation console")
st.caption("PCI-DSS v4.0  ·  GLBA Safeguards  ·  FFIEC  ·  SOX    |    Read-only tools")
a, b = st.tabs(["Agent RCA & file analysis", "Financial architecture & config planner"])


@st.fragment(run_every="5s")
def trail():
    try:
        rows = grc_guard.verify()
        st.caption(f"SHA-256 chain verified · {len(rows)} events · latest 100 shown")
        if rows:
            st.dataframe(rows[-100:][::-1], hide_index=True)
    except ValueError:
        st.error(
            "Audit verification failed. Preserve the file and investigate before continuing."
        )


with a:
    ticket = st.text_input("ServiceNow ticket (optional)", placeholder="INC0001234")
    left, right = st.columns([3, 2])
    with left:
        prompt = st.text_area(
            "Investigation question or log excerpt",
            placeholder="What explains this payment gateway error?",
            max_chars=4000,
        )
        upload = st.file_uploader(
            "Log, Ethernet capture or screenshot",
            type=TYPES,
            help="8 MiB maximum. UTF-8 text up to 256 KiB. Screenshots up to 6 megapixels.",
        )
        if (
            upload
            and upload.size <= MAX_BYTES
            and upload.name.lower().split(".")[-1] in IMAGES
        ):
            try:
                st.image(
                    image(upload.getvalue()),
                    caption="Original screenshot · local preview",
                    width=360,
                )
            except (ValueError, OSError, DecompressionBombError):
                st.error("Cannot preview this image.")
        st.caption(
            "Local processing only. Use synthetic data. Demo buttons ignore the question and attachment."
        )
        selected = (
            "local"
            if st.button(
                "Analyze evidence",
                type="primary",
                disabled=not (prompt.strip() or upload),
            )
            else None
        )
    with right:
        st.subheader("Run a financial demo")
        for key, label in [
            ("body", "billing-api.example.com · 8 KB WAF block"),
            ("tags", "CloudGuard · PCI-DB tag drop"),
            ("policy", "Juniper SRX · settlement denial"),
            ("syn", "Check Point · asymmetric routing"),
            ("tls", "Banking mTLS · SSL inspection failure"),
        ]:
            if st.button(label, use_container_width=True):
                selected = key
    if selected:
        st.session_state.pop("report", None)
        try:
            args = {}
            if selected == "local":
                args["prompt"] = prompt
                if upload:
                    if upload.size > MAX_BYTES:
                        raise ValueError
                    args.update(name=upload.name, data=upload.getvalue())
            with st.spinner("Correlating evidence"):
                st.session_state.report = agent.run(selected, ticket, False, **args)
        except (
            ValueError,
            OSError,
            DecompressionBombError,
            CSVError,
            RecursionError,
            TypeError,
        ):
            st.error(
                "Analysis failed. Check the ticket, file type, size, encoding and audit integrity."
            )
    if "report" in st.session_state:
        result = st.session_state.report
        st.divider()
        for label, value in result["RCA"].items():
            st.subheader(label)
            if isinstance(value, dict):
                st.caption("DLP preview · scrubbed evidence")
                st.json(value)
            else:
                st.text(value)
        with st.expander("GitOps pull request · review only"):
            st.code(result["Terraform"], language="hcl")
            st.code(result["Ansible"], language="yaml")
        st.subheader("ServiceNow resolution draft")
        st.text(result["ServiceNow"])
        if os.getenv("OPENAI_API_KEY") and st.button(
            "Send displayed evidence and recovery plan to OpenAI"
        ):
            try:
                result["Model"] = grc_guard.Session().scrub(
                    agent.interpret(
                        result["RCA"]["2 Evidence"], result["RCA"]["4 Recovery"]
                    )
                )
            except (OpenAIError, ValueError, IndexError, TypeError):
                st.error("Model unavailable. The offline report remains available.")
        if "Model" in result:
            st.text(result["Model"])
        if st.button("Clear report"):
            del st.session_state.report
            st.rerun()
    with st.expander("Live audit_trail.jsonl"):
        trail()
with b:
    x, y, z = st.columns([2, 1, 1])
    profile = x.selectbox(
        "Financial enclave", PROFILES, format_func=lambda k: PROFILES[k][0]
    )
    cloud = y.selectbox("Cloud", ["AWS", "Azure", "Hybrid"])
    vendor = z.selectbox("Platform", CLI)
    if st.button("Generate design", type="primary"):
        try:
            d = server.design_security_architecture(profile, cloud, vendor, ticket)
            st.code(d["topology"], language="text")
            st.dataframe(d["matrix"], hide_index=True)
            for item in d["controls"]:
                st.write(item)
            for name, lang in [
                ("terraform", "hcl"),
                ("ansible", "yaml"),
                ("cli", "bash"),
            ]:
                st.subheader(name.title())
                st.code(d[name], language=lang)
        except ValueError:
            st.error("Check ticket and audit integrity.")
