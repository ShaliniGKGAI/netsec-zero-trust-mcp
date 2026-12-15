"""Offline chat workspace. The protected deployment runner is never imported."""

import json

import streamlit as st

from netsec_mcp import agent, grc_guard
from netsec_mcp.discovery import CONTEXT
from netsec_mcp.ingest import TYPES

st.set_page_config(page_title="NetSec Engineering Copilot", layout="centered")
st.session_state.setdefault("messages", [])
if "guard" not in st.session_state:
    st.session_state.guard = grc_guard.Session()


@st.fragment(run_every="5s")
def audit_status():
    try:
        rows = grc_guard.verify()
        st.caption(f"SHA-256 verified · {len(rows)} audit events")
        with st.expander("Audit trail"):
            st.json(rows[-10:][::-1], expanded=False)
    except (ValueError, OSError):
        st.error("Audit chain unavailable or invalid. Investigate before continuing.")


def artifacts(draft, index):
    st.caption(
        "Review only · Independent peer review and approved CHG required. Nothing is pushed."
    )
    with st.expander("Inputs and change scope"):
        st.json(draft["intent"])
    with st.expander("Pre-change HA and health"):
        st.write(draft["health_note"])
        st.code(draft["health"], language="bash")
        st.markdown(f"[Health reference]({draft['health_url']})")
    with st.expander("Vendor CLI and verification", expanded=True):
        if draft.get("configuration_cli"):
            st.caption(
                "Candidate commands only. Review names, platform release, object bindings and ordering before use."
            )
            st.code(draft["configuration_cli"], language="bash")
            st.markdown(f"[Configuration reference]({draft['configuration_url']})")
        else:
            st.caption(
                "Configuration syntax needs platform-specific review. Only read-only checks are available here."
            )
        st.code(draft["native_cli"], language="bash")
        st.markdown(f"[Read-only reference]({draft['native_url']})")
    with st.expander("Terraform and Ansible"):
        st.caption(
            "Terraform inputs and local Ansible assertions. Bind to an approved module before implementation."
        )
        st.code(draft["terraform"], language="hcl")
        st.code(draft["ansible"], language="yaml")
    with st.expander("Validation, rollback and ServiceNow draft"):
        st.text(draft["summary"])
    st.download_button(
        "Download review draft",
        json.dumps(draft, indent=2),
        "review-draft.json",
        "application/json",
        key=f"draft-{index}",
    )


def render(message, index):
    with st.chat_message(message["role"]):
        if message.get("content"):
            st.text(message["content"])
        for source in message.get("files", []):
            st.caption(source)
        if message["role"] == "user":
            return
        if preview := message.get("preview"):
            with st.expander("Scrubbed inputs"):
                st.json(preview)
        if report := message.get("report"):
            st.text(report["RCA"]["4 Recovery"])
            with st.expander("DLP preview and evidence"):
                st.json(report["RCA"]["2 Evidence"])
            with st.expander("ServiceNow and GitOps review"):
                st.text(report["ServiceNow"])
                if "Terraform" in report:
                    st.code(report["Terraform"], language="hcl")
                    st.code(report["Ansible"], language="yaml")
        if plan := message.get("plan"):
            intake = message["intake"]
            st.code(intake["topology"], language="text")
            st.dataframe(plan["matrix"], hide_index=True)
            with st.expander("Requirements, routing and ownership"):
                st.dataframe(intake["traceability"], hide_index=True)
                st.dataframe(intake["raci"], hide_index=True)
                for item in plan["routing"] + plan["controls"]:
                    st.write(item)
            st.caption(
                "Ask to check a flow, for example: Check flow Corporate Users to PCI-DB port 5432, symmetric yes."
            )
        if draft := message.get("draft"):
            artifacts(draft, index)
        if request := message.get("request"):
            st.download_button(
                "Download device request",
                json.dumps(request, indent=2),
                "device-change.json",
                "application/json",
                key=f"request-{index}",
            )


with st.sidebar:
    st.subheader("Chat context")
    ticket = st.text_input(
        "ServiceNow ticket (optional)", placeholder="INC or CHG", key="ticket"
    )
    context = st.multiselect("Vendor / cloud (optional)", CONTEXT, key="context")
    st.caption("Samples · synthetic inputs")
    sample = None
    for title, example in agent.SAMPLES.items():
        if st.button(title, width="stretch"):
            sample = example
    st.divider()
    audit_status()
    if st.button("Clear chat", width="stretch"):
        st.session_state.messages = []
        st.session_state.guard = grc_guard.Session()
        st.rerun()

st.title("NetSec Engineering Copilot")
st.caption("Multi-Vendor Firewall · SASE · WAF · Financial GRC & GitOps Lifecycle")
messages = st.session_state.messages
if not messages:
    with st.chat_message("assistant"):
        st.write("What are you investigating or changing?")
        st.write(
            "Paste a log, attach evidence, or describe a design. I’ll ask for missing details before drafting configuration."
        )
        st.caption(
            "Offline review · Use synthetic inputs. Configuration drafts retain supplied network parameters locally. Do not enter credentials."
        )
for i, message in enumerate(messages):
    render(message, i)
entry = st.chat_input(
    "Ask about a network issue, design or change…",
    accept_file="multiple",
    file_type=TYPES,
    max_chars=12000,
    max_upload_size=8,
)
if sample or entry:
    try:
        with st.spinner("Reviewing the request"):
            agent.chat_turn(
                messages,
                sample or entry.text,
                files=[] if sample else [(f.name, f.getvalue()) for f in entry.files],
                context=[] if sample else context,
                ticket_id=ticket,
                session=st.session_state.guard,
                new=bool(sample),
            )
        st.rerun()
    except (ValueError, OSError) as exc:
        st.error(str(exc))
