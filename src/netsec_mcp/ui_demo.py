"""Offline chat workspace. The protected deployment runner is never imported."""

import json

import streamlit as st

from netsec_mcp import agent, grc_guard, server, subnet_calc
from netsec_mcp import ui_graphics as graphics
from netsec_mcp.ingest import TYPES

st.set_page_config(
    page_title="NetSec Engineering Copilot",
    layout="wide",
)
st.html("""
<style>
.stMainBlockContainer, [data-testid="stBottomBlockContainer"] {
    max-width: 1080px; margin-inline: auto;
}
.stMainBlockContainer { padding-top: 5.2rem; }
h1 { letter-spacing: -.035em; }
.st-key-posture, .st-key-starters button {
    background: #111827; border: 1px solid #263449; border-radius: 15px;
}
.st-key-posture { padding: 1rem 1.2rem; }
.st-key-posture p { color: #cbd5e1; font-size: .86rem; margin: 0; }
.st-key-posture strong { color: #f3f4f6; font-size: .95rem; }
.st-key-starters button {
    min-height: 8.75rem; padding: 1.35rem 1.35rem 1.35rem 5.2rem; text-align: left;
    justify-content: flex-start; align-items: flex-start; gap: .9rem;
    transition: background .16s, border-color .16s;
}
.st-key-starters button:hover, .st-key-starters button:focus-visible {
    border-color: #10b981; background: #102630;
}
.st-key-starters button p { text-align: left; color: #b6c4d7; line-height: 1.55; }
.st-key-starters button strong {
    color: #f3f4f6; font-size: 1.06rem; line-height: 1.9;
}
.st-key-starters button > div, .st-key-launchers button > div { width:100%; }
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p { font-size:.77rem; }
[data-testid="stSidebar"] hr { margin:.65rem 0; }
.card-art { height: 0; position: relative; z-index: 1; pointer-events: none; }
.card-art svg { position: absolute; left: 1.3rem; top: 1.5rem; }
.trust-flow {
    display:flex; align-items:center; padding:1.25rem .8rem; gap:.15rem;
    background:#111827; border:1px solid #263449; border-radius:15px;
}
.flow-stage { display:flex; flex:1; flex-direction:column; align-items:center;
    gap:.28rem; text-align:center; font-size:.86rem; }
.flow-stage span { min-height: 2.95em; color:#aabbd1; font-size:.74rem; }
.flow-arrow { flex-shrink:0; width:3%; }
.st-key-launchers button {
    justify-content:flex-start; text-align:left; border-color:#263449;
    padding:.7rem .85rem; background:#111827;
}
.st-key-launchers button:hover { border-color:#10B981; }
.st-key-launchers button p { text-align:left; font-size:.9rem; }
.st-key-home button { font-weight:650; color:#071d1c; }
@media (max-width: 1024px) {
    .trust-flow { flex-direction:column; padding:.8rem 1rem; }
    .flow-stage { flex-direction:row; width:100%; text-align:left; gap:.75rem; }
    .flow-stage span { min-height:auto; }
    .flow-stage svg { flex-shrink:0; width:28px; height:28px; }
    .flow-arrow { align-self:flex-start; width:28px; transform:rotate(90deg) scale(.55); }
}
@media (max-width: 640px) {
    .st-key-starters button { min-height:auto; padding:.9rem .9rem .9rem 4.6rem; }
    .card-art svg { left:.95rem; top:1rem; }
    .st-key-posture { padding:.75rem; }
}
</style>
""")

STARTERS = (
    (
        "Troubleshoot & Packet RCA",
        "Investigate ZPA -> Palo Alto -> AWS WAF HTTP 403 & body-size block",
        "rca",
    ),
    (
        "Hybrid AWS + Azure Architecture",
        "Design a PCI-DSS hybrid AWS + Azure network with Check Point & Palo Alto",
        "mesh",
    ),
    (
        "Guided NAT / Policy Change",
        "Draft a DNAT rule on Palo Alto (guided parameter intake)",
        "nat",
    ),
    (
        "BGP & WAN Troubleshooting",
        "Troubleshoot a BGP session that is down after a WAN failover",
        "bgp",
    ),
)
st.session_state.setdefault("messages", [])
if "guard" not in st.session_state:
    st.session_state.guard = grc_guard.Session()


@st.fragment(run_every="5s")
def posture():
    try:
        rows = grc_guard.verify()
        status = "SHA-256 Verified" if rows else "Awaiting first event"
        color = "green" if rows else "gray"
    except (ValueError, OSError):
        status, color = "Verification failed", "red"
    with st.container(key="posture"):
        labels = (
            ("DLP Guard", "PCI-DSS / GLBA Active", "green"),
            ("IP Privacy", "FFIEC Ephemeral Salt", "green"),
            ("Access Mode", "Read-Only + GitOps PR", "green"),
            ("Audit Trail", status, color),
        )
        for column, (label, value, tone) in zip(st.columns(4), labels):
            column.markdown(f":{tone}[●] **{label}**  \n{value}")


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


@st.fragment
def calculator_card():
    with st.container(border=True):
        st.subheader(subnet_calc.CALCULATOR)
        st.caption(
            "Planning addresses appear literally in results. Use synthetic examples."
        )
        mode = st.radio("Operation", ["Inspect", "Split", "Overlap"], horizontal=True)
        cidr = st.text_input("IPv4 or IPv6 CIDR", value="198.51.100.0/26")
        prefix = 0
        other = ""
        if mode == "Split":
            prefix = st.number_input(
                "Target prefix length",
                min_value=1,
                max_value=128,
                value=68 if ":" in cidr else 28,
            )
        elif mode == "Overlap":
            other = st.text_input(
                "Compare IP or CIDR",
                value="2001:db8::1" if ":" in cidr else "198.51.100.10",
            )
            if not other.strip():
                st.info("Enter the second IP or network.")
                return
        try:
            result = server.calculate_subnet(cidr, prefix, other)
        except (ValueError, OSError) as exc:
            st.error(str(exc))
            return
        st.markdown(result["markdown"])
        st.caption(result["note"])


def render(message, index):
    with st.chat_message(message["role"]):
        if section := message.get("engineering"):
            st.text(message["content"].split("\n\n", 1)[0])
            st.subheader(section["title"])
            st.markdown(section["markdown"])
            for line in section["checks"]:
                st.caption(line)
        elif table := message.get("table"):
            # Tables contain static catalog entries or canonical ipaddress values.
            st.markdown(table)
            st.text(message["content"].removeprefix(table).strip())
        elif steps := message.get("playbook"):
            for error in message.get("errors", []):
                st.warning(error)
            for title, lines in steps.items():
                st.markdown(f"**{title}**")
                if title.startswith("Step 3"):
                    for line in lines:
                        if line.startswith(("tshark ", "python ")):
                            st.code(line, language="bash")
                        else:
                            st.caption(line)
                elif title.startswith("Step 1"):
                    # Evidence and user-reported context always render as literal text.
                    st.text("\n".join(lines))
                else:
                    for item in lines:
                        st.markdown("- " + item)
        elif message.get("content"):
            st.text(message["content"])
        if message.get("calculator") and index == len(st.session_state.messages) - 1:
            calculator_card()
        if message.get("ticket"):
            st.caption(message["ticket"])
        for source in message.get("files", []):
            st.caption(source)
        if message["role"] == "user":
            return
        for example in message.get("examples", []):
            st.code(example, language="text")
        for url in message.get("references", []):
            if url.startswith("https://"):
                st.markdown(f"[Reference - {url.split('/')[2]}]({url})")
            else:
                st.caption(f"Local reference - {url}")
        if preview := message.get("preview"):
            with st.expander("Scrubbed inputs"):
                st.json(preview)
        if report := message.get("report"):
            if "playbook" not in message:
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


LAUNCHERS = {
    "Troubleshoot": "Troubleshoot a network issue and review packet evidence",
    "Design": STARTERS[1][1],
    "Configure": "Configure",
}


def main_menu():
    st.session_state.messages = []
    st.session_state.guard = grc_guard.Session()


starter = None
with st.sidebar:
    with st.container(horizontal=True, vertical_alignment="center", wrap=False):
        st.markdown(graphics.icon("brand", 52), width="content", unsafe_allow_html=True)
        st.subheader("Main Menu")
    with st.container(key="home"):
        st.button(
            "+ Main Menu / New Chat",
            type="primary",
            width="stretch",
            on_click=main_menu,
        )
    st.divider()
    with st.container(key="launchers"):
        for label, prompt in LAUNCHERS.items():
            if st.button(label, width="stretch"):
                starter = prompt
    st.divider()
    st.caption("GRC Guard: PCI-DSS / GLBA / FFIEC \u00b7 Read-Only")

with st.container(horizontal=True, vertical_alignment="center", wrap=False):
    st.markdown(graphics.icon("brand", 51), width="content", unsafe_allow_html=True)
    st.title("NetSec Engineering Copilot")
posture()
st.caption("Multi-Vendor Firewall · SASE · WAF · Financial GRC & GitOps Lifecycle")
messages = st.session_state.messages
for i, message in enumerate(messages):
    render(message, i)
if not any(message["role"] == "user" for message in messages):
    st.markdown(graphics.banner(), unsafe_allow_html=True)
    st.subheader("What would you like to work on?")
    with st.container(key="starters"):
        for offset in (0, 2):
            for column, (title, prompt, icon) in zip(
                st.columns(2), STARTERS[offset : offset + 2]
            ):
                with column.container(gap=None):
                    st.markdown(
                        f'<div class="card-art">{graphics.icon(icon)}</div>',
                        unsafe_allow_html=True,
                    )
                    if st.button(f"**{title}**  \n{prompt}", width="stretch"):
                        starter = prompt
    st.caption(
        "Offline workspace · Use synthetic data. Drafts retain network settings locally. Never enter credentials."
    )

sample = None
with st.expander("Explore complete examples with synthetic data"):
    for column, (title, example) in zip(st.columns(4), agent.SAMPLES.items()):
        if column.button(title, width="stretch"):
            sample = example
entry = st.chat_input(
    "Ask about a network issue, design or change, or type menu…",
    accept_file="multiple",
    file_type=TYPES,
    max_chars=12000,
    max_upload_size=8,
)
if starter or sample or entry:
    try:
        with st.spinner("Reviewing the request"):
            reply = agent.chat_turn(
                messages,
                starter or sample or entry.text,
                files=[]
                if starter or sample
                else [(f.name, f.getvalue()) for f in entry.files],
                session=st.session_state.guard,
                new=bool(starter or sample),
            )
            if reply.get("navigation") == "menu":
                main_menu()
        st.rerun()
    except (ValueError, OSError) as exc:
        st.error(str(exc))
