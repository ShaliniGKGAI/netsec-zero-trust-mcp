"""Public, synthetic regression cases for offline engineering conversations."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from netsec_mcp import agent
from netsec_mcp import knowledge_brain as brain


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "unused")


@pytest.mark.parametrize(
    "prompt,keyword",
    [
        ("Why do we use DNS?", "TTL"),
        ("Where does ARP operate?", "broadcast"),
        ("Who owns Core WAN routing?", "WAN lead"),
        ("How does TCP establish a session?", "SYN-ACK"),
        ("Why use TLS 1.3?", "replay"),
        ("How does IKEv2 work?", "IKE_AUTH"),
        ("Where do ZPA App Connectors run?", "outbound"),
        ("Who manages Cisco FTD?", "Firewall Management Center"),
        ("Explain Azure Firewall", "DNAT"),
        ("What is AWS Network Firewall?", "stateless"),
        ("How does MCP work?", "Host -> Client"),
        ("Why do LLMs hallucinate?", "tokens"),
        ("How does GitOps enforce Human-in-the-Loop?", "approval"),
        ("Why do we redact data before LLM access?", "tokens"),
    ],
)
def test_concepts(prompt, keyword):
    for answer in (agent.chat_turn([], prompt), agent.run(prompt=prompt)):
        assert keyword in answer["content"]
        assert agent.NO_DATA not in str(answer)
        assert "playbook" not in answer and "draft" not in answer


@pytest.mark.parametrize(
    "prompt,headings",
    [
        ("TCP vs UDP versus QUIC", "TCP | UDP | QUIC"),
        ("compare IKEv2 and IKEv1", "IKEv2 | IKEv1"),
        ("difference between VTI and crypto maps", "VTI | Crypto maps"),
        ("Compare ZIA vs ZPA", "ZIA | ZPA"),
        (
            "Direct Connect vs ExpressRoute vs GCP Interconnect",
            "Direct Connect | ExpressRoute | GCP Interconnect",
        ),
        (
            "AWS WAF vs Cloudflare vs CloudGuard AppSec",
            "AWS WAF | Cloudflare | CloudGuard AppSec",
        ),
        ("MCP vs LLM", "MCP | LLM"),
        ("MCP host vs client vs server", "MCP Host | MCP Client | MCP Server"),
        ("TLS 1.2 vs 1.3", "TLS 1.2 | TLS 1.3"),
        ("Compare Core WAN and NetSec", "Core WAN | NetSec"),
    ],
)
def test_comparison_table(prompt, headings):
    reply = agent.chat_turn([], prompt)
    table = reply["table"]
    assert headings in table.splitlines()[0]
    assert all(
        x in table
        for x in [
            "Why (Purpose)",
            "Where (Placement)",
            "Who (Ownership)",
            "How (Mechanics & CLI)",
            "Read-only CLI",
        ]
    )
    assert agent.NO_DATA not in reply["content"]


@pytest.mark.parametrize(
    "topic,check",
    [
        ("DNS", "response codes"),
        ("IPsec", "NAT-T"),
        ("ZPA", "App Connector"),
        ("ExpressRoute", "BFD"),
        ("AWS WAF", "terminating rule"),
        ("MCP", "capability negotiation"),
        ("BGP", "TCP/179"),
    ],
)
def test_playbook(topic, check):
    for result in [
        agent.chat_turn([], f"How to troubleshoot {topic}?"),
        agent.run(prompt=f"{topic} is down"),
    ]:
        steps = result["playbook"]
        assert [key.split(" ·")[0] for key in steps] == [
            f"Step {i}" for i in range(1, 5)
        ]
        scope, hops, commands, pr = steps.values()
        assert 3 <= sum("?" in x for x in scope) <= 5
        assert check in str(hops)
        assert "L1" in hops[0] and "L4" in hops[1] and "L5" in hops[2]
        assert any(line.startswith(("tshark -n -r", "python -c")) for line in commands)
        assert all(x in str(pr) for x in ("Terraform", "Ansible", "<5 minutes"))
        assert "draft" not in result and "Terraform" not in result
    assert agent.NO_DATA in result["content"]


def test_observations_override_concept():
    reply = agent.chat_turn(
        [],
        "What is AWS WAF?",
        files=[
            ("event.log", b"[AWS-WAF] action=BLOCK rule_id=size body_limit_bytes=8192")
        ],
    )
    assert agent.VERIFIED in reply["content"] and "8192" in reply["content"]
    assert len(reply["playbook"]) == 4
    assert {"Terraform", "Ansible"} <= reply["report"].keys()
    assert agent.NO_DATA not in reply["content"]


def test_six_domains_and_no_api_calls():
    assert len(brain.CATALOG) == 6
    assert "Local review" in agent.run("body")
    assert "Model" not in agent.run("body")


def test_starter_and_table():
    app = AppTest.from_file(
        str(Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"),
        default_timeout=25,
    ).run()
    next(b for b in app.button if "BGP & WAN Troubleshooting" in b.label).click().run()
    assert not app.exception and "playbook" in app.session_state.messages[-1]
    app.chat_input[0].set_value("TCP vs UDP").run()
    assert not app.exception
    assert any("TCP | UDP" in m.value for m in app.markdown)
    app.chat_input[0].set_value("How does DLP work?").run()
    assert not app.exception


def test_new_incident_does_not_reuse_previous_evidence():
    messages = []
    agent.chat_turn(messages, agent.SAMPLES["Troubleshoot a 403"])
    reply = agent.chat_turn(messages, "BGP is down")
    assert agent.NO_DATA in reply["content"] and "report" not in reply
    assert "body-limit" not in str(reply)


def test_new_ticket_isolates_previous_evidence():
    messages = []
    agent.chat_turn(
        messages, agent.SAMPLES["Troubleshoot a 403"], ticket_id="INC123456"
    )
    reply = agent.chat_turn(messages, "same issue again", ticket_id="INC123457")
    assert "body-limit" not in str(reply)


def test_unreadable_attachment_does_not_disappear():
    result = agent.chat_turn([], files=[("bad.pcap", b"truncated")])
    assert result["errors"] and "playbook" in result
