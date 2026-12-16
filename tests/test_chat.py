import pytest

from netsec_mcp import agent


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)


@pytest.mark.parametrize(
    "question,terms",
    [
        (
            "who are you",
            ["Principal Network Security Engineer", "GitOps", "GRC", "RCA"],
        ),
        ("hello", ["packet triage", "architecture"]),
        ("help", ["GitOps"]),
        ("what can you do?", ["BGP"]),
        (
            "what is palo alto firewall",
            ["SP3", "User-ID", "Content-ID", "App-ID", "Panorama"],
        ),
        (
            "explain zscaler zpa vs zia",
            ["synthetic", "App Connectors", "ZCC", "ZIA", "ZPA"],
        ),
        ("difference between snat and dnat", ["source", "destination", "DIPP", "VIP"]),
        ("What is HTTP 403?", ["SizeRestrictions_BODY", "Cloudflare"]),
        ("compare Check Point and FortiGate", ["ClusterXL", "VDOMs"]),
        ("how does BGP work?", ["Local Preference", "AS-Path", "MED", "BFD"]),
        ("Explain TCP MSS over GRE", ["MTU", "SYN"]),
        ("Explain Azure routing and AWS TGW", ["UDR", "appliance mode"]),
    ],
)
def test_knowledge(question, terms):
    for reply in (agent.chat_turn([], question), agent.run(prompt=question)):
        assert all(term in reply["content"] for term in terms)
        assert agent.NO_DATA not in str(reply)
        assert reply.get("references") or reply.get("examples")


ROUTE = "VRF default; destination CIDR 192.0.2.0/24; next hop 198.51.100.1; interface port1; metric 20; monitoring disabled"
FLOW = "source zone trust; source IP 192.0.2.1; destination zone outside; destination IP 198.51.100.1"
DESIGN = "business payments; PCI-DSS; AWS; Direct Connect; Panorama; active/passive"


@pytest.mark.parametrize(
    "first,answer,task",
    [
        (
            "Configure FortiGate BGP local ASN 64512",
            "peer ASN 64513; peer IP 192.0.2.2; interface port1; zone transit; advertised 198.51.100.0/24; accepted WAN_IN; BFD yes; graceful restart disabled",
            "bgp",
        ),
        ("Add Juniper SRX static route", ROUTE, "route"),
        (
            "Configure PAN-OS PBR",
            ROUTE + "; source zone trust; source IP 192.0.2.1",
            "pbr",
        ),
        (
            "Create PAN-OS DNAT",
            FLOW + "; translated IP 203.0.113.2:443; proxy ARP no; return route yes",
            "nat",
        ),
        (
            "Add Palo Alto security policy",
            FLOW
            + "; App-ID ssl; service port tcp/443; profile group strict; log forwarding SIEM; action allow",
            "policy",
        ),
        ("Architect a Palo Alto network", DESIGN, "design"),
        ("Provision a Palo Alto firewall", DESIGN, "provision"),
    ],
)
def test_discovery(first, answer, task):
    history = []
    opening = agent.chat_turn(history, first)
    assert opening["state"]["missing"] and "draft" not in opening
    assert "references" in agent.chat_turn(history, "What is BFD?")
    result = agent.chat_turn(history, answer)
    assert result["state"]["task"] == task
    assert not result["state"]["missing"]
    draft = result["draft"]
    for key in (
        "health",
        "terraform",
        "ansible",
        "rollback",
        "summary",
        "configuration_cli",
    ):
        assert draft[key]
    assert len(history) == 6


def test_corrections_and_task_switch():
    history = []
    agent.chat_turn(history, agent.SAMPLES["Configure BGP"])
    bad = agent.chat_turn(history, "peer IP 999.0.0.1")
    assert bad["state"]["missing"] == ["peer_ip"]
    reply = agent.chat_turn(history, "203.0.113.2")
    assert "203.0.113.2" in reply["draft"]["configuration_cli"]
    assert "peer_ip" not in agent.chat_turn(history, "Configure NAT")["state"]["params"]


def test_multiple_files_after_triage():
    history = []
    initial = agent.chat_turn(history, "BGP is down")
    assert initial["content"].count("?") == 4
    assert "site" not in agent.chat_turn(history, "site London")["state"]["missing"]
    result = agent.chat_turn(
        history,
        files=[
            ("one.log", b"[PAN-OS] action=allow"),
            ("two.txt", b"[AWS-WAF] action=BLOCK rule_id=test"),
        ],
    )
    assert agent.VERIFIED in result["content"]
    assert all(src in result["content"] for src in ["file 1", "file 2"])


@pytest.mark.parametrize(
    "text",
    [
        "403",
        "App blocked",
        "cannot reach Azure",
        "slow",
        "BGP reset",
        "rst",
        "NAT failing",
        "drop",
        "route timeout",
    ],
)
def test_symptoms(text):
    assert agent.NO_DATA in agent.chat_turn([], text)["content"]


@pytest.mark.parametrize("sample", agent.SAMPLES.values())
def test_samples(sample):
    result = agent.chat_turn([], sample)
    assert "report" in result or "draft" in result
