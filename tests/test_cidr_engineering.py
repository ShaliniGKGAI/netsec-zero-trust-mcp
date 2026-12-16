"""Cross-workflow checks for the shared subnet calculator."""

import ipaddress

import pytest

from netsec_mcp import agent, architect, grc_guard, server
from netsec_mcp.changes import prepare_change, validate_request


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize(
    "source,block,label",
    [
        ("198.51.100.79", "198.51.100.0/26", "CIDR mismatch"),
        ("198.51.100.7", "198.51.100.0/26", "IP inside CIDR"),
        ("2001:db8::/48", "2001:db8::/64", "CIDR overlap"),
    ],
)
def test_masked_automatic_findings(source, block, label):
    prompt = f"Troubleshoot src={source} permitted={block} action=deny"
    history = []
    chat = agent.chat_turn(history, prompt)
    cli = agent.run(prompt=prompt)
    for result in (chat["report"], cli):
        findings = result["RCA"]["3 Diagnosis"]
        assert label in findings and "line 1" in findings and "IP_TOKEN_" in findings
    for value in (history, cli, grc_guard.verify()):
        assert source not in str(value) and block not in str(value)


def test_check_combines_prompt_and_upload():
    prompt = "Troubleshoot 192.0.2.99"
    log = b"action=deny\nallowed=192.0.2.0/26"
    for result in (
        agent.run(prompt=prompt, name="a.log", data=log),
        agent.chat_turn([], prompt, files=[("a.log", log)])["report"],
    ):
        diagnosis = result["RCA"]["3 Diagnosis"]
        assert "CIDR mismatch" in diagnosis and "line 2" in diagnosis
        assert "192.0.2." not in str(result)


def test_math_does_not_establish_a_cause():
    result = agent.chat_turn(
        [], "Troubleshoot VPC 198.51.100.0/24 and VNet 198.51.100.64/26"
    )
    assert "CIDR overlap" in result["content"] and agent.NO_DATA in result["content"]
    assert "Terraform" not in result["report"]


def test_design_zone_ipam_and_bound_request():
    result = agent.chat_turn(
        [], agent.SAMPLES["Design a hybrid network"] + "; parent CIDR 203.0.113.0/24"
    )
    plan = result["plan"]
    zones = plan["ipam"]["zones"]
    assert not plan["ipam"]["example"]
    assert [r["zone"] for r in zones] == ["CDE", "Transit", "App", "DB"]
    assert [r["cidr"] for r in zones] == [
        f"203.0.113.{i}/26" for i in (0, 64, 128, 192)
    ]
    assert all(r["cloud_usable_hosts"] == 59 for r in zones)
    assert "203.0.113.196" in zones[3]["cloud_usable_range"]
    assert "203.0.113.255" in zones[3]["cloud_reserved"]
    assert ipaddress.ip_address(
        plan["segments"]["Application"]
    ) in ipaddress.ip_network(zones[2]["cidr"])
    assert result["draft"]["ipam"] == plan["ipam"]
    request = prepare_change(
        plan,
        operation="create",
        device="edge",
        location="AWS",
        change_id="CHG0001234",
        rollback="rb1",
    )
    validate_request(request)
    request["intent"]["parent_cidr"] = "192.0.2.0/24"
    with pytest.raises(ValueError):
        validate_request(request)


def test_ipam_inputs():
    assert architect.design()["ipam"]["example"]
    plan = server.design_security_architecture(parent_cidr="2001:db8::/62")
    assert plan["ipam"]["zones"][2]["cidr"] == "2001:db8:0:2::/64"
    with pytest.raises(ValueError):
        architect.design(parent_cidr="192.0.2.0/28")


@pytest.mark.parametrize(
    "prompt,check",
    [
        (
            "Configure Juniper SRX static route; VRF default; destination CIDR 192.0.2.0/26; next hop 198.51.100.1; interface port1; metric 20; monitoring disabled; interface CIDR 198.51.100.0/24",
            "next_hop in interface_cidr: usable",
        ),
        (
            agent.SAMPLES["Configure BGP"].replace("EXPORT_APP", "203.0.113.0/26")
            + "; interface CIDR 198.51.100.0/24",
            "peer_ip in interface_cidr: mismatch",
        ),
        (
            agent.SAMPLES["Draft a NAT change"] + "; NAT pool 203.0.113.0/26",
            "translated_ip in nat_pool: usable",
        ),
        (
            "Create PAN-OS security policy; source zone trust; source CIDR 192.0.2.0/26; destination zone app; destination CIDR 192.0.2.0/25; App-ID ssl; service port tcp/443; profile group strict; log forwarding SIEM; action allow",
            "A is inside B",
        ),
    ],
)
def test_cidr_summary_in_device_drafts(prompt, check):
    result = agent.chat_turn([], prompt)
    assert "CIDR & Wildcard Validation Summary" in result["content"]
    validation = result["draft"]["cidr_validation"]
    assert "255.255.255.192" in validation["markdown"]
    assert "0.0.0.63" in validation["markdown"]
    assert check in str(validation["checks"])
