import asyncio
import ipaddress
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from netsec_mcp import agent, grc_guard, server
from netsec_mcp.subnet_calc import (
    CALCULATOR,
    check_cidr_overlap,
    inspect_cidr,
    split_cidr,
)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def test_inspect_host_bits_and_reservations():
    data = inspect_cidr("198.51.100.35/26")
    assert data["network_address"] == "198.51.100.0"
    assert data["broadcast_address"] == "198.51.100.63"
    assert data["subnet_mask"] == "255.255.255.192"
    assert data["wildcard_mask"] == "0.0.0.63"
    assert data["total_addresses"] == 64
    assert data["usable_hosts"] == 62
    assert data["usable_range"] == "198.51.100.1 – 198.51.100.62"
    assert data["cloud_usable_hosts"] == 59
    assert data["cloud_usable_range"] == "198.51.100.4 – 198.51.100.62"


@pytest.mark.parametrize(
    "cidr",
    [
        "192.0.2.0/30",
        "192.0.2.0/31",
        "192.0.2.9/32",
        "2001:db8::/126",
        "2001:db8::/127",
        "2001:db8::1/128",
    ],
)
def test_tiny_ranges(cidr):
    hosts = list(ipaddress.ip_network(cidr).hosts())
    data = inspect_cidr(cidr)
    assert data["usable_hosts"] == len(hosts)
    assert data["usable_range"] == f"{hosts[0]} – {hosts[-1]}"
    assert data["cloud_usable_hosts"] == 0
    assert data["cloud_usable_range"] == "None"


def test_ipv6_without_enumeration():
    data = inspect_cidr("2001:db8::/64")
    assert data["broadcast_address"] is None
    assert data["last_address"] == "2001:db8::ffff:ffff:ffff:ffff"
    assert data["total_addresses"] == 2**64
    assert data["usable_hosts"] == 2**64 - 1
    assert data["cloud_usable_hosts"] == 2**64 - 5
    assert inspect_cidr("::/0")["total_addresses"] == 2**128
    with pytest.raises(ValueError, match="256"):
        split_cidr("::/0", 128)


def test_allocate():
    result = split_cidr("203.0.113.0/24", 26)
    assert result["subnet_count"] == 4
    assert [net["cidr"] for net in result["subnets"]] == [
        f"203.0.113.{x}/26" for x in (0, 64, 128, 192)
    ]
    assert all(net["cloud_usable_hosts"] == 59 for net in result["subnets"])
    assert "203.0.113.196 – 203.0.113.254" in result["markdown"]
    assert split_cidr("2001:db8::/62", 64)["subnet_count"] == 4


@pytest.mark.parametrize("target", [-1, 23, 24, 33, True])
def test_invalid_split(target):
    with pytest.raises(ValueError):
        split_cidr("192.0.2.0/24", target)


def test_comparisons():
    parent = "198.51.100.0/25"
    child = "198.51.100.64/26"
    assert check_cidr_overlap(parent, child)["contains"]
    assert check_cidr_overlap(child, parent)["contained_by"]
    assert check_cidr_overlap(parent, parent)["relationship"] == "Equal"
    assert not check_cidr_overlap(child, "198.51.100.128/25")["overlaps"]
    assert check_cidr_overlap("2001:db8::123", "2001:db8::/64")["contained_by"]
    assert not check_cidr_overlap("::/0", "0.0.0.0/0")["overlaps"]


def test_mcp_and_audit():
    blocks, structured = asyncio.run(
        server.mcp.call_tool("calculate_subnet", {"cidr": "2001:db8::/64"})
    )
    assert blocks and structured["total_addresses"] == 2**64
    with pytest.raises(ValueError):
        server.calculate_subnet("192.0.2.0/24", 26, "192.0.2.12")
    with pytest.raises(ValueError):
        server.calculate_subnet("fe80::1%zone/64")
    rows = grc_guard.verify()
    assert len(rows) == 3 and rows[0]["tool"] == "calculate_subnet"
    assert "2001:db8" not in str(rows)


@pytest.mark.parametrize(
    "query,expected",
    [
        ("subnet 198.51.100.0/26", "0.0.0.63"),
        ("split 203.0.113.0/24 into /26", "203.0.113.192/26"),
        ("check overlap 198.51.100.0/25 and 198.51.100.64/26", "A contains B"),
        ("Is 198.51.100.9 inside BGP prefix-list 198.51.100.0/24?", "A is inside B"),
        ("subnet 2001:db8:403::/64", "Not applicable to IPv6"),
    ],
)
def test_chat_and_cli(query, expected):
    for result in [agent.run(prompt=query), agent.chat_turn([], query)]:
        assert expected in result["table"]
        assert agent.NO_DATA not in result["content"]


def test_calculation_does_not_capture_incidents_or_intake():
    history = []
    initial = agent.chat_turn(history, "Configure BGP on FortiGate")
    assert initial["state"] == agent.chat_turn(history, "subnet 192.0.2.0/24")["state"]
    assert "playbook" in agent.chat_turn([], "Subnet 192.0.2.0/24 is down")
    assert "report" in agent.chat_turn(
        [], "subnet 192.0.2.0/24", files=[("a.log", b"action=deny")]
    )
    assert "calculation" not in agent.chat_turn([], "What is a subnet?")
    assert "valid" in agent.chat_turn([], "subnet 192.0.2.0/42")["content"]


def test_calculator_ui():
    ui = AppTest.from_file(
        str(Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"),
        default_timeout=30,
    ).run()
    next(
        button for button in ui.sidebar.button if button.label == CALCULATOR
    ).click().run()
    assert not ui.exception and any("0.0.0.63" in m.value for m in ui.markdown)
    ui.radio[0].set_value("Split").run()
    assert not ui.exception and any("198.51.100.48/28" in m.value for m in ui.markdown)
    ui.radio[0].set_value("Overlap").run()
    assert not ui.exception and any("A contains B" in m.value for m in ui.markdown)
    ui.chat_input[0].set_value("2001:db8::/64").run()
    assert "calculation" in ui.session_state.messages[-1]
    ui.chat_input[0].set_value("menu").run()
    assert not ui.session_state.messages and not ui.radio


def test_route_parameter_and_interleaved_calculation():
    messages = []
    agent.chat_turn(messages, "Configure PAN-OS static route")
    route = agent.chat_turn(messages, "destination CIDR 192.0.2.0/24")
    assert route["state"]["params"]["destination_cidr"] == "192.0.2.0/24"
    result = agent.chat_turn(messages, "split 192.0.2.0/24 into /26")
    assert result["calculation"]["subnet_count"] == 4
    assert result["state"] == route["state"]
    assert agent.chat_turn(messages, "metric 25")["state"]["params"]["metric"] == 25
