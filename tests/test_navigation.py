from pathlib import Path
from xml.etree import ElementTree

import pytest
from streamlit.testing.v1 import AppTest

from netsec_mcp import agent, ui_graphics


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize(
    "command",
    ["go back", "cancel", "back", "menu", "reset", "start over", " GO  BACK "],
)
def test_exit_pending_intake(command):
    history = []
    result = agent.chat_turn(
        history, "ticket=CHG0001234 Configure FortiGate BGP local ASN 64512"
    )
    assert result["state"]["missing"]
    assert agent.chat_turn(history, command)["navigation"] == "menu"
    assert history == []
    fresh = agent.chat_turn(history, "Draft NAT")
    assert fresh["state"]["task"] == "nat"
    assert not fresh["state"]["params"]
    assert fresh["state"]["ticket"] == "UNASSIGNED"


def test_navigation_is_a_standalone_command():
    history = []
    agent.chat_turn(history, "Configure BGP")
    assert "playbook" in agent.chat_turn(history, "TCP reset")
    assert history
    result = agent.chat_turn(
        history, "reset", files=[("log.txt", b"[PAN-OS] action=deny")]
    )
    assert "report" in result


def test_menu_and_quick_launch():
    ui = AppTest.from_file(
        str(Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"),
        default_timeout=30,
    ).run()
    assert (
        not ui.sidebar.text_input and not ui.sidebar.multiselect and not ui.sidebar.json
    )
    salt = ui.session_state.guard.salt
    for label, task in [
        ("Configure BGP / WAN Routing", "bgp"),
        ("Draft NAT / Policy Change", "nat"),
        ("Troubleshoot & Packet RCA", "rca"),
        ("Hybrid AWS + Azure Design", "design"),
    ]:
        next(b for b in ui.sidebar.button if b.label == label).click().run()
        assert not ui.exception
        assert ui.session_state.messages[-1]["state"]["task"] == task
        assert len(ui.sidebar.button) == 5
    ui.chat_input[0].set_value("go back").run()
    assert not ui.exception and not ui.session_state.messages
    assert ui.session_state.guard.salt != salt
    assert len([b for b in ui.button if b.label.startswith("**")]) == 4


def test_offline_artwork():
    markup = ui_graphics.banner()
    assert len(ElementTree.fromstring(markup).findall(".//svg")) == 9
    assert len({ui_graphics.icon(k) for k in ("rca", "mesh", "nat", "bgp")}) == 4
    for svg in [markup, *(ui_graphics.icon(k) for k in ui_graphics.ICONS)]:
        assert not any(
            x in svg for x in ("http:", "https:", "href=", "<script", "<image")
        )
