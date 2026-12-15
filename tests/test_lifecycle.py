import json
from pathlib import Path

import pytest
import yaml
from streamlit.testing.v1 import AppTest

from netsec_mcp.architect import (
    OPERATIONS,
    TARGETS,
    change_package,
    design,
    design_intake,
)
from netsec_mcp.changes import fingerprint, prepare_change, validate_request


@pytest.mark.parametrize(
    "platform,check",
    [
        ("Gaia", "cphaprob stat"),
        ("CloudGuard", "cphaprob stat"),
        ("PAN-OS", "show high-availability state"),
        ("FortiGate", "get system ha status"),
        ("SRX", "show chassis cluster status"),
        ("Zscaler", "systemctl status zpa-connector"),
    ],
)
@pytest.mark.parametrize("mode", OPERATIONS)
def test_review_outputs(mode, platform, check):
    draft = change_package(mode, platform, "Verify payment endpoint", kind="Route")
    assert check in draft["health"] and draft["health_url"].startswith("https://")
    assert draft["native_cli"] and draft["native_url"].startswith("https://")
    config = yaml.safe_load(draft["ansible"])[0]["vars"]["change"]
    assert config["requires_peer_review"] and config["requires_chg_approval"]
    assert config["intent_sha256"] in draft["terraform"]
    assert config["platform"] == platform and config["change_id"] == "UNASSIGNED"
    assert TARGETS[platform] in draft["summary"] and "< 5 min" in draft["summary"]
    if mode == OPERATIONS[0]:
        assert config["operation"] == "create" and "new path" in draft["rollback"][1]
    else:
        assert config["operation"] == "update" and "next hops" in draft["rollback"][0]
        assert "snapshot" in draft["rollback"][1]


def test_intake_and_bound_request():
    plan = design()
    intake = design_intake(
        plan, "Payment availability", ["GLBA", "SOX"], ["SD-WAN"], "Dual uplink"
    )
    assert "SD-WAN" in intake["topology"] and "Direct Connect" not in intake["topology"]
    assert "Dual uplink" in str(intake["traceability"]) and "SOX" in str(
        intake["traceability"]
    )
    assert all("Core / WAN" in row and "NetSec" in row for row in intake["raci"])
    draft = change_package(
        OPERATIONS[0], "PAN-OS", "Payment edge", "CHG123456", plan=plan, intake=intake
    )
    assert "set address" in draft["configuration_cli"]
    assert "deny-log" in draft["terraform"]
    request = prepare_change(
        plan,
        operation="create",
        location="AWS",
        device="edge",
        change_id="CHG123456",
        rollback="rb01",
        review_digest=fingerprint(draft),
    )
    validate_request(request)
    assert request["intent"]["review_sha256"] == fingerprint(draft)
    draft["intent"]["scope"] = "Different scope"
    assert request["intent"]["review_sha256"] != fingerprint(draft)


def test_scope_is_data():
    text = 'Change NAT for test ${file("private")} {{ lookup }}'
    draft = change_package(OPERATIONS[1], "PAN-OS", text, "CHG123456", kind="NAT")
    assert draft["native_cli"] == "show running nat-policy"
    assert "translated tuples" in draft["summary"]
    for key in ("native_cli", "terraform", "ansible"):
        assert "private" not in draft[key] and "lookup" not in draft[key]
    for invalid in ("INC123456", "CHGbad"):
        with pytest.raises(ValueError):
            change_package(OPERATIONS[1], "Gaia", text, invalid)
    with pytest.raises(ValueError):
        change_package(OPERATIONS[0], "Gaia", "  ")


def test_three_stage_modify(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ui = AppTest.from_file(
        str(Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"),
        default_timeout=30,
    ).run()
    assert ui.title[0].value == "NetSec Engineering Copilot"
    assert (
        ui.caption[0].value
        == "Multi-Vendor Firewall \u00b7 SASE \u00b7 WAF \u00b7 Financial GRC & GitOps Lifecycle"
    )
    assert not ui.tabs and ui.chat_input
    ui.text_input[0].set_value("CHG0001234").run()
    ui.chat_input[0].set_value("Configure Juniper SRX DNAT").run()
    assert not ui.get("download_button")
    ui.chat_input[0].set_value(
        "from partner 192.0.2.1 to outside 198.51.100.1; translated ip 203.0.113.5:8443; proxy arp yes; return route yes"
    ).run()
    assert not ui.exception and len(ui.get("download_button")) == 1
    assert "CHG0001234" in ui.text[-1].value
    assert json.loads(ui.json[0].value)["category"] == "nat"
    assert any("show chassis cluster status" in code.value for code in ui.code)
    next(b for b in ui.button if b.label == "Clear chat").click().run()
    assert not ui.get("download_button") and not ui.session_state.messages
