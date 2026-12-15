from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from netsec_mcp.architect import (
    CLOUDS,
    PLATFORMS,
    PROFILES,
    design,
    validate_architecture_plan,
)
from netsec_mcp.server import design_security_architecture


def test_hybrid_proposal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    plan = design_security_architecture(
        "corporate", CLOUDS[:3], list(PLATFORMS.values())[:2]
    )
    assert plan["platforms"] == ["Gaia", "PAN-OS"]
    for term in (
        "Check Point Gaia",
        "Direct Connect",
        "Transit Gateway",
        "VM-Series",
        "ExpressRoute",
        "Hub VNet",
    ):
        assert term in plan["topology"]
    assert "GCP" not in plan["topology"]
    assert "mgmt_cli add host" in plan["cli"]
    assert "set address" in plan["cli"]
    for term in ("Appliance Mode", "0.0.0.0/0", "BGP", "MED"):
        assert term in str(plan["routing"])


def test_cloud_specific():
    d = design("cde", ["Azure", "GCP"], ["Check Point CloudGuard", "Juniper SRX"])
    assert "Azure Hub VNet -> Check Point CloudGuard" in d["topology"]
    assert "GCP" in d["topology"]
    assert "Direct Connect" not in d["topology"] and "AWS" not in d["topology"]
    assert "set address" not in d["cli"]
    r = validate_architecture_plan(
        d, "CDE", "PCI-DB", 5432, True, tgw_appliance_mode=False
    )
    assert r["status"] == "PASS" and "AWS CLI" not in r["commands"]


@pytest.mark.parametrize("profile", PROFILES)
def test_policy(profile):
    plan = design(profile)
    for row in plan["matrix"]:
        args = [plan, row["source"], row["destination"], row["dest_port"]]
        review = validate_architecture_plan(*args, True)
        assert review["status"] == "PASS"
        assert row["dest_ip"] in review["commands"]["PAN-OS 11.1 operational"]
        assert all("add host" not in cmd for cmd in review["commands"].values())
        assert validate_architecture_plan(*args, False)["status"] == "FAIL"
        assert (
            validate_architecture_plan(*args, True, tgw_appliance_mode=False)["status"]
            == "FAIL"
        )
        assert (
            validate_architecture_plan(
                plan, row["source"], row["destination"], 22, True
            )["status"]
            == "FAIL"
        )


def test_guardrail_overrides_accidental_allow():
    plan = design()
    row = plan["matrix"][1]
    row.update(source="Corporate Users", src_ip=plan["segments"]["Corporate Users"])
    r = validate_architecture_plan(
        plan, "Corporate Users", "PCI-DB", 5432, False, tgw_appliance_mode=False
    )
    assert r["status"] == "FAIL" and len(r["reasons"]) == 3
    assert "PCI-DSS" in str(r["reasons"])
    assert "ApplianceModeSupport" in r["commands"]["AWS CLI"]


def test_invalid():
    with pytest.raises(ValueError):
        design("corporate", [], ["Gaia"])
    with pytest.raises(ValueError):
        design("corporate", ["AWS"], [])
    with pytest.raises(ValueError):
        validate_architecture_plan(
            design(), "Corporate Users", "Application", 65536, True
        )


def test_plan_survives_flow_check():
    path = Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"
    ui = AppTest.from_file(str(path), default_timeout=25).run()

    def click(label):
        next(button for button in ui.button if button.label == label).click().run()
        assert not ui.exception

    click("Design a hybrid network")
    ui.chat_input[0].set_value(
        "Check flow Corporate Users to Application port 443, symmetric yes"
    ).run()
    assert "PASS" in ui.text[-1].value
    ui.chat_input[0].set_value(
        "Check flow Corporate Users to Application port 443, symmetric yes, appliance no"
    ).run()
    assert "FAIL" in ui.text[-1].value
    assert not ui.exception and any("PCI-DB" in c.value for c in ui.code)


def test_no_inspector_is_not_a_pass():
    plan = design("sase", ["AWS"], ["Zscaler"])
    assert plan["missing_inspection"] == ["AWS"]
    assert (
        validate_architecture_plan(plan, "Private Connector", "Partner API", 443, True)[
            "status"
        ]
        == "FAIL"
    )


def test_settlement_restricts_egress():
    plan = design("settlement")
    result = validate_architecture_plan(
        plan, "Settlement", "Corporate Users", 443, True
    )
    assert result["status"] == "FAIL" and "egress" in str(result["reasons"])
