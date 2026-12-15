import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from streamlit.testing.v1 import AppTest

from netsec_mcp import deployment
from netsec_mcp.architect import design
from netsec_mcp.changes import fingerprint, prepare_change, validate_request


def request_for(op="create", revision=""):
    return prepare_change(
        design(),
        operation=op,
        device="edge",
        change_id="CHG0012345",
        location="AWS",
        rollback="RB-01",
        current_revision=revision,
    )


def test_change():
    r = request_for()
    assert r["platform"] == "PAN-OS" and "203.0.113." not in str(r)
    r["intent"]["rules"][0]["dest_port"] = 22
    with pytest.raises(ValueError):
        validate_request(r)
    with pytest.raises(ValueError):
        request_for("update")
    with pytest.raises(ValueError):
        request_for("delete")


def records(r):
    inventory = {
        "edge": {
            "platform": "PAN-OS",
            "location": "AWS",
            "exists": r["operation"] == "update",
            "current_revision": r["current_revision"],
            "primary_resource": "terraform_data.edge",
            "resources": ["terraform_data.edge"],
        }
    }
    plan = {
        "variables": {"device_change": {"value": r}},
        "applyable": True,
        "complete": True,
        "errored": False,
        "resource_changes": [
            {
                "address": "terraform_data.edge",
                "mode": "managed",
                "change": {"actions": [r["operation"]]},
            }
        ],
    }
    return inventory, plan


@pytest.mark.parametrize(
    "actions",
    [["delete"], ["delete", "create"], ["create", "delete"], ["update"], ["no-op"]],
)
def test_unsafe_plan(actions):
    r = request_for()
    inv, plan = records(r)
    plan["resource_changes"][0]["change"]["actions"] = actions
    with pytest.raises(ValueError):
        deployment.check_plan(r, inv, plan)


def test_update_revision():
    r = request_for("update", "v2")
    inv, plan = records(r)
    assert deployment.check_plan(r, inv, plan) == ["terraform_data.edge"]
    inv["edge"]["current_revision"] = "v3"
    with pytest.raises(ValueError):
        deployment.check_plan(r, inv, plan)


def sign(release):
    keys = {}
    proofs = {}
    for role, identity in (("peer", "reviewer"), ("approver", "manager")):
        key = Ed25519PrivateKey.generate()
        keys[role] = {identity: key.public_key().public_bytes_raw().hex()}
        statement = {"role": role, "id": identity, "release": release}
        if role == "approver":
            statement["peer"] = proofs["peer"]
        challenge = fingerprint(statement)
        proofs[role] = {
            "id": identity,
            "signature": key.sign(challenge.encode("ascii")).hex(),
        }
    return keys, proofs


@pytest.mark.parametrize("operation", ["create", "update"])
def test_protected_runner(tmp_path, monkeypatch, operation):
    monkeypatch.chdir(tmp_path)
    r = request_for(operation, "revision1" if operation == "update" else "")
    inventory, plan = records(r)
    Path("request.json").write_text(json.dumps(r))
    Path("inventory.json").write_text(json.dumps(inventory))
    for name, value in {
        "AUTHOR": "author",
        "REVIEW_KEYS": "keys.json",
        "INVENTORY": "inventory.json",
        "ENVIRONMENT": "test",
        "COMMIT": "reference",
    }.items():
        monkeypatch.setenv("NETSEC_" + name, value)
    now = datetime.now(UTC)
    args = SimpleNamespace(
        request="request.json",
        command="plan",
        plan="test.tfplan",
        start=(now - timedelta(minutes=1)).isoformat(),
        end=(now + timedelta(minutes=10)).isoformat(),
        approvals="proofs.json",
    )
    applied = []

    def tf(action, *params):
        if action == "plan":
            Path(params[-1].removeprefix("-out=")).write_bytes(b"saved")
        elif action == "show":
            return json.dumps(plan).encode()
        else:
            assert action == "apply"
            applied.append(Path(params[-1]).read_bytes())

    monkeypatch.setattr(deployment, "terraform", tf)
    output = deployment.run(args)
    assert output["status"] == "PENDING_REVIEW" and applied == []
    release = output["release"]
    keys, proofs = sign(release)
    args.command = "apply"
    Path("keys.json").write_text(json.dumps(keys))
    with pytest.raises(FileNotFoundError):
        deployment.run(args)
    Path("proofs.json").write_text(json.dumps(proofs))
    with pytest.raises(ValueError):
        deployment.authorize(release, proofs, keys, now + timedelta(hours=2))
    with pytest.raises(ValueError):
        deployment.authorize(dict(release, author="reviewer"), proofs, keys, now)
    with pytest.raises(ValueError):
        deployment.authorize(release, dict(proofs, approver=proofs["peer"]), keys, now)
    Path(args.plan).write_bytes(b"changed")
    with pytest.raises(ValueError):
        deployment.run(args)
    assert applied == []
    Path(args.plan).write_bytes(b"saved")
    assert deployment.run(args)["status"] == "APPLIED"
    assert applied == [b"saved"]


def test_request_ui(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ui = AppTest.from_file(
        str(Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"),
        default_timeout=30,
    ).run()
    ui.text_input[0].set_value("CHG0001234").run()
    next(b for b in ui.button if b.label == "Design a hybrid network").click().run()
    ui.chat_input[0].set_value(
        "Prepare request device=edge location=AWS rollback=rb1"
    ).run()
    assert not ui.exception and len(ui.get("download_button")) == 2
    assert "Pending peer review" in ui.text[-1].value


def test_real_saved_plan_without_apply(tmp_path, monkeypatch):
    import shutil

    if shutil.which("terraform") is None:
        pytest.skip("Terraform not installed")
    monkeypatch.chdir(tmp_path)
    r = request_for()
    inventory, _ = records(r)
    Path("inventory.json").write_text(json.dumps(inventory))
    Path("request.json").write_text(json.dumps(r))
    Path("main.tf").write_text(
        'variable "device_change" { type = any }\nresource "terraform_data" "edge" { input = var.device_change }\n'
    )
    for name, value in {
        "AUTHOR": "author",
        "INVENTORY": "inventory.json",
        "ENVIRONMENT": "test",
        "COMMIT": "reference",
    }.items():
        monkeypatch.setenv("NETSEC_" + name, value)
    args = SimpleNamespace(
        request="request.json",
        command="plan",
        plan="saved.tfplan",
        start="2026-01-01T00:00:00Z",
        end="2026-01-01T01:00:00Z",
    )
    outcome = deployment.run(args)
    assert outcome["status"] == "PENDING_REVIEW"
    assert outcome["resources"] == ["terraform_data.edge"]
    assert not Path("terraform.tfstate").exists()
