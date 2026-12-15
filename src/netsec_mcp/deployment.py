"""Protected runner only. Never imported by the UI or the MCP server."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess  # nosec B404
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .changes import fingerprint, validate_request


def check_plan(request, inventory, plan):
    """Restrict this change to approved addresses in a trusted Terraform root."""
    validate_request(request)
    target = inventory[request["device"]]
    if not isinstance(target["resources"], list) or not target["resources"]:
        raise ValueError("Explicit resource allowlist required")
    for key in ("location", "platform", "current_revision"):
        if target[key] != request[key]:
            raise ValueError(f"Inventory mismatch for {key}")
    if target["exists"] is not (request["operation"] == "update"):
        raise ValueError("Device existence conflicts with requested operation")
    if plan["variables"]["device_change"]["value"] != request:
        raise ValueError("Saved plan uses a different request")
    if (
        plan.get("errored") is not False
        or plan.get("applyable") is not True
        or plan.get("complete") is not True
        or plan.get("resource_drift")
        or plan.get("deferred_changes")
        or plan.get("action_invocations")
    ):
        raise ValueError(
            "Plan must be complete, applicable and free of drift or extra actions"
        )
    changed = []
    for row in plan["resource_changes"]:
        change = row["change"]
        actions = change["actions"]
        if row.get("previous_address") or change.get("importing"):
            raise ValueError("Moves and imports require separate review")
        if actions == ["no-op"] or (row["mode"] == "data" and actions == ["read"]):
            continue
        if (
            row["mode"] != "managed"
            or actions != [request["operation"]]
            or row["address"] not in target["resources"]
        ):
            raise ValueError(
                "Unexpected resource or action. Deletion and replacement are forbidden."
            )
        changed.append(row["address"])
    if not changed or (
        request["operation"] == "create" and target["primary_resource"] not in changed
    ):
        raise ValueError("No matching device change")
    return sorted(changed)


def authorize(release, proofs, policy, now):
    """Both independent attestations bind the exact release and change window."""
    signer_ids = {release["author"]}
    keys = set()
    if not release["author"] or not release["environment"] or not release["commit"]:
        raise ValueError("Missing trusted release metadata")
    start = datetime.fromisoformat(release["start"])
    end = datetime.fromisoformat(release["end"])
    if not start <= now < end:
        raise ValueError("Outside approved change window")
    for role in ("peer", "approver"):
        proof = proofs[role]
        identity = proof["id"]
        if not identity or identity in signer_ids:
            raise ValueError("Author, peer and approver must be distinct")
        raw = bytes.fromhex(policy[role][identity])
        if raw in keys:
            raise ValueError("Independent signing keys required")
        keys.add(raw)
        signer_ids.add(identity)
        statement = {"role": role, "id": identity, "release": release}
        if role == "approver":
            statement["peer"] = proofs["peer"]
        signed = fingerprint(statement)
        try:
            Ed25519PublicKey.from_public_bytes(raw).verify(
                bytes.fromhex(proof["signature"]), signed.encode("ascii")
            )
        except InvalidSignature as exc:
            raise ValueError("Invalid or stale approval") from exc


def terraform(*args):
    binary = shutil.which("terraform")
    if not binary:
        raise RuntimeError("Terraform is required on the protected runner.")
    # Fixed operations and generated local paths. Never interpolate device input into commands.
    return subprocess.run(
        [binary, *args],
        check=True,
        capture_output=True,
        env={
            k: v
            for k, v in os.environ.items()
            if not k.upper().startswith("TF_CLI_ARGS")
        },
    ).stdout  # nosec B603


def read(path):
    return Path(path).read_bytes()


def run(args):
    request = json.loads(read(args.request))
    inventory = json.loads(read(os.environ["NETSEC_INVENTORY"]))
    validate_request(request)
    with tempfile.TemporaryDirectory() as folder:
        saved = Path(folder) / "review.tfplan"
        if args.command == "plan":
            variables = Path(folder) / "input.tfvars.json"
            variables.write_text(
                json.dumps({"device_change": request}), encoding="utf8"
            )
            terraform("plan", "-input=false", f"-var-file={variables}", f"-out={saved}")
        else:
            saved.write_bytes(read(args.plan))
        content = saved.read_bytes()
        release = {
            "request_sha256": fingerprint(request),
            "plan_sha256": hashlib.sha256(content).hexdigest(),
            "inventory_sha256": fingerprint(inventory),
            "environment": os.environ["NETSEC_ENVIRONMENT"],
            "commit": os.environ["NETSEC_COMMIT"],
            "author": os.environ["NETSEC_AUTHOR"],
            "start": args.start,
            "end": args.end,
        }
        if args.command == "apply":
            proofs = json.loads(read(args.approvals))
            policy = json.loads(read(os.environ["NETSEC_REVIEW_KEYS"]))
            authorize(release, proofs, policy, datetime.now(UTC))
        summary = json.loads(terraform("show", "-json", str(saved)))
        resources = check_plan(request, inventory, summary)
        if args.command == "plan":
            fd = os.open(
                args.plan,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                0o600,
            )
            with os.fdopen(fd, "wb") as f:
                f.write(content)
            return {
                "status": "PENDING_REVIEW",
                "release": release,
                "resources": resources,
            }
        authorize(release, proofs, policy, datetime.now(UTC))
        terraform("apply", "-input=false", str(saved))
        return {
            "status": "APPLIED",
            "release": release,
            "resources": resources,
            "peer": proofs["peer"]["id"],
            "approver": proofs["approver"]["id"],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "apply"))
    parser.add_argument("--request", required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--start", required=True)
    parser.add_argument("--end", required=True)
    parser.add_argument("--approvals")
    args = parser.parse_args()
    if args.command == "apply" and not args.approvals:
        parser.error("Signed approvals are required")
    try:
        print(json.dumps(run(args), indent=2))
    except (
        KeyError,
        ValueError,
        TypeError,
        OSError,
        RuntimeError,
        subprocess.CalledProcessError,
    ) as exc:
        parser.exit(
            1,
            f"Device change stopped ({type(exc).__name__}). Check protected runner inputs, plan and approvals.\n",
        )


if __name__ == "__main__":
    main()
