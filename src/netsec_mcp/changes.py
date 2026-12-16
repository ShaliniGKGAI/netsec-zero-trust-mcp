"""Generate review inputs only. Device IDs refer to the operator's inventory."""

import hashlib
import json
import re

from .architect import design, validate_architecture_plan


def fingerprint(value):
    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def prepare_change(
    plan,
    *,
    operation,
    device,
    location,
    change_id,
    rollback,
    current_revision="",
    review_digest=None,
):
    """Bind one proposed device operation to a reproducible design."""
    if operation not in ("create", "update"):
        raise ValueError("Choose create or update.")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", device):
        raise ValueError(
            "Use a device inventory alias with letters, numbers, hyphens or underscores."
        )
    for label, value in (
        ("change reference", change_id),
        ("rollback reference", rollback),
    ):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,95}", value):
            raise ValueError(f"Enter a valid {label}.")
    if operation == "update" and not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}", current_revision
    ):
        raise ValueError("An update requires the current inventory revision.")
    if operation == "create" and current_revision:
        raise ValueError("A new device cannot have an existing revision.")
    parent = None if plan["ipam"]["example"] else plan["ipam"]["parent_cidr"]
    expected = design(plan["profile"], plan["clouds"], plan["platforms"], parent)
    if any(plan.get(k) != v for k, v in expected.items()):
        raise ValueError("The design has changed. Regenerate it before review.")
    if location not in plan["placements"] or plan["missing_inspection"]:
        raise ValueError(
            "Assign inspection platforms to every selected location first."
        )
    for row in plan["matrix"]:
        review = validate_architecture_plan(
            plan, row["source"], row["destination"], row["dest_port"], True
        )
        if review["status"] != "PASS":
            raise ValueError("The proposed matrix failed the design check.")
    # Export segment identities, never example IPs, CLI strings or credentials.
    intent = {
        "profile": plan["profile"],
        "clouds": plan["clouds"],
        "platforms": plan["platforms"],
        "placements": plan["placements"],
        "rules": [
            {k: v for k, v in row.items() if k not in ("src_ip", "dest_ip")}
            for row in plan["matrix"]
        ],
        "default_action": "deny-log",
        "symmetric_return": True,
        "tgw_appliance_mode": "AWS" in plan["clouds"],
        "require_mtls": plan["profile"] in ("settlement", "sase"),
        "design_sha256": fingerprint(expected),
    }
    if parent is not None:
        intent["parent_cidr"] = parent
    if review_digest is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", review_digest) or not re.fullmatch(
            r"CHG[0-9]{6,12}", change_id
        ):
            raise ValueError("A review fingerprint and CHG reference are required.")
        intent["review_sha256"] = review_digest
    return {
        "schema_version": 1,
        "operation": operation,
        "device": device,
        "location": location,
        "platform": plan["placements"][location],
        "change_id": change_id,
        "rollback": rollback,
        "current_revision": current_revision,
        "intent": intent,
    }


def validate_request(request):
    """Rebuild the intent so edited or stale files cannot change the review scope."""
    intent = request["intent"]
    plan = design(
        intent["profile"],
        intent["clouds"],
        intent["platforms"],
        intent.get("parent_cidr"),
    )
    expected = prepare_change(
        plan,
        review_digest=intent.get("review_sha256"),
        **{
            key: request[key]
            for key in (
                "operation",
                "device",
                "location",
                "change_id",
                "rollback",
                "current_revision",
            )
        },
    )
    if fingerprint(request) != fingerprint(expected):
        raise ValueError("Request does not match the generated design.")
