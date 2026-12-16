"""Proposal-only network design and deterministic segment review."""

import json
from ipaddress import ip_network

from .subnet_calc import inspect_cidr, split_cidr

DC = "On-Premises Corporate DC"
CLOUDS = ["AWS", "Azure", DC, "GCP"]
PLATFORMS = {
    "Gaia": "Check Point (Gaia)",
    "PAN-OS": "Palo Alto (PAN-OS)",
    "CloudGuard": "Check Point CloudGuard",
    "FortiGate": "Fortinet (FortiGate)",
    "SRX": "Juniper SRX",
    "Zscaler": "Zscaler ZIA/ZPA",
}
CLI = tuple(PLATFORMS)
# Label, ingress, service, downstream segment, downstream port.
PROFILES = {
    "corporate": (
        "Corporate Hybrid Network (AWS + Azure)",
        "Corporate Users",
        "Application",
        "PCI-DB",
        5432,
    ),
    "cde": (
        "PCI-DSS v4.0 Cardholder Data Environment (CDE)",
        "WAF",
        "CDE",
        "PCI-DB",
        5432,
    ),
    "settlement": (
        "Payment / Settlement Gateway Enclave",
        "WAF",
        "Settlement",
        "Clearing",
        443,
    ),
    "sase": (
        "Enterprise Zero Trust SASE",
        "Private Connector",
        "Partner API",
        "Partner Origin",
        443,
    ),
}

PAN_DOC = "https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-1-"
REFERENCES = {
    "PAN-OS 11.1 configuration": PAN_DOC + "configure-cli-command-hierarchy",
    "PAN-OS 11.1 operational": PAN_DOC + "cli-ops-command-hierarchy",
    "Check Point Management API": "https://sc1.checkpoint.com/documents/latest/APIs/index.html",
    "Check Point R81.20 logs": "https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_LoggingAndMonitoring_AdminGuide/Content/Topics-LMG/API-for-Logs.htm",
    "TGW appliance mode": "https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html",
    "AWS CLI": "https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-transit-gateway-vpc-attachments.html",
    "Direct Connect BGP": "https://docs.aws.amazon.com/directconnect/latest/UserGuide/routing-and-bgp.html",
    "Azure routes": "https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview",
    "Azure CLI": "https://learn.microsoft.com/en-us/cli/azure/network/route-table",
    "GCP routes": "https://docs.cloud.google.com/vpc/docs/using-routes",
    "FortiOS 7.4.8": "https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/221343",
    "Junos route lookup": "https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-route-exact.html",
    "PCI segmentation": "https://www.pcisecuritystandards.org/documents/Guidance-PCI-DSS-Scoping-and-Segmentation_v1.pdf",
}


def _selection(values, choices):
    items = [values] if isinstance(values, str) else values
    if not items or any(value not in choices for value in items):
        raise ValueError("Select supported clouds and platforms.")
    return list(dict.fromkeys(items))


def _topology(clouds, platforms, profile):
    missing = []
    placements = {}

    def role(location):
        priority = {
            DC: ("Gaia", "SRX", "FortiGate", "PAN-OS"),
            "AWS": ("PAN-OS", "CloudGuard", "FortiGate", "SRX"),
            "Azure": ("CloudGuard", "PAN-OS", "FortiGate", "SRX"),
            "GCP": ("FortiGate", "PAN-OS", "CloudGuard", "SRX"),
        }[location]
        labels = {
            "Gaia": "Check Point Gaia",
            "CloudGuard": "Check Point CloudGuard",
            "PAN-OS": "Palo Alto VM-Series (PAN-OS)"
            if location != DC
            else "Palo Alto PAN-OS",
            "SRX": "Juniper SRX",
            "FortiGate": "FortiGate",
        }
        for key in priority:
            if key in platforms:
                placements[location] = key
                return labels[key]
        missing.append(location)
        return "NGFW placement required"

    lines = []
    if "Zscaler" in platforms:
        lines.append("Users -> ZIA (Internet) / ZPA (private apps)")
    elif profile == "sase" and "PAN-OS" in platforms:
        lines.append(
            "Partner -> Prisma Access (optional separate service) -> private access"
        )
    if DC in clouds:
        lines.append(f"On-Premises Corporate DC -> {role(DC)} Perimeter/Core")
    if "AWS" in clouds:
        lines.append(
            ("  +-- Direct Connect -> DX gateway -> " if DC in clouds else "")
            + f"AWS Transit Gateway -> {role('AWS')} -> VPCs"
        )
    if "Azure" in clouds:
        lines.append(
            ("  +-- ExpressRoute -> " if DC in clouds else "")
            + f"Azure Hub VNet -> {role('Azure')} -> spokes"
        )
    if "GCP" in clouds:
        lines.append(
            ("  +-- Cloud Interconnect -> " if DC in clouds else "")
            + f"GCP transit VPC -> {role('GCP')} -> workloads"
        )
    _, src, app, dst, port = PROFILES[profile]
    lines.append(f"{src} -> NGFW -> {app}:443 -> segmentation NGFW -> {dst}:{port}")
    if profile == "settlement":
        lines.append("Clearing endpoint: clearing.example.com (mTLS only)")
    return "\n".join(lines), missing, placements


def _routing(clouds):
    notes = []
    if "AWS" in clouds:
        notes.append(
            "Enable TGW Appliance Mode on the inspection VPC attachment. Check forward and reverse TGW tables through the same inspection VPC."
        )
    if "Azure" in clouds:
        notes.append(
            "For inspected spoke egress set UDR 0.0.0.0/0 to the NVA virtual appliance IP. Check more-specific prefixes, IP forwarding and reverse UDRs."
        )
    if "GCP" in clouds:
        notes.append(
            "Review Cloud Router advertisements and effective VPC routes in both directions."
        )
    if len(clouds) > 1:
        notes.append(
            "Align BGP path preference in both directions. Review AS-path prepending and MED where peers honor them. Test failover and failback."
        )
    notes.append("Verify both directions traverse the same stateful inspection path.")
    return notes


def zone_ipam(parent_cidr=None):
    """Propose four equally sized allocations with space for cloud reservations."""
    parent = ip_network(
        inspect_cidr(parent_cidr if parent_cidr is not None else "192.0.2.0/24")["cidr"]
    )
    if parent.num_addresses < 32:
        raise ValueError(
            "Allocate at least 32 addresses for four zones and cloud reservations."
        )
    split = split_cidr(str(parent), parent.prefixlen + 2)
    zones = []
    for label, row in zip(
        ("CDE", "Transit", "App", "DB"), split["subnets"], strict=True
    ):
        net = ip_network(row["cidr"])
        zones.append(
            {
                "zone": label,
                **row,
                "cloud_reserved": f"{net.network_address} - {net.network_address + 3}, {net.broadcast_address}",
            }
        )
    return {"parent_cidr": str(parent), "example": parent_cidr is None, "zones": zones}


def design(profile="corporate", cloud="Hybrid", vendor=None, parent_cidr=None):
    if profile not in PROFILES:
        raise ValueError("Unknown pattern")
    clouds = _selection(CLOUDS[:3] if cloud == "Hybrid" else cloud, CLOUDS)
    names = {v: k for k, v in PLATFORMS.items()}
    selected = _selection(CLI[:2] if vendor is None else vendor, [*CLI, *names])
    platforms = list(dict.fromkeys(names.get(p, p) for p in selected))
    label, src, app, dst, port = PROFILES[profile]
    ipam = zone_ipam(parent_cidr)
    hosts = {
        row["zone"]: str(ip_network(row["cidr"]).network_address + 4)
        for row in ipam["zones"]
    }
    addresses = {
        src: hosts["Transit"],
        app: hosts["CDE" if profile == "cde" else "App"],
        dst: hosts["DB"],
    }
    addresses.setdefault("Corporate Users", hosts["Transit"])
    addresses.setdefault("PCI-DB", hosts["DB"])
    rows = [
        {
            "source": a,
            "destination": b,
            "src_ip": addresses[a],
            "dest_ip": addresses[b],
            "src_port": "49152-65535",
            "dest_port": p,
            "protocol": "tcp",
            "action": "allow",
        }
        for a, b, p in [(src, app, 443), (app, dst, port)]
    ]
    controls = [
        "Default deny and log. Only the approved application tier may initiate PCI-DB sessions. Keep customer data out of decision logs.",
        "Use active/passive HA with state and configuration sync where supported. Verify route withdrawal and session continuity.",
        "Require mTLS for partner and settlement traffic. Allow SSL inspection bypass only for an approved endpoint with owner and expiry. Keep peer validation enabled.",
    ]
    if profile == "sase":
        controls.append(
            "Require partner identity, device posture and per-application authorization."
        )
    if profile == "settlement":
        controls.append(
            "Restrict settlement egress to the approved clearing endpoint on TCP 443."
        )
    topology, missing, placements = _topology(clouds, platforms, profile)
    baseline = {}
    ipv4 = ":" not in addresses[app]
    if ipv4 and "PAN-OS" in platforms:
        baseline["PAN-OS 11.1 configuration mode"] = (
            f"set address review-app ip-netmask {addresses[app]}/32"
        )
    if ipv4 and {"Gaia", "CloudGuard"}.intersection(platforms):
        baseline["Check Point Management API (R81.20)"] = (
            f"mgmt_cli add host name review-app ip-address {addresses[app]}"
        )
    policy = {
        "profile": profile,
        "clouds": clouds,
        "platforms": platforms,
        "rules": rows,
        "default_action": "deny-log",
        "tgw_appliance_mode": "AWS" in clouds,
        "require_mtls": profile in {"settlement", "sase"},
    }
    fields = "\n".join(
        f"    {key} = {json.dumps(value)}"
        for key, value in policy.items()
        if key != "rules"
    )
    rules = ",\n".join("      " + json.dumps(row) for row in rows)
    hcl = (
        "locals {\n  inspection = "
        + "{\n"
        + fields
        + "\n    rules = [\n"
        + rules
        + '\n    ]\n  }\n}\noutput "review" {\n  value = local.inspection\n}'
    )
    return {
        "standard": label,
        "ipam": ipam,
        "profile": profile,
        "clouds": clouds,
        "platforms": platforms,
        "topology": topology,
        "missing_inspection": missing,
        "placements": placements,
        "routing": _routing(clouds),
        "matrix": rows,
        "segments": addresses,
        "controls": controls,
        "baseline": baseline,
        "cli": "\n".join(baseline.values())
        or "No verified device template for this selection.",
        "terraform": hcl,
        "ansible": "- hosts: localhost\n  gather_facts: false\n  vars:\n    inspection: "
        + json.dumps(policy)
        + "\n  tasks:\n    - name: Check default deny\n      ansible.builtin.assert:\n        that:\n          - inspection.default_action == 'deny-log'",
        "references": REFERENCES,
    }


def validate_architecture_plan(
    plan,
    source_segment,
    destination_segment,
    port,
    symmetric_return_enabled,
    *,
    tgw_appliance_mode=True,
):
    """Check proposed TCP initiation between example endpoints. No device access."""
    addresses = plan["segments"]
    if source_segment not in addresses or destination_segment not in addresses:
        raise ValueError("Select segments from the generated plan.")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Port must be an integer from 1 to 65535.")
    src, dst = addresses[source_segment], addresses[destination_segment]
    match = next(
        (
            i
            for i, row in enumerate(plan["matrix"])
            if row["source"] == source_segment
            and row["destination"] == destination_segment
            and row["src_ip"] == src
            and row["dest_ip"] == dst
            and row["src_port"] == "49152-65535"
            and row["dest_port"] == port
            and row["protocol"] == "tcp"
            and row["action"] == "allow"
        ),
        None,
    )
    reasons = [
        f"Missing inspection platform for {site}."
        for site in plan["missing_inspection"]
    ]
    if symmetric_return_enabled is not True:
        reasons.append(
            "Symmetric return disabled. Stateful inspection requires the reverse path through the same inspection point."
        )
    clouds = plan["clouds"]
    platforms = plan["platforms"]
    if "AWS" in clouds and tgw_appliance_mode is not True:
        reasons.append(
            "TGW Appliance Mode disabled on the proposed AWS inspection attachment. Risk of asymmetric drops."
        )
    if destination_segment == "PCI-DB" and (
        source_segment not in {"CDE", "Application"} or port != 5432
    ):
        reasons.append(
            "PCI-DSS segmentation design rejects direct PCI-DB access outside the approved application flow."
        )
    if source_segment == "Settlement" and (
        destination_segment != "Clearing" or port != 443
    ):
        reasons.append(
            "Settlement egress is restricted to the approved clearing endpoint over TCP 443."
        )
    if match is None:
        reasons.append(
            "No matching TCP allow row in the generated matrix. Default deny."
        )
    commands = {}
    if "AWS" in clouds:
        commands["AWS CLI"] = (
            'aws ec2 describe-transit-gateway-vpc-attachments --query "TransitGatewayVpcAttachments[].[TransitGatewayAttachmentId,VpcId,Options.ApplianceModeSupport]"'
        )
    if "Azure" in clouds:
        commands["Azure CLI"] = "az network route-table list"
    if "GCP" in clouds:
        commands["GCP routes"] = "gcloud compute routes list"
    if "PAN-OS" in platforms:
        commands["PAN-OS 11.1 operational"] = (
            f"test security-policy-match source {src} source-port 49152 destination {dst} destination-port {port} protocol 6"
        )
    if {"Gaia", "CloudGuard"}.intersection(platforms):
        commands["Check Point R81.20 logs"] = (
            "mgmt_cli show-logs new-query.time-frame last-hour new-query.max-logs-per-request 50"
        )
    if "FortiGate" in platforms:
        commands["FortiOS 7.4.8"] = "get router info routing-table all"
    if "SRX" in platforms and ":" not in dst:
        commands["Junos route lookup"] = f"show route exact {dst}/32"
    status = "FAIL" if reasons else "PASS"
    if not reasons:
        reasons.append(
            f"TCP {port} matches matrix[{match}] and the proposed return path is symmetric."
        )
    return {
        "status": status,
        "reasons": reasons,
        "matched_row": match,
        "commands": commands,
    }


# Review metadata is distinct from discovered inventory or observed device state.
TRANSPORTS = ["Direct Connect", "ExpressRoute", "SD-WAN"]
FRAMEWORKS = {
    "PCI-DSS v4.0": "Restrict cardholder access to approved application paths. Test a denied direct database flow.",
    "GLBA": "Confirm authorized customer-data access and redact decision logs.",
    "FFIEC": "Exercise failover and retain independent monitoring evidence.",
    "SOX": "Retain the reviewed change, approval and deployment evidence.",
}
OPERATIONS = (
    "Provision New Firewall / SASE Gateway",
    "Modify Existing Device Policy / NAT / Route",
)
TARGETS = {
    "PAN-OS": "Palo Alto (PAN-OS / Panorama)",
    "Gaia": "Check Point (Gaia / SmartConsole)",
    **{key: PLATFORMS[key] for key in ("CloudGuard", "FortiGate", "SRX", "Zscaler")},
}
RACI = [
    {
        "Activity": activity,
        "Business": business,
        "Core / WAN": wan,
        "NetSec": security,
        "Change authority": approver,
    }
    for activity, business, wan, security, approver in [
        ("Service scope and criticality", "A", "C", "R", "I"),
        ("Circuits, routing and failover", "I", "A/R", "C", "I"),
        ("Segmentation, NAT and HA", "C", "C", "A/R", "I"),
        ("Peer review and release approval", "I", "C", "R", "A"),
        ("Recovery validation", "A", "R", "R", "I"),
    ]
]


def design_intake(plan, business, compliance, transports, wan):
    """Tie selected requirements to design decisions and review owners."""
    if not business.strip() or not wan.strip():
        raise ValueError("Describe the business service and WAN requirements.")
    frameworks = _selection(compliance, FRAMEWORKS)
    links = _selection(transports, TRANSPORTS)
    topology = plan["topology"]
    for transport, cloud in (("Direct Connect", "AWS"), ("ExpressRoute", "Azure")):
        if transport not in links:
            original = "Direct Connect -> DX gateway" if cloud == "AWS" else transport
            topology = topology.replace(
                original, "SD-WAN" if "SD-WAN" in links else "WAN path pending"
            )
    if "SD-WAN" in links and "SD-WAN" not in topology:
        topology = "Branches -> SD-WAN overlay -> corporate edge\n" + topology
    trace = []

    def record(requirement, decision, owner):
        trace.append(
            {
                "ID": f"REQ-{len(trace) + 1:02d}",
                "Requirement": requirement,
                "Design / acceptance check": decision,
                "Owner": owner,
            }
        )

    record(business, plan["standard"], "Business")
    for item in frameworks:
        record(item, FRAMEWORKS[item], "NetSec")
    for cloud in plan["clouds"]:
        record(
            cloud,
            PLATFORMS.get(
                plan["placements"].get(cloud), "Inspection placement pending"
            ),
            "NetSec",
        )
    if "Zscaler" in plan["platforms"]:
        record(
            "Zscaler ZIA/ZPA",
            "Validate forwarding and private application access.",
            "NetSec",
        )
    record(
        wan, "Compare preferred and failover routes in both directions.", "Core / WAN"
    )
    for link in links:
        mapping = {"Direct Connect": "AWS", "ExpressRoute": "Azure"}.get(link)
        decision = "Test path failover, return symmetry and latency."
        if mapping and mapping not in plan["clouds"]:
            decision = f"Out of scope without {mapping}. Confirm transport selection."
        record(link, decision, "Core / WAN")
    return {
        "traceability": trace,
        "topology": topology,
        "raci": RACI,
        "requirements": {
            "business": business,
            "compliance": frameworks,
            "transports": links,
            "wan": wan,
        },
    }


# Read-only checks, never executed by the console.
CP_HEALTH = (
    "cphaprob stat\ncphaprob -a if",
    "ClusterXL R81.20 - check expected member state and monitored interfaces on both peers.",
    "https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_ClusterXL_AdminGuide/Content/Topics-CXLG/Viewing-CCP-Settings.htm",
)
HEALTH = {
    "PAN-OS": (
        "show high-availability state",
        "PAN-OS 11.1 firewall - compare local and peer roles and synchronization.",
        REFERENCES["PAN-OS 11.1 operational"],
    ),
    "Gaia": CP_HEALTH,
    "CloudGuard": CP_HEALTH,
    "FortiGate": (
        "get system ha status",
        "FortiOS 7.4 HA - check member roles and configuration synchronization.",
        "https://docs.fortinet.com/document/fortigate/7.4.10/administration-guide/996846/ha-primary-unit-selection-criteria",
    ),
    "SRX": (
        "show chassis cluster status",
        "Junos SRX cluster - check node roles and redundancy groups.",
        "https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-cluster-status.html",
    ),
    "Zscaler": (
        "sudo systemctl status zpa-connector",
        "Linux ZPA App Connector only. Confirm redundant connector health and ZIA forwarding independently in the tenant.",
        "https://help.zscaler.com/zpa/managing-deployed-connectors",
    ),
}
CHANGE_TYPES = ("Policy", "NAT", "Route")


def change_package(
    operation,
    platform,
    scope,
    chg="",
    *,
    kind="Policy",
    plan=None,
    intake=None,
    device="",
    revision="",
    rollback="",
):
    """Build a non-executable PR draft. Treat free text as data, never as commands."""
    import hashlib
    import re

    from .grc_guard import Session

    if (
        operation not in OPERATIONS
        or platform not in TARGETS
        or kind not in CHANGE_TYPES
    ):
        raise ValueError("Choose a supported operation, platform and scope.")
    if chg and not re.fullmatch(r"CHG[0-9]{6,12}", chg):
        raise ValueError(
            "Use CHG followed by 6-12 digits, or leave the change ID empty."
        )
    if not scope.strip():
        raise ValueError("Describe the intended change and expected outcome.")
    create = operation == OPERATIONS[0]
    category = "Provision" if create else kind
    checks, note, url = HEALTH[platform]
    if platform == "CloudGuard":
        note += " For autoscaling gateways use the cloud target health and instance readiness views instead."
    note += (
        " Check the existing edge before provisioning and the new node before cutover."
        if create
        else " Save the current revision and confirm a restorable backup before modifying the device."
    )
    note += " Stop on unhealthy or unexpected state."
    session = Session()
    details = session.scrub(scope.strip())
    if plan and platform not in plan["platforms"]:
        raise ValueError("The target is outside the selected design.")
    intent = {
        "operation": "create" if create else "update",
        "platform": platform,
        "category": category,
        "change_id": chg or "UNASSIGNED",
        "profile": plan["profile"] if plan else "Unlinked draft",
        "device": session.scrub(device) or "Pending inventory",
        "revision": session.scrub(revision),
        "scope": details,
        "rollback_reference": session.scrub(rollback),
        "requires_peer_review": True,
        "requires_chg_approval": True,
    }
    if intake:
        intent["requirements"] = intake["requirements"]
    if plan:
        intent["flows"] = [
            {
                key: row[key]
                for key in ("source", "destination", "protocol", "dest_port")
            }
            for row in plan["matrix"]
        ]
    # Keep free text in the JSON review manifest. Only controlled fields enter code.
    inputs = {
        k: intent[k]
        for k in (
            "operation",
            "platform",
            "category",
            "change_id",
            "profile",
            "requires_peer_review",
            "requires_chg_approval",
        )
    }
    if plan:
        inputs["flows"] = intent["flows"]
        inputs["default_action"] = "deny-log"
        inputs["placements"] = plan["placements"]
    inputs["intent_sha256"] = hashlib.sha256(
        json.dumps(intent, sort_keys=True).encode()
    ).hexdigest()
    terraform = (
        "locals {\n  change = "
        + json.dumps(inputs, indent=2)
        + '\n}\noutput "review" {\n  value = local.change\n}'
    )
    ansible = (
        """- hosts: localhost
  gather_facts: false
  vars:
    change: """
        + json.dumps(inputs)
        + """
  tasks:
    - name: Check review requirements
      ansible.builtin.assert:
        that:
          - change.requires_peer_review
          - change.requires_chg_approval
          - change.intent_sha256 | length == 64
"""
    )
    native = {
        "PAN-OS": (
            "show running security-policy",
            REFERENCES["PAN-OS 11.1 operational"],
        ),
        "Gaia": (
            "mgmt_cli show-logs new-query.time-frame last-hour new-query.max-logs-per-request 50",
            REFERENCES["Check Point R81.20 logs"],
        ),
        "FortiGate": (
            "show firewall policy",
            "https://docs.fortinet.com/document/fortimanager/7.4.9/administration-guide/914165/tcl-scripts",
        ),
        "SRX": (
            "show security policies",
            "https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-policies.html",
        ),
        "Zscaler": ("sudo journalctl -u zpa-connector", HEALTH["Zscaler"][2]),
    }
    native["CloudGuard"] = native["Gaia"]
    command, command_url = native[platform]
    if category == "Route":
        command, command_url = {
            "FortiGate": (
                "get router info routing-table all",
                REFERENCES["FortiOS 7.4.8"],
            ),
            "PAN-OS": ("show routing route", REFERENCES["PAN-OS 11.1 operational"]),
            "SRX": (
                "show route",
                "https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-route.html",
            ),
        }.get(platform, (command, command_url))
    elif category == "NAT" and platform == "SRX":
        command, command_url = (
            "show security nat source rule all",
            "https://www.juniper.net/documentation/us/en/software/junos/nat/nat.pdf#page=333",
        )
    elif category == "NAT" and platform == "PAN-OS":
        command = "show running nat-policy"
    validation = {
        "Provision": "Check registration, license, HA sync and health before steering a canary flow.",
        "Policy": "Confirm the intended rule hit, an allowed flow and an adjacent denied control.",
        "NAT": "Verify original and translated tuples, reverse mapping and return traffic.",
        "Route": "Compare active prefixes and next hops in both directions. Verify failover and symmetry.",
    }[category]
    restore = (
        "Withdraw the new path and restore the previous traffic steering. Isolate the new node."
        if create
        else "Restore the approved prior policy, NAT or routing revision from the recorded snapshot."
    )
    recovery = [
        f"0-1 min: {validation} Stop on failed checks or unexpected access.",
        f"1-3 min: On failure, {restore}",
        "3-4 min: Repeat HA and positive/negative flow checks. Confirm recovery with the service owner. Escalate immediately if recovery is at risk.",
    ]
    summary = "\n".join(
        [
            f"{intent['change_id']} | {operation} | {TARGETS[platform]}",
            f"Scope ({category}): {details}",
            f"Device: {intent['device']} | Design: {intent['profile']}",
            f"Prior revision: {intent['revision'] or 'Not supplied'} | Rollback reference: {intent['rollback_reference'] or 'Pending'}",
            "Gate: Review the exact diff in GitHub. Require independent peer review, approved ServiceNow CHG and authorized window.",
            "Implementation: Capture baseline, apply the approved saved plan through the protected runner and record evidence.",
            "Recovery target < 5 min. Validate in rehearsal before approval.",
            *recovery,
        ]
    )
    configuration = ""
    reference = ""
    if plan and create:
        if platform == "PAN-OS":
            configuration = plan["baseline"].get("PAN-OS 11.1 configuration mode", "")
            reference = REFERENCES["PAN-OS 11.1 configuration"]
        elif platform in {"Gaia", "CloudGuard"}:
            configuration = plan["baseline"].get(
                "Check Point Management API (R81.20)", ""
            )
            reference = REFERENCES["Check Point Management API"]
    return {
        "configuration_cli": configuration,
        "configuration_url": reference,
        "native_cli": command,
        "native_url": command_url,
        "intent": intent,
        "health": checks,
        "health_note": note,
        "health_url": url,
        "terraform": terraform,
        "ansible": ansible,
        "rollback": recovery,
        "summary": summary,
    }
