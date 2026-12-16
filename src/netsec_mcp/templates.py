"""Reviewed IPv4 change templates. No device sessions, credentials or execution."""

import json
from ipaddress import IPv4Network

from .architect import OPERATIONS, REFERENCES, change_package
from .changes import fingerprint

PAN = REFERENCES["PAN-OS 11.1 configuration"]
FG = "https://docs.fortinet.com/document/fortigate/7.4."
GAIA = "https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/"
JN = "https://www.juniper.net/documentation/us/en/software/junos/"
CHECKS = {
    "bgp": "Compare peer state, BFD and negotiated capabilities. Confirm only approved inbound and outbound prefixes are present.",
    "route": "Confirm the installed destination, next hop and return path in the selected VRF. Test probe failure and recovery.",
    "pbr": "Verify the matching source takes the proposed next hop while an unrelated source retains its prior route. Check probe failover.",
    "nat": "Verify both original and translated tuples, ARP ownership and the reverse flow. Test an unrelated endpoint as a negative control.",
    "policy": "Verify the intended application and service, profile enforcement and log delivery. Test that adjacent services remain denied.",
}


def pan(task, p, name):
    def lines(root, *items):
        return "\n".join(f"set {root} {item}" for item in items)

    if task == "bgp":
        root = f"network virtual-router {p['vrf']} protocol bgp"
        peer = f"{root} peer-group {p['group']} peer {name}"
        return (
            lines(root, f"local-as {p['local_asn']}")
            + "\n"
            + lines(
                peer,
                "enable no",
                f"peer-as {p['peer_asn']}",
                f"peer-address ip {p['peer_ip']}",
                f"local-address interface {p['interface']}",
            )
        )
    if task == "route":
        return lines(
            f"network virtual-router {p['vrf']} routing-table ip static-route {name}",
            f"destination {p['destination_cidr']}",
            f"interface {p['interface']}",
            f"nexthop ip-address {p['next_hop']}",
            f"metric {p['metric']}",
        )
    if task == "pbr":
        return lines(
            f"rulebase pbf rules {name}",
            "disabled yes",
            f"from zone {p['source_zone']}",
            f"source {p['source_ip']}",
            f"destination {p['destination_cidr']}",
            f"action forward egress-interface {p['interface']}",
            f"action forward nexthop ip-address {p['next_hop']}",
        )
    common = [
        "disabled yes",
        f"from {p['source_zone']}",
        f"to {p['destination_zone']}",
        f"source {p['source_ip']}",
        f"destination {p['destination_ip']}",
    ]
    if task == "policy":
        proto, port = p["port"].split("/")
        return (
            lines(f"service {name}", f"protocol {proto} port {port}")
            + "\n"
            + lines(
                f"rulebase security rules {name}",
                *common,
                f"application {p['app']}",
                f"service {name}",
                f"profile-setting group {p['profiles']}",
                f"log-setting {p['logging']}",
                "log-end yes",
                f"action {p['action']}",
            )
        )
    if p["nat_type"] == "DNAT":
        common.append(
            f"destination-translation translated-address {p['translated_ip']}"
        )
        if p["translated_port"] != "preserve":
            common.append(
                f"destination-translation translated-port {p['translated_port']}"
            )
    else:
        method = "dynamic-ip-and-port" if p["nat_type"] == "DIPP" else "static-ip"
        common.append(
            f"source-translation {method} translated-address {p['translated_ip']}"
        )
    return lines(f"rulebase nat rules {name}", *common)


def forti(task, p, name):
    def block(path, index, *items):
        return (
            "config "
            + path
            + "\n    edit "
            + index
            + "\n"
            + "\n".join("        set " + x for x in items)
            + "\n    next\nend"
        )

    if task == "bgp":
        filters = [
            f"prefix-list-{direction} {p[k]}"
            for k, direction in (("accepted", "in"), ("advertised", "out"))
            if isinstance(p[k], str)
        ]
        neighbor = block(
            "neighbor",
            p["peer_ip"],
            "shutdown enable",
            f"remote-as {p['peer_asn']}",
            f"interface {p['interface']}",
            "bfd " + ("enable" if p["bfd"] else "disable"),
            *filters,
        )
        return (
            f"config router bgp\n    set as {p['local_asn']}\n    set graceful-restart "
            + ("enable" if p["graceful_restart"] else "disable")
            + "\n"
            + neighbor
            + "\nend",
            FG + "0/cli-reference/528620/config-router-bgp",
        )
    if task in {"route", "pbr"}:
        net = IPv4Network(p["destination_cidr"])
        path = [f"dst {net.network_address} {net.netmask}", f"gateway {p['next_hop']}"]
        if task == "route":
            return block(
                "router static",
                "0",
                *path,
                f"device {p['interface']}",
                f"distance {p['metric']}",
            ), FG + "5/cli-reference/200835411/config-router-static"
        src = IPv4Network(p["source_ip"])
        return block(
            "router policy",
            "0",
            f"input-device {p['source_zone']}",
            f"src {src.network_address}/{src.netmask}",
            f"dst {net.network_address}/{net.netmask}",
            path[1],
            f"output-device {p['interface']}",
        ), FG + "11/cli-reference/796289482/config-router-policy"
    if task == "nat":
        addr = p["translated_ip"]
        if p["nat_type"] == "DNAT":
            return block(
                "firewall vip",
                name,
                f"extip {p['destination_ip']}",
                f"mappedip {addr}",
                f"extintf {p['source_zone']}",
            ), FG + "0/cli-reference/270620/config-firewall-vip"
        return block(
            "firewall ippool", name, f"startip {addr}", f"endip {addr}"
        ), FG + "0/cli-reference/267620/config-firewall-ippool"
    return block(
        "firewall policy",
        "0",
        "status disable",
        f"name {name}",
        f"srcintf {p['source_zone']}",
        f"dstintf {p['destination_zone']}",
        "action " + ("accept" if p["action"] == "allow" else "deny"),
        "logtraffic all",
    ), FG + "0/administration-guide/656084/firewall-policy"


def native(task, p, name):
    v = p["vendor"][0]
    if v == "PAN-OS":
        return pan(task, p, name), PAN
    if v == "FortiGate":
        return forti(task, p, name)
    if v in {"Gaia", "CloudGuard"}:
        if task == "bgp" and p["local_asn"] != p["peer_asn"]:
            root = f"set bgp external remote-as {p['peer_asn']} peer {p['peer_ip']}"
            return (
                "\n".join(
                    root + " " + setting
                    for setting in (
                        "off",
                        "graceful-restart "
                        + ("on" if p["graceful_restart"] else "off"),
                        "ip-reachability-detection " + ("on" if p["bfd"] else "off"),
                    )
                ),
                GAIA
                + "CP_R81.20_Gaia_Advanced_Routing_AdminGuide/Content/Topics-GARG/BGP-Configuring-in-Gaia-Clish-BGP-Remote-Peers.htm",
            )
        if task == "route":
            dest = (
                "default"
                if p["destination_cidr"] == "0.0.0.0/0"
                else p["destination_cidr"]
            )
            return (
                f"set static-route {dest} nexthop gateway address {p['next_hop']} on",
                GAIA
                + "CP_R81.20_Gaia_AdminGuide/Content/Topics-GAG/IPv4-Static-Routes-Gaia-Clish.htm",
            )
        if task in {"policy", "nat"}:
            addr = p["translated_ip"] if task == "nat" else p["destination_ip"]
            if "/" in addr:
                return "", ""
            return f"mgmt_cli add host name {name} ip-address {addr}", REFERENCES[
                "Check Point Management API"
            ]
    if v == "SRX":
        if task == "bgp":
            prefix = f"set protocols bgp group {name}"
            items = [
                "type "
                + ("internal" if p["local_asn"] == p["peer_asn"] else "external"),
                f"local-as {p['local_asn']}",
                f"peer-as {p['peer_asn']}",
                f"neighbor {p['peer_ip']}",
            ]
            for field, direction in (("advertised", "export"), ("accepted", "import")):
                if isinstance(p[field], str):
                    items.append(direction + " " + p[field])
            return "\n".join(prefix + " " + item for item in items), JN + "bgp/bgp.pdf"
        if task == "route":
            prefix = (
                "set"
                if p["vrf"] in {"default", "inet.0"}
                else f"set routing-instances {p['vrf']}"
            ) + f" routing-options static route {p['destination_cidr']}"
            return (
                f"{prefix} next-hop {p['next_hop']}\n{prefix} preference {p['metric']}",
                JN
                + "cli-reference/topics/topic-map/hierarchy-edit-routing-instances.html",
            )
        if task == "nat":
            if p["nat_type"] == "DNAT":
                port = (
                    ""
                    if p["translated_port"] == "preserve"
                    else f" port {p['translated_port']}"
                )
                return (
                    f"set security nat destination pool {name} address {p['translated_ip']}/32{port}",
                    JN + "nat/nat.pdf",
                )
            return (
                f"set security nat source pool {name} address {p['translated_ip']}/32",
                JN + "nat/nat.pdf",
            )
        if task == "policy":
            base = f"set security policies from-zone {p['source_zone']} to-zone {p['destination_zone']} policy {name}"
            action = "permit" if p["action"] == "allow" else "deny"
            return (
                f"{base} match application {p['app']}\n{base} then {action}\n{base} then log session-init",
                JN
                + "cli-reference/topics/ref/statement/security-edit-log-security-policies.html",
            )
    return "", ""


def review(task, params, chg="", plan=None, intake=None):
    v = params["vendor"][0]
    operation = OPERATIONS[0] if task in ("design", "provision") else OPERATIONS[1]
    kind = {"nat": "NAT", "policy": "Policy"}.get(task, "Route")
    draft = change_package(
        operation,
        v,
        f"Review {task} settings",
        chg if chg.startswith("CHG") else "",
        kind=kind,
        plan=plan,
        intake=intake,
    )
    data = {
        "task": task,
        "parameters": params,
        "peer_review_required": True,
        "approved_change_required": True,
    }
    if plan:
        data["matrix"] = plan["matrix"]
    draft["intent"]["parameters"] = params
    draft["intent"]["category"] = task
    rendered = (
        json.dumps(data, indent=2).replace("$" + "{", "$$" + "{").replace("%{", "%%{")
    )
    draft["terraform"] = (
        "locals {\n  change = "
        + rendered
        + '\n}\noutput "review" {\n  value = local.change\n}'
    )
    draft["ansible"] = (
        """- hosts: localhost
  gather_facts: false
  vars:
    change: """
        + json.dumps(data)
        + """
  tasks:
    - name: Check proposed change and governance requirements
      ansible.builtin.assert:
        that:
          - change.peer_review_required
          - change.approved_change_required
          - change.parameters.vendor | length > 0
"""
        + "".join(f"          - change.parameters.{k} is defined\n" for k in params)
    )
    if task in CHECKS:
        draft["rollback"][0] = "0-1 min: " + CHECKS[task]
        draft["rollback"][1] = (
            "1-3 min: On regression, restore the previous configuration revision and verify the prior forwarding path."
        )
        proposed = "review-" + fingerprint(data)[:10]
        cli, doc = native(task, params, proposed)
        draft.update(configuration_cli=cli, configuration_url=doc)
    draft["summary"] = (
        draft["summary"].split("0-1 min:")[0]
        + "Requested inputs: "
        + json.dumps(params, sort_keys=True)
        + "\n"
        + "\n".join(draft["rollback"])
    )
    return draft
