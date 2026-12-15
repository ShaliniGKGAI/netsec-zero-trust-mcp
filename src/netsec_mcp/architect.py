"""Render review artifacts only."""

import json

PROFILES = {
    "cde": (
        "PCI-DSS v4.0 CDE micro-segmentation",
        "CDE",
        "approved pinned payment terminals",
    ),
    "settlement": (
        "Payment and settlement gateway",
        "settlement",
        "settlement.example.com with validated mTLS",
    ),
    "sase": (
        "Enterprise Zero Trust SASE",
        "partner-api",
        "partner.example.com with certificate pinning",
    ),
}
CLI = {
    "PAN-OS": "set rulebase security rules web from trust to app source 192.0.2.10 destination 203.0.113.10 application ssl service application-default action allow",
    "Gaia": "mgmt_cli add access-rule layer Network position top name web source connector destination app service https action Accept track.type Log",
    "CloudGuard": "mgmt_cli add access-rule layer Cloud position bottom name web source connector destination app service https action Accept track.type Log",
    "FortiGate": """config firewall policy
 edit 0
 set name web
 set srcintf trust
 set dstintf app
 set srcaddr connector
 set dstaddr app
 set service HTTPS
 set schedule always
 set action accept
 set logtraffic all
 next
end""",
    "SRX": "set security policies from-zone trust to-zone app policy web match source-address connector\nset security policies from-zone trust to-zone app policy web match destination-address app\nset security policies from-zone trust to-zone app policy web match application junos-https\nset security policies from-zone trust to-zone app policy web then permit",
    "Zscaler": """# Draft a disabled ZPA segment for API review
# POST /mgmtconfig/v1/admin/customers/{customerId}/application
cat <<'JSON'
{"name":"web","enabled":false,"domainNames":["app.example.com"],"tcpPortRanges":["443","443"],"segmentGroupId":"REPLACE","serverGroups":[{"id":"REPLACE"}]}
JSON""",
}


def design(profile, cloud, vendor):
    standard, zone, bypass = PROFILES[profile]
    route = {
        "AWS": "Transit Gateway route tables + GWLB endpoint per AZ",
        "Azure": "UDR via GWLB frontend and NVA pair",
        "Hybrid": "BGP transit + UDR + GWLB endpoints",
    }[cloud]
    ingress, exit_zone, port, requirement = {
        "cde": (
            "WAF",
            "PCI-DB",
            5432,
            "Separate CDE and PCI-DB with transit inspection. Deny direct partner and public access to PCI-DB.",
        ),
        "settlement": (
            "WAF",
            "clearing",
            443,
            "Allow egress only to clearing.example.com at 203.0.113.20 over mutual TLS. Validate both certificate chains.",
        ),
        "sase": (
            "ZPA connector",
            "partner-origin",
            443,
            "Require device posture, partner identity and short-lived mTLS credentials per API.",
        ),
    }[profile]
    edge = (
        "Partners -> Zscaler ZIA / Prisma Access -> ZPA connector"
        if profile == "sase"
        else "Payment client -> WAF"
    )
    topology = f"""{edge}
  -> {route}
  -> {vendor} NGFW -> {zone} -> segmentation NGFW -> {exit_zone} TCP/{port}
  -> audit collector (decision metadata only)"""
    rows = [
        {
            "source": a,
            "destination": b,
            "src_ip": x,
            "dest_ip": y,
            "src_port": "49152-65535",
            "dest_port": p,
            "protocol": "tcp",
            "action": "allow",
        }
        for a, b, x, y, p in [
            (ingress, zone, "198.51.100.4", "203.0.113.10", 443),
            (zone, exit_zone, "203.0.113.10", "203.0.113.20", port),
        ]
    ]
    policy = {
        "profile": profile,
        "cloud": cloud,
        "vendor": vendor,
        "rules": rows,
        "route": route,
        "require_mtls": profile != "cde",
        "tls_exception_review": bypass,
        "default_action": "deny-log",
    }
    return {
        "standard": standard,
        "topology": topology,
        "matrix": rows,
        "controls": [
            requirement,
            f"Default deny and log. SSL/TLS inspection bypass only for {bypass} with owner, expiry and review.",
            f"{route}. Mirror forward and reverse prefixes in BGP and UDR. Pin each flow to one inspection path.",
            "Use two zones with state sync. Withdraw unhealthy next hops, drain flows and verify both directions before failback.",
        ],
        "terraform": "locals {\n  inspection = "
        + json.dumps(policy, indent=2)
        + '\n}\noutput "review" {\n  value = local.inspection\n}',
        "ansible": """- hosts: localhost
  gather_facts: false
  vars:
    inspection: """
        + json.dumps(policy)
        + """
  tasks:
    - name: Verify default deny and HTTPS entry
      ansible.builtin.assert:
        that:
          - inspection.default_action == 'deny-log'
          - inspection.rules[0].dest_port == 443""",
        "cli": CLI[vendor]
        .replace("192.0.2.10", "198.51.100.4")
        .replace("app.example.com", zone.lower() + ".example.com"),
    }
