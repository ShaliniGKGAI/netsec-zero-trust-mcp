"""Structured firewall exports to a compact CIM subset."""

import re

FORMATS = {
    "pan-os": "paloalto pan panos|src dst sport dport proto action rule",
    "gaia": "checkpoint cp|src dst s_port service proto action rule_name",
    "cloudguard": "checkpointcloudguard cloudguardaws cloudguardazure gwlb|src dst s_port service proto action rule_name",
    "fortigate": "fortinet fortios|srcip dstip srcport dstport proto action policyid",
    "srx": "juniper junipersrx rtflow|source-address destination-address source-port destination-port protocol-id event-id policy-name",
    "asa": "cisco ftd ciscoftd ciscoasa|SrcIP DstIP SrcPort DstPort Protocol AccessControlRuleAction AccessControlRuleName",
    "aws": "awsnetworkfirewall anfw|src_ip dest_ip src_port dest_port proto action signature",
    "azure": "azurefirewall azfw|SourceIp DestinationIp SourcePort DestinationPort Protocol Action Rule",
    "sonicwall": "sonicos|src dst sport dport proto fw_action rule",
    "sophos": "xgs sophosxgs|src_ip dst_ip src_port dst_port protocol log_subtype fw_rule_name",
    "watchguard": "firebox|src_ip dst_ip src_port dst_port protocol disposition policy",
}


def key(value):
    return re.sub("[^a-z0-9]", "", value.lower())


def resolve(vendor):
    name = key(vendor)
    if "cloudguard" in name:
        return "cloudguard"
    for label, canonical in [
        ("checkpoint", "gaia"),
        ("paloalto", "pan-os"),
        ("fortinet", "fortigate"),
        ("cisco", "asa"),
        ("awsnetworkfirewall", "aws"),
        ("azurefirewall", "azure"),
        ("juniper", "srx"),
    ]:
        if label in name:
            return canonical
    for v, fmt in FORMATS.items():
        if name in [key(v), *fmt.split("|")[0].split()]:
            return v
    for v in (
        "cloudguard",
        "panos",
        "fortigate",
        "srx",
        "sophos",
        "watchguard",
        "sonicwall",
        "asa",
        "gaia",
    ):
        if v in name:
            return "pan-os" if v == "panos" else v
    raise ValueError("Unknown platform")


def normalize(vendor, record):
    v = resolve(vendor)
    if isinstance(record, str):
        record = parse_line(record)
    raw = record.get("event")
    if not isinstance(raw, dict):
        raw = record
    fields = {key(k): val for k, val in raw.items()}
    if isinstance(raw.get("alert"), dict):
        fields.update({key(k): v for k, v in raw["alert"].items()})
    for target, aliases in {
        "srcip": ["src", "sourceip", "sourceaddress"],
        "destip": ["dst", "dstip", "destinationip", "destinationaddress"],
        "srcport": ["sport", "sourceport"],
        "destport": ["dport", "dstport", "destinationport"],
        "transport": ["proto", "protocol"],
        "action": ["disposition", "verdict", "result"],
        "rule": ["policy", "rulename", "policyname"],
    }.items():
        for alias in aliases:
            if alias in fields:
                fields.setdefault(target, fields[alias])
    names = [
        "src_ip",
        "dest_ip",
        "src_port",
        "dest_port",
        "transport",
        "action",
        "rule",
    ]
    result = {
        n: fields.get(key(k), fields.get(key(n)))
        for n, k in zip(names, FORMATS[v].split("|")[1].split())
    }
    for field in ("src_port", "dest_port"):
        port = str(result[field])
        if port.isdecimal() and len(port) <= 5 and int(port) <= 65535:
            result[field] = int(port)
    a = str(result["action"]).strip().lower()
    result["action"] = (
        "deny"
        if a
        in {
            "drop",
            "dropped",
            "block",
            "deny",
            "denied",
            "reject",
            "reset-both",
            "blocked",
            "discard",
            "rt_flow_session_deny",
        }
        else "allow"
        if a
        in {"pass", "accept", "allow", "allowed", "permit", "rt_flow_session_create"}
        else "unknown"
    )
    proto = str(result["transport"]).lower()
    result["transport"] = {"6": "tcp", "17": "udp"}.get(proto, proto)
    return dict(result, vendor=v)


def parse_line(text):
    """Extract named fields and common syslog endpoint pairs without guessing positional CSV."""
    fields = {
        k: (q or plain)
        for k, q, plain in re.findall(r'([\w.-]+)=(?:"([^"]*)"|([^\s,;]+))', text)
    }
    event = re.search(r"\bRT_FLOW_SESSION_(?:DENY|CREATE)\b", text)
    if event:
        fields["event-id"] = event[0]
    endpoints = re.search(
        r"(?:src \w+:)?([\d.]+)[/:](\d+)\s*(?:->|to|dst \w+:)\s*([\d.]+)[/:](\d+)", text
    )
    if endpoints:
        fields.update(
            zip(("src_ip", "src_port", "dest_ip", "dest_port"), endpoints.groups())
        )
    for name in ("src", "dst"):
        if name in fields:
            addr, sep, port = fields[name].partition(":")
            if sep and "." in addr and port.split(":")[0].isdecimal():
                fields[name] = addr
                fields[name[0] + "port"] = port.split(":")[0]
    proto = re.search(r"\b(TCP|UDP)\b", text, re.IGNORECASE)
    action = re.search(
        r"\b(deny|allow|block|drop|accept|permit)\b", text, re.IGNORECASE
    )
    if proto:
        fields.setdefault("proto", proto[0])
    if action:
        fields.setdefault("action", action[0])
    return fields
