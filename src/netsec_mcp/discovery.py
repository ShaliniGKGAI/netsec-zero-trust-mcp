"""Offline conversation slots. Validate configuration inputs before rendering."""

import ipaddress
import re

from .architect import DC, FRAMEWORKS, TRANSPORTS

CONTEXT = [
    "Palo Alto",
    "Check Point",
    "CloudGuard",
    "Fortinet",
    "Juniper SRX",
    "Zscaler",
    "AWS",
    "Azure",
]
VENDORS = {
    "CloudGuard": r"cloudguard",
    "PAN-OS": r"palo alto|pan-?os",
    "Gaia": r"check ?point(?! cloudguard)|gaia",
    "FortiGate": r"fortigate|fortinet|fortios",
    "SRX": r"juniper(?: srx)?|srx|junos",
    "Zscaler": r"zscaler|zia|zpa",
}
QUESTIONS = {
    "group": "Which existing BGP peer group should the PAN-OS draft reference?",
    "action": "Should the security rule allow or deny?",
    "vendor": "Which target platform should I use?",
    "local_asn": "What is the local ASN?",
    "peer_asn": "What is the peer ASN?",
    "peer_ip": "What is the peer IP?",
    "interface": "Which egress interface carries this traffic?",
    "zone": "Which security zone contains that interface?",
    "advertised": "Which prefixes should be advertised, or which outbound route map or prefix list applies?",
    "accepted": "Which prefixes should be accepted, or which inbound route map or prefix list applies?",
    "bfd": "Should BFD be enabled or disabled?",
    "graceful_restart": "Should graceful restart be enabled or disabled?",
    "vrf": "Which virtual router or VRF owns the route?",
    "destination_cidr": "What is the destination CIDR?",
    "next_hop": "Which next-hop IP should be used?",
    "metric": "What administrative distance or metric should the route use?",
    "monitor": "Which path monitoring or IP SLA probe should be used? Say disabled if none.",
    "nat_type": "Which NAT type do you need (SNAT, DIPP, DNAT or static)?",
    "source_zone": "Which source zone?",
    "source_ip": "What is the original source IP or CIDR?",
    "destination_zone": "Which destination zone?",
    "destination_ip": "What is the VIP or original destination IP?",
    "translated_ip": "What is the translated IP?",
    "translated_port": "Which translated port, or should the port be preserved?",
    "proxy_arp": "Does this require proxy ARP?",
    "return_route": "Is a return route required?",
    "app": "Which App-ID or application should match?",
    "port": "What service port and protocol should match, such as TCP/443?",
    "profiles": "Which security profile group covers AV, IPS, URL and SSL inspection?",
    "logging": "Which log forwarding profile or destination should receive events?",
    "business": "What business service and availability objective should the design support?",
    "compliance": "Which compliance frameworks apply (PCI-DSS, GLBA, FFIEC, SOX)?",
    "cloud": "Which clouds or on-premises locations are in scope?",
    "wan": "Which WAN transports (Direct Connect, ExpressRoute or SD-WAN)?",
    "management": "Which management plane, such as Panorama or SmartCenter?",
    "ha": "Which HA mode is required?",
    "site": "Which site, region or destination is affected?",
    "others": "Can other users or subnets reach the same destination?",
    "last": "When did it last work and first fail, with time zone?",
    "evidence": "Can you share a sanitized log, screenshot, packet capture or affected 5-tuple?",
}
FLOW = "source_zone source_ip destination_zone destination_ip"
ROUTE = "vrf destination_cidr next_hop interface metric monitor"
DESIGN = "business compliance cloud wan management ha"
REQUIRED = {
    "bgp": "local_asn peer_asn peer_ip interface zone advertised accepted bfd graceful_restart",
    "route": ROUTE,
    "pbr": ROUTE + " source_zone source_ip",
    "nat": "nat_type " + FLOW + " translated_ip translated_port proxy_arp return_route",
    "policy": FLOW + " app port profiles logging action",
    "design": DESIGN,
    "provision": DESIGN,
    "rca": "site others last evidence",
}
LABELS = {
    "group": "peer group|bgp group",
    "action": "rule action",
    "vendor": "target platform|platform|firewall vendor",
    "local_asn": "local as|my asn|local autonomous system",
    "peer_asn": "remote asn|peer as|remote as",
    "peer_ip": "peer address|neighbor ip|neighbor address|peer ip address",
    "interface": "egress interface|egress|outgoing interface",
    "zone": "security zone|egress zone",
    "advertised": "advertised prefixes|advertise|export prefixes|export|prefix list out|outbound route map|advertised routes",
    "accepted": "accepted prefixes|accept|import prefixes|import|prefix list in|inbound route map",
    "graceful_restart": "graceful restart|gr",
    "vrf": "virtual router|routing instance",
    "destination_cidr": "dest cidr|destination prefix|prefix|destination network",
    "next_hop": "next hop ip|gateway|via",
    "metric": "admin distance|administrative distance|distance|preference",
    "monitor": "path monitoring|path monitor|monitoring|ip sla probes|ip sla|probe",
    "nat_type": "type",
    "source_zone": "src zone|from zone",
    "destination_zone": "dest zone|dst zone|to zone",
    "source_ip": "original source ip|original source|src ip|source address",
    "destination_ip": "vip|dest ip|dst ip|original destination ip|destination address",
    "translated_ip": "translation ip|translated address|mapped ip",
    "translated_port": "mapped port",
    "proxy_arp": "proxy arp",
    "return_route": "return routing",
    "app": "app id|application|application id",
    "port": "service port|service",
    "profiles": "security profile group|profile group|security profiles|profile",
    "logging": "log forwarding profile|log forwarding|log profile",
    "business": "business scope|business service|workload|scope",
    "cloud": "clouds|locations",
    "compliance": "compliance scope|frameworks",
    "wan": "wan transports|wan transport|transport",
    "management": "management plane|manager",
    "ha": "ha mode|high availability",
    "site": "hostname|region",
    "others": "other users|peers",
    "last": "last worked|last success",
}


def intent(text, previous=None):
    if re.search(
        r"\b(?:why|troubleshoot|diagnose|investigate|outage|not working|is down|unreachable)\b",
        text,
        re.IGNORECASE,
    ):
        return "rca"
    if re.search(
        r"\b(troubleshoot|diagnose|outage|rca|403|timeout|not working|failing|is down)\b",
        text,
        re.IGNORECASE,
    ):
        return "rca"
    for name, pattern in (
        (
            "provision",
            r"provision|deploy a new|new (?:device|firewall(?! rule)|gateway|appliance)",
        ),
        ("design", r"design|architecture|topology"),
        ("bgp", r"bgp|ebgp|ibgp"),
        ("pbr", r"pbr|policy[- ]based routing|policy route"),
        ("nat", r"nat|snat|dnat|dipp"),
        (
            "route",
            r"static rout(?:e|ing)|(?:add|create|configure|modify|change|update) (?:a |the )?route|routing",
        ),
        (
            "policy",
            r"security polic(?:y|ies)|firewall rule|access rule|security rule|allow traffic|policy|(?:allow|deny) from",
        ),
    ):
        if re.search(r"\b(?:" + pattern + r")\b", text, re.IGNORECASE):
            return name
    return previous or "rca"


def required(task):
    return ([] if task == "rca" else ["vendor"]) + REQUIRED[task].split()


def vendors(text):
    return [
        v
        for v, p in VENDORS.items()
        if re.search(r"\b(?:" + p + r")\b", text, re.IGNORECASE)
    ]


def _words(value, choices):
    return [
        name
        for name, pattern in choices.items()
        if re.search(r"\b(?:" + pattern + r")\b", value, re.IGNORECASE)
    ]


def _validate(key, value):
    value = value.strip(" \t\r\n,.;")
    if (
        not value
        or value.lower() in {"unknown", "tbd", "unsure", "?"}
        or len(value) > 220
    ):
        raise ValueError
    if key in {"peer_ip", "next_hop", "translated_ip", "destination_ip"}:
        return str(ipaddress.IPv4Address(value))
    if key in {"source_ip", "destination_cidr"}:
        if "/" not in value:
            if key == "destination_cidr":
                raise ValueError
            return str(ipaddress.IPv4Address(value))
        return str(ipaddress.IPv4Network(value))
    if key in {"local_asn", "peer_asn", "metric"}:
        number = int(re.sub(r"^AS", "", value, flags=re.IGNORECASE))
        if not 1 <= number <= (65535 if key == "metric" else 4294967294) or (
            key != "metric" and number in (23456, 65535)
        ):
            raise ValueError
        return number
    if key in {"bfd", "graceful_restart", "proxy_arp", "return_route"}:
        if re.fullmatch("yes|on|enabled?|true|required|needed", value, re.IGNORECASE):
            return True
        if re.fullmatch(
            "no|off|disabled?|false|none|not required|not needed", value, re.IGNORECASE
        ):
            return False
        raise ValueError
    if key in {"advertised", "accepted"}:
        if "/" in value:
            return [
                str(ipaddress.IPv4Network(p)) for p in re.split(r"[, \t]+", value) if p
            ]
        value = re.sub(
            r"^(prefix[- ]list|route[- ]map) +", "", value, flags=re.IGNORECASE
        )
    if key == "translated_port" and re.fullmatch(
        "preserve|unchanged|same|original|none|original port", value, re.IGNORECASE
    ):
        return "preserve"
    if key in {"port", "translated_port"}:
        match = re.fullmatch(
            r"(?:(tcp|udp)[ /:]+)?(\d{1,5})(?:[ /]+(tcp|udp))?", value, re.IGNORECASE
        )
        if not match or not 1 <= int(match[2]) <= 65535:
            raise ValueError
        if key == "translated_port":
            return int(match[2])
        return (match[1] or match[3] or "tcp").lower() + "/" + match[2]
    if key == "action":
        if value.lower() not in {"allow", "deny"}:
            raise ValueError
        return value.lower()
    if key == "nat_type":
        match = re.search(r"\b(dipp|dnat|snat|static)\b", value, re.IGNORECASE)
        if not match:
            raise ValueError
        return match[1].upper()
    if key in {"business", "management", "site", "others", "last"}:
        if key == "site":
            value = value.split("?", 1)[0].split("#", 1)[0]
        if any(x in value for x in ("$", "{", "}", "<", ">", ";")):
            raise ValueError
        return value
    if key == "monitor" and value.lower() in {"off", "none", "disabled", "no"}:
        return "disabled"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,62}", value):
        raise ValueError
    return value


def collect(task, previous, text, context=()):
    """Merge labeled phrases, natural answers and corrections without guessing missing settings."""
    values = previous.copy()
    text = re.sub(
        r"(?i)\b(?:enable|disable)(?:d)?\s+(bfd|graceful restart)\b",
        lambda m: m[1] + " " + m[0].split()[0],
        text,
    )
    text = re.sub(
        r"(?i)\b(egress )?interface\s+([\w/.-]+)\s+(?:in\s+)?zone\s+",
        r"interface \2; zone ",
        text,
    )
    text = re.sub(
        r"(?i)\b(?:route|route to|destination)\s+(\d+(?:\.\d+){3}/\d+)\b",
        r"destination cidr \1",
        text,
    )
    text = re.sub(
        r"(?i)\b(?:translated to|translate to|translate it to)\s+(\d+(?:\.\d+){3})",
        r"translated ip \1",
        text,
    )
    text = re.sub(r"(?i)\bno (proxy arp|return route|monitoring)\b", r"\1 no", text)
    keys = required(task)
    invalid = []

    def add(key, value):
        try:
            values[key] = _validate(key, value)
        except (ValueError, TypeError):
            invalid.append(key)
            values.pop(key, None)

    if task != "rca":
        selected = vendors(text) or (
            vendors(" ".join(context)) if "vendor" not in values else []
        )
        if selected:
            if len(selected) == 1 or task in ("design", "provision"):
                values["vendor"] = selected
            else:
                values.pop("vendor", None)
                invalid.append("vendor")
    if task in {"design", "provision"}:
        cloud_choices = {
            "AWS": r"aws",
            "Azure": "azure",
            DC: r"on[- ]?prem(?:ises)?|corporate dc",
            "GCP": "gcp",
        }
        for key, choices in {
            "cloud": cloud_choices,
            "compliance": dict(
                zip(FRAMEWORKS, [r"pci(?:[- ]?dss)?", "glba", "ffiec", "sox"])
            ),
            "wan": dict(
                zip(
                    TRANSPORTS,
                    [r"direct ?connect|dx", r"express ?route", r"sd[- ]?wan"],
                )
            ),
        }.items():
            found = _words(text, choices)
            if key == "cloud" and not found and key not in values:
                found = _words(" ".join(context), choices)
            if found:
                values[key] = found
        ha = re.search(
            r"\b(active[- /](?:active|passive|standby)|standalone|no ha)\b",
            text,
            re.IGNORECASE,
        )
        if ha:
            values["ha"] = ha[0].lower().replace(" ", "-")
        manager = re.search(
            r"\b(Panorama|SmartCenter|SmartConsole|FortiManager|Infoblox|Junos Space|local management)\b",
            text,
            re.IGNORECASE,
        )
        if manager:
            values["management"] = manager[0]
        purpose = re.search(
            r"\b(payment(?:s| gateway)?|settlement|corporate network|partner api|cardholder data|banking|CDE|SASE)\b",
            text,
            re.IGNORECASE,
        )
        if purpose and "business" not in values:
            values["business"] = purpose[0]

    if task == "bgp" and values.get("vendor") == ["PAN-OS"]:
        keys += ["vrf", "group"]
    if task == "policy" and (
        action := re.search(r"\b(allow|deny)\b", text, re.IGNORECASE)
    ):
        add("action", action[1])
    if task == "nat":
        typ = re.search(r"\b(dipp|dnat|snat|static nat)\b", text, re.IGNORECASE)
        if typ:
            add("nat_type", typ[0])
    if task == "rca":
        last = re.search(
            r"\b(?:last worked|worked last|worked|last successful)\s+([^,;\n]+)",
            text,
            re.IGNORECASE,
        )
        if last:
            values["last"] = last[1]
        site = re.search(r"\b(?:[\w-]+\.)+[a-zA-Z]{2,}\b", text, re.IGNORECASE)
        if site:
            values["site"] = site[0]
        other = re.search(
            r"\b(?:others?|other users|peers)\s+(?:can(?:not|'t)?|are|also|have|work)[^,;\n]*",
            text,
            re.IGNORECASE,
        )
        if other:
            values["others"] = other[0]

    aliases = {}
    for key in keys:
        if key in {"vendor", "cloud", "compliance", "wan", "ha", "evidence"}:
            continue
        for label in [key.replace("_", " "), *LABELS.get(key, "").split("|")]:
            if label:
                aliases[label] = key
    names = "|".join(
        x.replace(" ", r"[ _-]+") for x in sorted(aliases, key=len, reverse=True)
    )
    regex = re.compile(
        r"(?<![\w-])(" + names + r")\b(?:\s*[:=]\s*|[ \t]+(?:is |of |to )?)",
        re.IGNORECASE,
    )
    matches = list(regex.finditer(text))
    for i, m in enumerate(matches):
        key = aliases[re.sub("[ _-]+", " ", m[1].lower())]
        part = text[m.end() : matches[i + 1].start() if i + 1 < len(matches) else None]
        part = re.split(r"[;\n]", part)[0].strip(" ,.")
        if key not in {"advertised", "accepted"}:
            part = part.split(",")[0]
        part = re.sub(r"\s+(and|with|on|for|in|using)$", "", part, flags=re.IGNORECASE)
        if key == "nat_type" and not re.match(
            "snat|dnat|static|dipp", part, re.IGNORECASE
        ):
            continue
        if (
            key == "management"
            and "management" in values
            and not re.search("[:=]", m[0])
        ):
            continue
        if key == "others" and key in values and not re.search("[:=]", m[0]):
            continue
        if key == "translated_ip" and ":" in part:
            part, port = part.split(":", 1)
            add("translated_port", port)
        if (
            key == "metric"
            and task == "route"
            and "FortiGate" in values.get("vendor", [])
            and part.isdecimal()
            and int(part) > 255
        ):
            part = ""
        if key == "monitor":
            part = re.sub(r"^ip sla +", "", part, flags=re.IGNORECASE)
        add(key, part)
    if task in {"policy", "nat"}:
        for word, side in [("from", "source"), ("to", "destination")]:
            match = re.search(
                r"\b" + word + r"\s+([\w-]+)\s+(\d+\.\d+\.\d+\.\d+(?:/\d+)?)",
                text,
                re.IGNORECASE,
            )
            if match:
                add(side + "_zone", match[1])
                add(side + "_ip", match[2])
        if task == "policy" and (
            service := re.search(r"\b(?:tcp|udp)[ /:]\d+\b", text, re.IGNORECASE)
        ):
            add("port", service[0])
    missing = [key for key in keys if key not in values]
    if (
        previous
        and not matches
        and not invalid
        and len(missing) == 1
        and missing[0] not in {"vendor", "cloud", "wan", "ha", "compliance", "evidence"}
    ):
        add(missing[0], text)
    if (
        "metric" in values
        and "FortiGate" in values.get("vendor", [])
        and values["metric"] > 255
    ):
        invalid.append("metric")
        values.pop("metric")
    return values, [key for key in keys if key not in values], invalid
