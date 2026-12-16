"""Bounded, offline IPv4/IPv6 arithmetic. Never enumerate hosts or contact a network."""

import ipaddress
import re
from itertools import combinations

MAX_SUBNETS = 256
CALCULATOR = "Subnet & CIDR Calculator"
CLOUD_NOTE = "AWS/Azure planning estimate reserves the first four and final addresses. Provider subnet-size and service constraints still apply."


def _network(value):
    # Scoped addresses are interface-local and unsuitable for prefix comparisons.
    if not isinstance(value, str) or len(value) > 64 or "%" in value:
        raise ValueError("Enter an unscoped IPv4 or IPv6 address or CIDR.")
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ValueError(
            "Enter a valid IPv4 or IPv6 address or CIDR, including a valid prefix length."
        ) from None


def markdown_table(headers, rows):
    def line(row):
        return "| " + " | ".join(str(cell) for cell in row) + " |"

    return "\n".join(
        [line(headers), line(["---"] * len(headers)), *(line(row) for row in rows)]
    )


def _ranges(network):
    first, last = network.network_address, network.broadcast_address
    size = network.num_addresses
    # Match ipaddress.hosts(), including point-to-point and singleton prefixes.
    start = first + 1 if size > 2 else first
    end = last - 1 if size > 2 and network.version == 4 else last
    return {
        "cidr": str(network),
        "usable_hosts": int(end) - int(start) + 1,
        "usable_range": f"{start} – {end}",
        "cloud_usable_hosts": max(0, size - 5),
        "cloud_usable_range": f"{first + 4} – {last - 1}" if size > 5 else "None",
    }


def inspect_cidr(cidr: str) -> dict:
    """Normalize host bits and inspect endpoint ranges in constant space."""
    network = _network(cidr)
    ipv4 = network.version == 4
    result = {
        **_ranges(network),
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address) if ipv4 else None,
        "last_address": str(network.broadcast_address),
        "subnet_mask": str(network.netmask),
        "wildcard_mask": str(network.hostmask),
        "total_addresses": network.num_addresses,
    }
    rows = [
        ("Network address", result["network_address"]),
        ("Broadcast address", result["broadcast_address"] or "Not applicable to IPv6"),
        ("Subnet mask", result["subnet_mask"]),
        (
            "ACL wildcard mask" if ipv4 else "Host mask (inverse)",
            result["wildcard_mask"],
        ),
        ("Total addresses", result["total_addresses"]),
        ("Standard usable hosts", result["usable_hosts"]),
        ("Standard usable range", result["usable_range"]),
        ("AWS/Azure usable addresses", result["cloud_usable_hosts"]),
        ("AWS/Azure usable range", result["cloud_usable_range"]),
    ]
    if not ipv4:
        rows.insert(2, ("Last address", result["last_address"]))
    result["markdown"] = markdown_table(
        ("IPv" + str(network.version), str(network)), rows
    )
    result["note"] = CLOUD_NOTE
    return result


def split_cidr(cidr: str, new_prefix: int) -> dict:
    """Return a complete allocation table, rejecting impractically large splits."""
    parent = _network(cidr)
    if (
        type(new_prefix) is not int
        or not parent.prefixlen < new_prefix <= parent.max_prefixlen
    ):
        raise ValueError(
            f"Choose a prefix longer than /{parent.prefixlen} and at most /{parent.max_prefixlen}."
        )
    count = 1 << (new_prefix - parent.prefixlen)
    if count > MAX_SUBNETS:
        raise ValueError(
            f"Split would produce {count} subnets. Limit is {MAX_SUBNETS}. Split in smaller stages."
        )
    subnets = [_ranges(net) for net in parent.subnets(new_prefix=new_prefix)]
    rows = [
        (i, r["cidr"], r["usable_range"], r["cloud_usable_range"])
        for i, r in enumerate(subnets, 1)
    ]
    return {
        "cidr": str(parent),
        "new_prefix": new_prefix,
        "subnet_count": count,
        "subnets": subnets,
        "markdown": markdown_table(
            (
                "Zone #",
                "Subnet",
                f"Standard ({subnets[0]['usable_hosts']})",
                f"AWS/Azure ({subnets[0]['cloud_usable_hosts']})",
            ),
            rows,
        ),
        "note": CLOUD_NOTE,
    }


def check_cidr_overlap(cidr: str, compare_cidr: str) -> dict:
    """Evaluate address sets only. A single IP is a /32 or /128."""
    left, right = _network(cidr), _network(compare_cidr)
    same_family = left.version == right.version
    contains = same_family and right.subnet_of(left)
    inside = same_family and left.subnet_of(right)
    overlaps = same_family and left.overlaps(right)
    if left == right:
        relation = "Equal"
    elif contains:
        relation = "A contains B"
    elif inside:
        relation = "A is inside B"
    else:
        relation = "Disjoint" if same_family else "Different IP versions"
    rows = [
        ("A", str(left)),
        ("B", str(right)),
        ("Overlap", "Yes" if overlaps else "No"),
        ("Relationship", relation),
    ]
    return {
        "cidr": str(left),
        "compare_cidr": str(right),
        "overlaps": overlaps,
        "contains": contains,
        "contained_by": inside,
        "relationship": relation,
        "markdown": markdown_table(("Check", "Result"), rows),
        "note": "Address coverage only. Rule order, actions and BGP prefix-length conditions require separate review.",
    }


def calculate(cidr, new_prefix=0, compare_cidr=""):
    if compare_cidr:
        if new_prefix:
            raise ValueError("Choose either a split or a comparison.")
        return check_cidr_overlap(cidr, compare_cidr)
    if new_prefix:
        return split_cidr(cidr, new_prefix)
    return inspect_cidr(cidr)


def parse_request(text, *, active=False):
    """Parse only explicit calculator intents or bare operands in calculator mode."""
    text = text.strip().rstrip(".?!")
    if not text or "\n" in text or "=" in text:
        return None
    split = re.search(r"\b(?:split|subdivide|divide)\b", text, re.IGNORECASE)
    compare = re.search(
        r"\b(?:overlaps?|contains?|containment|inside|within|subnet of|falls? in)\b",
        text,
        re.IGNORECASE,
    )
    inspect = re.search(
        r"\b(?:subnet|cidr|wildcard(?: mask)?|netmask|usable hosts?|broadcast address)\b",
        text,
        re.IGNORECASE,
    )
    tokens = re.split(r"[\s,;]+", text)
    operands = [
        part.strip("()[]?")
        for part in tokens
        if part.count(".") >= 3 or part.count(":") >= 2
    ]
    if len(operands) == 2 and re.search(
        r"\b(?:in|compare|vs|covered by|part of)\b", text, re.IGNORECASE
    ):
        compare = True
    if active and not (split or compare or inspect) and len(operands) != len(tokens):
        return None
    if not operands or not (split or compare or inspect or active):
        return None
    if not active and not (split or compare) and "/" not in text:
        return None
    if split:
        target = re.search(
            r"(?:\s/|\binto\s+/?|\bto\s+/?)(\d{1,3})$", text, re.IGNORECASE
        )
        if not target or len(operands) != 1 or not int(target[1]):
            raise ValueError("Use split 203.0.113.0/24 into /26.")
        return operands[0], int(target[1]), ""
    if compare or (active and len(operands) == 2):
        if len(operands) != 2:
            raise ValueError("Supply two CIDRs or a CIDR and an IP to compare.")
        return operands[0], 0, operands[1]
    if len(operands) != 1:
        raise ValueError("Supply a single CIDR to inspect.")
    return operands[0], 0, ""


# Extract address literals only. Never interpret a log as a calculator command.
_LITERAL = re.compile(
    r"(?<![\w.:])(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-fA-F0-9:]{2,39})(?:/\d{1,3})?(?![\w:/]|\.\d)"
)


class EvidenceRanges:
    """Ephemeral within one turn. Persist only bounded, pseudonymized comparisons."""

    def __init__(self, guard):
        self.guard = guard
        self.items = {}

    def add(self, source, text):
        if len(self.items) >= 24:
            return
        for line_no, line in enumerate(text[:12000].splitlines(), 1):
            for match in _LITERAL.finditer(line):
                raw = match[0]
                if "." not in raw and raw.count(":") < 2:
                    continue
                try:
                    net = _network(raw)
                except ValueError:
                    continue
                masked = self.guard.scrub(raw)
                location = (
                    f"{source} line {line_no}, column {match.start() + 1} {masked}"
                )
                self.items.setdefault((str(net), "/" in raw), location)
                if len(self.items) >= 24:
                    return

    def findings(self):
        rows = []
        for ((a, a_prefix), src), ((b, b_prefix), dst) in combinations(
            self.items.items(), 2
        ):
            if not (a_prefix or b_prefix):
                continue
            check = check_cidr_overlap(a, b)
            if not check["overlaps"]:
                result = "CIDR mismatch (no overlap)"
            elif a_prefix and b_prefix:
                result = "CIDR overlap"
            else:
                result = "IP inside CIDR"
            rows.append(
                f"[VERIFIED EVIDENCE] {result}: A [{src}], B [{dst}]. {check['relationship']}."
            )
            if len(rows) == 12:
                break
        if rows:
            rows.append(
                "Address math only. Confirm object direction, VRF, NAT stage and prefix-length rules before attributing a failure."
            )
        return rows


def validation_summary(params):
    """Use explicitly identified fields rather than guessing a connected network."""
    fields = {}
    for key in (
        "destination_cidr",
        "interface_cidr",
        "source_ip",
        "destination_ip",
        "nat_pool",
        "translated_ip",
        "peer_ip",
        "next_hop",
        "advertised",
        "accepted",
    ):
        value = params.get(key)
        if isinstance(value, list):
            for i, network in enumerate(value, 1):
                fields[f"{key} {i}"] = network
        elif value and key not in {"advertised", "accepted"}:
            fields[key] = value
    if not any("/" in v for v in fields.values()):
        return None
    rows = []
    for label, network in fields.items():
        if "/" in network:
            data = inspect_cidr(network)
            rows.append(
                [
                    label,
                    data["cidr"],
                    data["network_address"],
                    data["subnet_mask"],
                    data["wildcard_mask"],
                    data["usable_range"],
                ]
            )
    checks = []
    for (name, a), (other, b) in combinations(fields.items(), 2):
        if "/" not in a and "/" not in b:
            continue
        check = check_cidr_overlap(a, b)
        checks.append(f"{name} vs {other}: {check['relationship']}")
    for key, container in (
        ("next_hop", "interface_cidr"),
        ("peer_ip", "interface_cidr"),
        ("translated_ip", "nat_pool"),
    ):
        if key not in fields:
            continue
        if container not in fields:
            checks.append(
                f"{key} containment unverified. Supply {container} to check it."
            )
            continue
        network = _network(fields[container])
        host = ipaddress.ip_address(fields[key])
        valid = host in network and (
            network.num_addresses <= 2
            or host not in (network.network_address, network.broadcast_address)
        )
        checks.append(
            f"{key} in {container}: "
            + (
                "usable"
                if valid
                else "mismatch or reserved endpoint. Review before approval."
            )
        )
    if not checks:
        checks.append("Supply another network or endpoint to check overlap.")
    checks.insert(
        0,
        "Overlap checks compare address sets only. Verify rule order, VRF and prefix-length conditions separately.",
    )
    table = markdown_table(
        (
            "Input",
            "CIDR",
            "Network address",
            "Mask",
            "ACL wildcard",
            "Standard usable range",
        ),
        rows,
    )
    return {"markdown": table, "checks": checks}


def planning_inputs(task, text):
    """Separate optional planning prefixes from the vendor's required fields."""
    design = task in {"design", "provision"}
    labels = (
        r"(?:allocated |parent |ipam )?(?:cidr|ipam block|parent block|ipam)|parent"
        if design
        else r"(?:egress |connected |interface |link )(?:subnet|cidr)|nat pool(?: cidr)?"
    )
    extra = {}

    def capture(match):
        label = match[1].lower()
        key = (
            "parent_cidr"
            if design
            else ("nat_pool" if label.startswith("nat") else "interface_cidr")
        )
        network = _network(match[2])
        if not design and network.version != 4:
            raise ValueError("Device drafts currently require IPv4 planning inputs.")
        extra[key] = str(network)
        return ";"

    remaining = re.sub(
        r"(?i)\b(" + labels + r")\s*[:=]?\s*([a-f0-9.:]+/\d+)\b", capture, text
    )
    if design and not extra:
        match = next((m for m in _LITERAL.finditer(text) if "/" in m[0]), None)
        if match:
            extra["parent_cidr"] = str(_network(match[0]))
            remaining = text[: match.start()] + ";" + text[match.end() :]
    return remaining, extra
