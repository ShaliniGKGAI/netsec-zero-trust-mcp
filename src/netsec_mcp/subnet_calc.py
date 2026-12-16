"""Bounded, offline IPv4/IPv6 arithmetic. Never enumerate hosts or contact a network."""

import ipaddress
import re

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


def _table(headers, rows):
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
    result["markdown"] = _table(("IPv" + str(network.version), str(network)), rows)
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
        "markdown": _table(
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
        "markdown": _table(("Check", "Result"), rows),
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
