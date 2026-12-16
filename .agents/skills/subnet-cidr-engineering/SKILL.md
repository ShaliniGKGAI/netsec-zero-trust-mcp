---
name: subnet-cidr-engineering
description: Use calculate_subnet for firewall and routing incident analysis, segmented cloud IPAM design, ACL wildcard masks, next-hop checks and NAT pool validation. Use when comparing IPv4 or IPv6 objects, allocating subnets or reviewing address-dependent changes.
---

# Subnet and CIDR engineering

Use the local read-only netsec MCP tool. Work with authorized planning inputs or synthetic examples. The tool returns literal addresses. Never send incident secrets to a model or attempt to recover an IP from a pseudonym.

| Goal | calculate_subnet arguments | Python operation |
|---|---|---|
| Inspect a network | `cidr="198.51.100.0/26"` | `inspect_cidr` |
| Allocate four zones | `cidr="203.0.113.0/24", new_prefix=26` | `split_cidr` |
| Test membership | `cidr="198.51.100.0/26", compare_cidr="198.51.100.17"` | `check_cidr_overlap` |

Use one operation per call. The first operand is A and the second is B. Check both containment directions. Host bits normalize to the network boundary. A single IP is a /32 or /128. Split in stages when more than 256 rows would result.

## Troubleshoot

1. Ask for site or region, affected users, last success and time zone, VRF and the relevant rule or route revision. Establish whether each tuple is pre- or post-NAT.
2. Compare the source against its permitted source object and the destination against its destination object. Cite the exact log field or line and tool relationship. Different source and destination networks are normal. A disjoint pair alone cannot prove a denial.
3. Compare VPC and VNet blocks in both directions. Check whether they share a routing domain before calling overlap a conflict.
4. For BGP verify that the candidate is inside the configured prefix and that its prefix length satisfies the documented match range. An exact /24 entry does not automatically accept a /26. Check rule order and permit or deny action independently.

## Design

Confirm the IPAM parent, site boundaries, growth, HA needs and available address space. Check existing allocations before proposing four equal children at parent prefix + 2. Label CDE, Transit, App and DB. Report standard and cloud-usable ranges separately. For the AWS/Azure planning estimate reserve the first four and final address of each child. Check provider prefix restrictions, growth and service-specific allocations. IPv6 has no broadcast. Identify any demonstration block as synthetic. Never claim an IPAM reservation was made.

## Configure

- Inspect each prefix. The example /26 has mask `255.255.255.192` and inverse wildcard `0.0.0.63`. Confirm whether the target syntax expects a wildcard, mask or prefix.
- Compare the static next hop or BGP peer to the connected interface subnet. Verify the VRF and recursive routing or multihop design separately. Do not treat an advertised prefix as a connected link.
- Check NAT pool endpoints for family, ordering, containment, reservations and overlap with existing VIPs or pools. Review proxy ARP and reverse routing independently.
- Attach the validation summary and negative controls to the GitOps PR. Require peer review, approved CHG and tested rollback. Never apply changes.

## Evidence discipline

Follow AGENTS.md. Tag [VERIFIED EVIDENCE] only with exact field or frame citations. Use [HYPOTHESIS — Requires Verification] only with an explicit observation and documented read-only command for the confirmed platform and release. Never invent commands, logs, IPs or rule names. If incident telemetry is missing or empty, say "No matching telemetry found" and request a sanitized log, capture or affected 5-tuple and time window. Keep calculated relationships distinct from observed enforcement.
