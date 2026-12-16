"""Evidence-gated troubleshooting. Commands are display-only and read local files."""

from . import knowledge_brain as brain

# Scope question, decision point, regression test.
CHECKS = {
    brain.CORE: (
        "Which resolver, peer or destination and protocol are affected?",
        "Compare DNS response codes, neighbor resolution and longest-prefix match. For TCP compare SYN, SYN-ACK, ACK and resets. For UDP compare request and reply times. For TLS check name, trust chain and alerts.",
        "Replay one permitted flow and verify route stability and application response.",
    ),
    brain.VPN: (
        "Which peer, protected subnets and tunnel direction fail?",
        "Separate underlay reachability from IKE authentication, Child SA selectors, ESP or NAT-T counters and DPD. Compare tunnel routes and inner MTU. For remote access check identity and assigned routes.",
        "Verify both tunnel directions and rekey without widening selectors.",
    ),
    brain.SASE: (
        "Which private app segment or internet URL and device posture are affected?",
        "Compare ZCC posture and steering with a working endpoint. For ZIA inspect proxy decision and TLS trust. For ZPA verify synthetic DNS mapping, app segment port and App Connector health, then connector-side DNS and service reachability.",
        "Retest an entitled user and confirm an unauthorized identity stays denied.",
    ),
    brain.WAN: (
        "Which site, circuit, VRF and advertised prefix are affected?",
        "Have Core WAN compare circuit counters, BFD, BGP received and accepted prefixes and active next hops. Have NetSec validate symmetry across transit attachments, effective routes and inspection endpoints.",
        "Confirm backup path, failback, route scope and symmetric inspection.",
    ),
    brain.EDGE: (
        "Which site, gateway, URI or request ID identifies the affected path?",
        "Match the original and translated tuples to both session directions. Compare firewall verdict and end reason with WAF terminating rule, method, URI, body length and origin status. A 403 alone does not locate enforcement.",
        "Replay a sanitized boundary case and a negative control with enforcement intact.",
    ),
    brain.AI: (
        "Which host, client, server, tool and sanitized request ID are involved?",
        "Trace capability negotiation, argument validation, redaction and tool result independently. Compare every generated claim with its source field. Check that untrusted tool content cannot authorize writes.",
        "Use synthetic canaries to confirm redaction, blocked write attempts and independent approval.",
    ),
}


def build(text, isolation, *, diagnosis="", recovery="", missing=None):
    matches = brain.identify(text)
    domains = list(dict.fromkeys(domain for domain, _ in matches)) or [brain.CORE]
    topics = [t for _, t in matches]
    if domains == [brain.AI]:
        isolation = [
            "Can you share a sanitized tool trace, request ID and time window?"
            if "5-tuple" in line
            else "Does the same request succeed under another authorized test identity?"
            if "other users" in line
            else line
            for line in isolation
        ]
    if missing is not None and "site" in missing:
        isolation = [CHECKS[domains[0]][0], *isolation]
    if diagnosis:
        isolation = [diagnosis, *isolation]
    network = domains != [brain.AI]
    steps = (
        [
            "L1–L3 · Confirm link and interface counters, VLAN, VRF, forward and return routes and effective MTU.",
            "L4 · Correlate the time window and 5-tuple before and after NAT. Compare TCP flags and state or UDP replies at adjacent hops.",
            "L5–L7 · Follow the applicable IPsec, TLS, ZPA or WAF boundary. Stop at the first independently evidenced divergence.",
        ]
        if network
        else [
            "L1–L3 · For a remote transport, verify DNS, routing and path MTU. Local stdio has no network hop.",
            "L4 · For remote TCP compare session state and flags. For stdio check process lifetime and stream framing.",
            "L5–L7 · Verify TLS and authentication where applicable, then MCP framing and capability negotiation.",
        ]
    )
    for domain in domains:
        steps.append(CHECKS[domain][1])
    for topic in topics:
        if topic.name in {"BGP", "Direct Connect", "ExpressRoute", "GCP Interconnect"}:
            steps.append(
                "For BGP compare TCP/179, OPEN and NOTIFICATION events, session state and accepted routes against export policy."
            )
        elif topic.name in {
            "IKEv1",
            "IKEv2",
            "DNS",
            "ARP",
            "MSS",
            "QUIC",
            "TLS / PKI",
            "LLM",
            "GitOps",
            "DLP",
        }:
            steps.append(topic.mechanics)
    commands = list(dict.fromkeys(t.command for t in topics))
    if network:
        commands.insert(0, "tshark -n -r capture.pcapng -c 200")
    verify = []
    if network:
        verify.append(
            "Use TShark on an authorized local capture named capture.pcapng. Compare frame numbers, addresses and direction. A bounded sample or encrypted payload cannot establish absence."
        )
    if brain.AI in domains:
        verify.append(
            "From the repository environment, check the local audit chain. A count alone cannot prove an individual tool action."
        )
    verify.extend(dict.fromkeys(commands))
    if network:
        verify.append(
            "Confirm device platform and software release before requesting native CLI."
        )
    mitigation = [
        recovery
        or "Keep enforcement unchanged until the failing boundary is confirmed. Preserve the current revision and evidence."
    ]
    mitigation.append(
        "Terraform / Ansible GitOps PR: scope the smallest verified change, attach a reviewed plan and check-mode results, then require independent peer review and approved CHG. No automatic apply."
    )
    mitigation.extend(CHECKS[d][2] for d in domains)
    mitigation.append(
        "Rollback target <5 minutes, subject to rehearsal. At regression stop the rollout within 1 minute. By minute 3 restore the approved previous revision. Before minute 5 retest service and negative controls. Escalate if recovery is incomplete."
    )
    return {
        "Step 1 · Surgical isolation": isolation,
        "Step 2 · Layer-by-layer checklist": list(dict.fromkeys(steps)),
        "Step 3 · Read-only CLI and packet verification": verify,
        "Step 4 · Safe mitigation and GitOps rollback": mitigation,
    }


def format_steps(steps):
    return "\n\n".join(
        title + "\n" + "\n".join(lines) for title, lines in steps.items()
    )


def references(steps):
    commands = list(steps.values())[2]
    refs = []
    if any(item.startswith("tshark ") for item in commands):
        refs.append(brain.TSHARK)
    if any(item.startswith("python ") for item in commands):
        refs.append("src/netsec_mcp/grc_guard.py")
    return refs
