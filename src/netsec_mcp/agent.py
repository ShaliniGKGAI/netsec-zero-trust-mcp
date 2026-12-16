"""Offline, deterministic network engineering orchestration."""

import argparse
import csv
import json
import re
from pathlib import Path

from PIL.Image import DecompressionBombError

from . import knowledge_brain as brain
from . import server as s
from . import subnet_calc
from . import troubleshooting_playbooks as playbooks
from .architect import CLI, PROFILES, design_intake
from .discovery import QUESTIONS, collect, intent
from .grc_guard import Session, audit, ticket
from .ingest import MAX_BYTES, TYPES, extract
from .templates import review

NO_DATA = "No matching telemetry found"
REQUEST = (
    "Please provide a sanitized log, screenshot, packet capture or the affected "
    "5-tuple (source IP, destination IP, source port, destination port and protocol) "
    "with the time window and time zone."
)
VERIFIED = "[VERIFIED EVIDENCE]"


def interpret(evidence, fix):
    """Retain the legacy review interface using cited local observations only."""
    facts = citations(evidence)
    return next(
        (line for line in facts if re.search(r"(?i)\b(deny|block|drop|reset)\b", line)),
        facts[0] if facts else NO_DATA,
    )


def citations(payload):
    sources = {
        "waf": "query_waf_events",
        "firewall": "query_firewall_logs",
        "sase": "query_zscaler_logs",
        "capture": "inspect_pcap_anomalies",
    }
    facts = []
    for key, source in sources.items():
        for index, row in enumerate(payload.get(key, [])):
            path = f"{source}.records[{index}]"
            if isinstance(row, dict):
                facts.extend(
                    f"{VERIFIED} {path}.{field} = {row[field]}"
                    for field in ("action", "reason", "rule")
                    if row.get(field) is not None
                )
            else:
                facts.append(f"{VERIFIED} {path} = {row}")
    return facts


# Parse only scrubbed inputs. Raw field values never become Terraform or Ansible.
HOP = re.compile(
    r"\[(ZPA|ZIA|PAN[-_ ]?OS|AWS[-_ ]?WAF|Cloudflare|CloudGuard|SRX|FortiGate)\]",
    re.IGNORECASE,
)
FIELD = re.compile(
    r"""(?<![\w.-])([a-zA-Z][\w.-]{0,48})\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s,;|]+))"""
)
FIELDS = {
    "action",
    "decision",
    "verdict",
    "status",
    "result",
    "rule",
    "ruleid",
    "rulename",
    "terminatingruleid",
    "sessionendreason",
    "reason",
    "requestid",
    "traceid",
    "correlationid",
    "httpstatus",
    "statuscode",
    "responsecode",
    "responsecodesent",
    "bodybytes",
    "bodysize",
    "requestbodysize",
    "requestbodysizebytes",
    "requestbodylimitbytes",
    "bodysizebytes",
    "limit",
    "matchedrule",
    "httprequestid",
    "bodylimit",
    "bodylimitbytes",
    "limitbytes",
    "maxbodybytes",
    "requestbodybytes",
    "event",
    "policy",
    "error",
    "message",
}
DENIAL = {"deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected"}
DECISIONS = {"action", "decision", "verdict", "result", "status"}


def _key(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _event(source, tag, pairs):
    fields = {
        key: str(value)
        for key, value in pairs
        if _key(key) in FIELDS and isinstance(value, (str, int)) and str(value).strip()
    }
    keys = {_key(k) for k in fields}
    if not fields or not (
        tag
        or keys
        & (DECISIONS - {"status"} | {"ruleid", "sessionendreason", "terminatingruleid"})
    ):
        return None
    return {"source": source, "hop": tag or "Unspecified device", "fields": fields}


def _events(source, text):
    """Keep record boundaries and citations even when several hops share a line."""
    try:
        rows = json.loads(text)
    except (ValueError, RecursionError):
        rows = None
    if isinstance(rows, (dict, list)):
        for i, row in enumerate(rows if isinstance(rows, list) else [rows]):
            if not isinstance(row, dict):
                continue
            tag = next(
                (
                    str(v)
                    for k, v in row.items()
                    if _key(k) in {"vendor", "platform", "product", "hop", "service"}
                    and isinstance(v, str)
                ),
                "",
            )
            path = f"{source}[{i}]" if isinstance(rows, list) else source
            if isinstance(row.get("fields"), dict):
                row = row["fields"]
                path += ".fields"
            if event := _event(path, tag, row.items()):
                yield event
        return
    for number, line in enumerate(text.splitlines(), 1):
        tags = list(HOP.finditer(line))
        for i, tag in enumerate(tags or [None]):
            start = tag.end() if tag else 0
            stop = tags[i + 1].start() if i + 1 < len(tags) else len(line)
            fragment = line[start:stop]
            pairs = [
                (m[1], m[2] or m[3] or m[4] or "") for m in FIELD.finditer(fragment)
            ]
            location = f"{source} line {number}, column {start + 1}"
            if event := _event(location, tag[0] if tag else "", pairs):
                yield event
            elif tag and re.match(
                r"^\s*(?:action\s*:\s*)?(?:allow(?:ed)?|connected|success|block(?:ed)?|deny|denied|rst|reset|HTTP\s+403)\b",
                fragment,
                re.IGNORECASE,
            ):
                yield {
                    "source": location,
                    "hop": tag[0],
                    "fields": {"message": fragment.strip()},
                }


def _structured_report(ref, payload):
    events = [e for key, text in payload.items() for e in _events(key, text)]
    if not events:
        return None
    facts = []
    denials = []
    ids = set()
    for event in events:
        fields = event["fields"]
        facts.append(
            f"{VERIFIED} {event['source']} {event['hop']} "
            + ", ".join(f"{k}={v}" for k, v in fields.items())
        )
        if any(_key(k) in DECISIONS and v.lower() in DENIAL for k, v in fields.items()):
            denials.append(event)
        ids.update(
            v
            for k, v in fields.items()
            if _key(k) in {"requestid", "traceid", "correlationid"}
        )
    desired = {"preserve_existing_controls": True}
    if len(ids) > 1 or len(denials) > 1:
        conclusion = "Multiple identifiers or denials. Resolve each request separately before assigning cause."
        fix = "Correlate one request ID and time window at a time before proposing a rule change."
        desired["review"] = "correlate_requests"
    elif denials:
        denied = denials[0]
        conclusion = f"Denial recorded at {denied['hop']} ({denied['source']})."
        fields = {_key(k): v for k, v in denied["fields"].items()}
        size_event = any(
            k in fields
            for k in (
                "bodybytes",
                "bodysize",
                "requestbodybytes",
                "requestbodysize",
                "requestbodysizebytes",
                "bodysizebytes",
            )
        ) or any(
            re.search(
                r"body.*(?:size|limit|large)|(?:size|limit|large).*body",
                v,
                re.IGNORECASE,
            )
            for k, v in fields.items()
            if k in {"rule", "ruleid", "terminatingruleid", "reason", "message"}
        )
        limits = {
            int(v)
            for k, v in fields.items()
            if (
                k in {"bodylimitbytes", "requestbodylimitbytes", "maxbodybytes"}
                or (size_event and k == "limitbytes")
            )
            and re.fullmatch(r"[1-9][0-9]{0,8}", v)
        }
        if len(limits) == 1:
            limit = limits.pop()
            desired["client_max_body_bytes"] = limit
            fix = f"Confirm the API contract and matched rule before capping the client request body at the recorded {limit} bytes. Test at and above the limit."
        elif size_event:
            desired["review"] = "request_body_limit"
            fix = "Verify the matched rule and configured byte limit against the API contract. If confirmed, bound the client payload and retest the boundary."
        else:
            desired["review"] = "denying_policy"
            fix = "Review the denying action and matched policy with its owner. Confirm the intended scope before changing enforcement."
    else:
        conclusion = "No explicit deny action in the supplied records. The enforcing hop remains unconfirmed."
        desired["review"] = "session_and_response"
        fix = "Compare session termination and response fields with the matching gateway and application logs."
    if len(events) > 1 and (
        not ids
        or any(
            not any(
                _key(k) in {"requestid", "traceid", "correlationid"}
                for k in e["fields"]
            )
            for e in events
        )
    ):
        conclusion += " A common request across hops is unconfirmed."
    payload["observations"] = events
    result = report(
        "local",
        ref,
        payload,
        "\n".join([conclusion, *facts]),
        fix,
        False,
        "local",
        desired=desired,
    )
    result["RCA"]["1 Scope"] = (
        f"Supplied telemetry - {len(events)} record(s) in input order"
    )
    return result


ACCESS_QUESTIONS = {
    "site": "Which site is returning HTTP 403?",
    "others": "Can other users with the same role access it?",
    "last": "When did it last work for the affected user?",
}


def refine_access(previous, site, others, last):
    """Continue from the scrubbed evidence without reopening an attachment."""
    from urllib.parse import urlsplit

    ref = previous["ticket_id"]
    audit("refine_access", None if ref == "UNASSIGNED" else ref)
    guard = Session()
    host = urlsplit(site.strip() if "://" in site else "//" + site.strip()).hostname
    if host and not re.fullmatch(r"[\w.:-]+", host):
        raise ValueError("Invalid hostname")
    context = guard.scrub(
        {"site": host or "Unknown", "others": others, "last": last.strip() or "Unknown"}
    )
    evidence = {**previous["RCA"]["2 Evidence"], "access_context": context}
    check = {
        "Yes": "Compare the affected user's roles, session and device posture with a successful user's",
        "No": "Check for shared gateway, WAF or application policy changes affecting multiple users",
        "Unknown": "Ask a colleague with the same role to test the same page on the same network",
    }[others]
    if host:
        check += f". Filter access logs for {context['site']}"
    if last.strip().lower() in {"never", "never worked"}:
        check += ". Verify initial access provisioning and group assignment"
    elif last.strip().lower() not in {"", "unknown"}:
        check += f". Review changes between the last successful access ({context['last']}) and the first denial"
    else:
        check += ". Find the most recent successful request in the access logs"
    check += ". Match the failed request ID across gateway and application logs"
    return report(
        "local",
        ref,
        evidence,
        previous["RCA"]["3 Diagnosis"],
        check + ". " + REQUEST,
        False,
        "unknown",
    )


def _steps(text, observed, missing, context=()):
    diagnosis = observed["RCA"]["3 Diagnosis"] if observed else ""
    recovery = (
        observed["RCA"]["4 Recovery"] if observed and NO_DATA not in diagnosis else ""
    )
    questions = [QUESTIONS[k] for k in missing if k != "site"]
    return playbooks.build(
        text,
        [*context, *questions],
        diagnosis=diagnosis,
        recovery=recovery,
        missing=missing,
    )


def run(case="local", ticket_id=None, live=True, *, prompt="", name="", data=None):
    session = Session()
    ranges = subnet_calc.EvidenceRanges(session)
    ranges.add("prompt", prompt)
    result = _run(
        case,
        ticket_id,
        live,
        prompt=prompt,
        name=name,
        data=data,
        session=session,
        ranges=ranges,
    )
    if "RCA" in result:
        if findings := ranges.findings():
            result["RCA"]["3 Diagnosis"] += "\n" + "\n".join(findings)
        evidence = result["RCA"]["2 Evidence"]
        text = str(evidence)[:24000]
        steps = _steps(text, result, ["site", "others", "last", "evidence"])
        result["playbook"] = steps
        result["references"] = playbooks.references(steps)
        result["content"] = playbooks.format_steps(steps)
    return result


def _calculator_reply(prompt, previous=None):
    if prompt.strip().casefold() == subnet_calc.CALCULATOR.casefold():
        return {
            "content": "Inspect a CIDR, split a network or compare two address ranges. You can also type a CIDR below.",
            "calculator": True,
        }
    # Planning operands must be parsed before pseudonymization. Never parse uploads.
    if previous in ("design", "provision") and re.search(
        r"(?i)\b(?:parent|ipam|allocated)\b", prompt
    ):
        return None
    if previous not in (None, "calculator") and not re.match(
        r"(?i)^\s*(?:please\s+)?(?:subnet|cidr|split|subdivide|divide|inspect|check|calculate|compare|overlap|is|does|what|how many)\b",
        prompt,
    ):
        return None
    if (
        not re.match(
            r"(?i)^\s*(?:check overlap|split|subnet|inspect|calculate)\b", prompt
        )
        and re.search(
            r"(?i)\b(?:src|dst|denied|blocked|dropped|permitted|configured|vpc|vnet)\b",
            prompt,
        )
        and not re.search(r"(?i)\b(?:overlaps?|within|inside|contains?)\b", prompt)
    ):
        return None
    words = " ".join(word for word in prompt.split() if word.count(":") < 2)
    if brain.FAULT.search(words) or brain.TROUBLESHOOT.search(words):
        return None
    if re.search(
        r"(?i)\b(?:configure|draft|design|provision|add|create|modify|update|advertise|allow|deny|vrf|next[ -]hop|egress interface|destination cidr|static route|pbr)\b",
        words,
    ):
        return None
    try:
        args = subnet_calc.parse_request(prompt, active=previous == "calculator")
        if not args:
            return None
        result = s.calculate_subnet(*args)
    except ValueError as exc:
        return {"content": str(exc)}
    table = result["markdown"]
    return {
        "content": table + "\n\n" + result["note"],
        "table": table,
        "calculation": result,
    }


def _run(case, ticket_id, live, *, prompt, name, data, session, ranges):
    token = s.investigation.set(session)
    try:
        if data is not None or prompt or case == "local":
            ref = audit("analyze_evidence", ticket_id)
            payload = {
                "prompt": "\n".join(
                    s.guard().scrub(line) for line in prompt.splitlines()
                )[:4000]
            }
            if data is not None:
                payload["attachment"] = extract(
                    name,
                    data,
                    s.guard(),
                    examine=lambda text: ranges.add("attachment", text),
                )
            if structured := _structured_report(ref, payload):
                return structured
            if data is None and prompt.strip():
                if calculation := _calculator_reply(prompt):
                    return calculation
                task = _route(payload["prompt"], None)
                if (
                    task == "knowledge"
                    and ranges.findings()
                    and not brain.CONCEPT.search(prompt)
                ):
                    task = "rca"
                if task == "knowledge":
                    return brain.answer(payload["prompt"])
                if task != "rca":
                    return chat_turn([], prompt, ticket_id=ticket_id, session=s.guard())
            text = payload.get("attachment", "")
            cause = NO_DATA
            if text and text not in {"No readable text", "[]", "[{}]", "[null]"}:
                if Path(name).suffix.lower() in {".pcap", ".pcapng"}:
                    if not text.startswith("Frames 0,"):
                        detail = (
                            "TCP resets observed"
                            if "tcp.flags.reset=1" in text
                            else "Capture summary"
                        )
                        cause = f"{VERIFIED} {detail} [attachment: {text}]"
                else:
                    # Cite only literal matched tokens. Do not turn a log string into a causal claim.
                    for i, line in enumerate(text.splitlines(), 1):
                        hit = re.search(
                            r"\b(?:403|413|deny|denied|drop|dropped|block|blocked|rst|RT_FLOW_SESSION_DENY)\b",
                            line,
                            re.IGNORECASE,
                        )
                        if hit:
                            cause = f"{VERIFIED} Scrubbed attachment line {i}, column {hit.start() + 1} contains {hit[0]!r}. Cause unconfirmed."
                            break
            followup = re.search(r"\b403\b", text + " " + payload["prompt"])
            if followup:
                source = "attachment" if re.search(r"\b403\b", text) else "prompt"
                cause += f" HTTP 403 Forbidden inquiry [user {source}: 403]."
            result = report(
                "local",
                ref,
                payload,
                cause,
                "Please include the request ID if available. " + REQUEST,
                False,
                "unknown",
            )
            if followup:
                result.update(questions=ACCESS_QUESTIONS, ticket_id=ref)
            return result
        replies = {
            "sase": s.query_zscaler_logs(ticket_id, case),
            "firewall": s.query_firewall_logs(ticket_id, case),
            "waf": s.query_waf_events(ticket_id, case),
            "capture": s.inspect_pcap_anomalies(ticket_id, case),
        }
        missing = [
            key
            for key, r in replies.items()
            if r.get("status") == s.NO_MATCH
            or not r.get("count")
            or not r.get("records")
        ]
        payload = {
            key: [] if key in missing else r["records"] for key, r in replies.items()
        }
        facts = citations(payload)
        cause = "\n".join(facts)
        if missing:
            cause = (
                f"{NO_DATA} ({', '.join(missing)}, count=0). " + REQUEST + "\n" + cause
            ).strip()
        plan_allowed = not missing and bool(facts) and case in s.CASES
        return report(
            case,
            ticket(ticket_id),
            payload,
            cause or NO_DATA,
            "Fixture proposal [sample_telemetry.json/"
            + case
            + "/fix] "
            + s.guard().scrub(s.CASES[case]["fix"])
            if plan_allowed
            else REQUEST,
            live and plan_allowed,
            case if plan_allowed else "unknown",
        )
    finally:
        s.investigation.reset(token)


def report(scope, ref, payload, cause, fix, live, case, *, desired=None):
    result = {
        "RCA": {
            "1 Scope": "Local evidence"
            if scope == "local"
            else f"Synthetic financial flow / {scope}",
            "2 Evidence": payload,
            "3 Diagnosis": cause,
            "4 Recovery": fix,
        },
        "ServiceNow": f"{ref} | INC {cause} | Next step {fix}",
    }
    if case == "unknown":
        return result
    # Local review inputs use controlled fields, never raw log strings.
    if desired is None:
        desired = {"review_source": f"data/sample_telemetry.json/{case}/fix"}
    plan = json.dumps(
        {"flow": case, "remediation": fix, "desired": desired, "requires_review": True}
    )
    fix = fix.rstrip(".")
    result.update(
        {
            "Terraform": "locals {\n  proposed_change = " + plan + "\n}",
            "Ansible": "- hosts: localhost\n  gather_facts: false\n  vars:\n    change: "
            + plan
            + "\n  tasks:\n    - ansible.builtin.assert:\n        that:\n          - change.requires_review\n          - change.desired is mapping",
            "ServiceNow": f"{ref} | INC {cause} | CHG {fix}. Require owner approval, replay and rollback plan.",
        }
    )
    if "client_max_body_bytes" in desired:
        result["Ansible"] += (
            "\n          - change.desired.client_max_body_bytes | int > 0"
        )
    if live:
        result["Local review"] = interpret(payload, fix)
    return result


SAMPLES = {
    "Troubleshoot a 403": "Investigate this 403:\n[ZPA] request_id=demo status=connected\n[PAN-OS] request_id=demo action=allow\n[AWS-WAF] request_id=demo action=BLOCK rule_id=body-limit body_limit_bytes=8192 status=403",
    "Design a hybrid network": "Design a corporate network with Palo Alto and Check Point. Business: payment service; compliance: PCI-DSS and GLBA; cloud: AWS, Azure and on-prem; WAN: Direct Connect and ExpressRoute; management: Panorama and SmartCenter; HA: active/passive",
    "Draft a NAT change": "Configure PAN-OS DNAT. Source zone: partner; source IP: 192.0.2.0/24; destination zone: outside; VIP: 198.51.100.10; translated IP: 203.0.113.10; translated port: 443; proxy ARP: yes; return route: yes",
    "Configure BGP": "Configure FortiGate BGP. Local ASN: 64512; peer ASN: 64513; peer IP: 192.0.2.2; interface: port1; zone: transit; advertised: EXPORT_APP; accepted: IMPORT_WAN; BFD: enabled; graceful restart: disabled",
}


def _chat_evidence(payload, ref):
    """Combine scrubbed observations, keeping the source of each record explicit."""
    result = _structured_report(ref, dict(payload))
    findings = []
    for source, text in payload.items():
        if source.endswith((".pcap", ".pcapng")):
            if not text.startswith("Frames 0,"):
                findings.append(f"{VERIFIED} {source} {text}")
        elif not result and "file" in source:
            for i, line in enumerate(text.splitlines(), 1):
                hit = re.search(
                    r"\b(deny|denied|drop|block|403|413|reset|rst)\b",
                    line,
                    re.IGNORECASE,
                )
                if hit:
                    findings.append(
                        f"{VERIFIED} {source} line {i}, column {hit.start() + 1} contains {hit[0]!r}"
                    )
                    break
    if findings:
        if result:
            result["RCA"]["3 Diagnosis"] += "\n" + "\n".join(findings)
        else:
            result = report(
                "local",
                ref,
                payload,
                "\n".join(findings),
                "Confirm the request ID, timestamp and matching gateway decision before attributing cause.",
                False,
                "unknown",
            )
    return result


def _triage(state, evidence, ref):
    state["evidence"] = evidence
    observed = _chat_evidence(evidence, ref)
    if checks := state.get("cidr_checks"):
        if not observed:
            observed = report(
                "local", ref, dict(evidence), NO_DATA, REQUEST, False, "unknown"
            )
        observed["RCA"]["3 Diagnosis"] += "\n" + "\n".join(checks)
    slots = state["params"]
    lines = []
    text = "\n".join(evidence.values())[:24000]
    missing = state["missing"]
    if observed and NO_DATA not in observed["RCA"]["3 Diagnosis"]:
        state["missing"] = []
    elif not observed and not state.get("guide"):
        lines.append(NO_DATA + ".")
    if "others" in slots:
        if re.search(
            r"\b(no|cannot|can't|also|fail|unable)\b", slots["others"], re.IGNORECASE
        ):
            lines.append(
                "Compare shared gateway and policy revisions across the affected users."
            )
        else:
            lines.append(
                "Compare roles, device posture and session permissions with a working user."
            )
    if "site" in slots:
        lines.append("Filter logs for " + slots["site"] + ".")
    if "last" in slots:
        lines.append(
            "Use the reported time (" + slots["last"] + ") to narrow the search."
        )
    steps = _steps(text, observed, missing, lines)
    reply = {
        "content": playbooks.format_steps(steps),
        "playbook": steps,
        "references": playbooks.references(steps),
    }
    if observed:
        reply["report"] = observed
    else:
        reply["preview"] = evidence
    return reply


def _draft(task, params, ticket_id):
    plan = intake = None
    if task in {"design", "provision"}:
        scope = params["business"].lower()
        profile = next(
            (
                k
                for word, k in [
                    ("settlement", "settlement"),
                    ("cde", "cde"),
                    ("cardholder", "cde"),
                    ("partner", "sase"),
                    ("sase", "sase"),
                ]
                if word in scope
            ),
            "corporate",
        )
        plan = s.design_security_architecture(
            profile,
            params["cloud"],
            params["vendor"],
            ticket_id,
            params.get("parent_cidr"),
        )
        intake = design_intake(
            plan,
            params["business"],
            params["compliance"],
            params["wan"],
            params["management"] + " / " + params["ha"],
        )
    package = review(task, params, ticket_id or "", plan, intake)
    intro = "I prepared a review draft from the supplied settings. Check the inputs and platform assumptions before peer review."
    if task == "bgp":
        intro += " Confirm prefix filters, peer group, BFD and graceful restart on both ends before activation."
    if task == "nat":
        intro += " Validate the translated service, proxy ARP and return route with the application owner."
    if task in {"route", "pbr"}:
        intro += (
            " Confirm the routing context, probe and failover behavior on both paths."
        )
    reply = {"draft": package, "plan": plan, "intake": intake}
    if plan:
        ipam = plan["ipam"]
        package["ipam"] = ipam
        heading = "Zone Segmentation & WAN IPAM"
        if ipam["example"]:
            heading += " (synthetic example; supply a parent CIDR to replace it)"
        rows = ipam["zones"]
        table = subnet_calc.markdown_table(
            ("Zone", "Subnet", "Standard usable", "AWS/Azure usable", "Reserved"),
            [
                (
                    r["zone"],
                    r["cidr"],
                    r["usable_range"],
                    r["cloud_usable_range"],
                    r["cloud_reserved"],
                )
                for r in rows
            ],
        )
        reply["engineering"] = {
            "title": heading,
            "markdown": table,
            "checks": [subnet_calc.CLOUD_NOTE],
        }
    elif summary := subnet_calc.validation_summary(params):
        package["cidr_validation"] = summary
        reply["engineering"] = {
            "title": "CIDR & Wildcard Validation Summary",
            **summary,
        }
    if section := reply.get("engineering"):
        intro += (
            "\n\n"
            + section["title"]
            + "\n"
            + section["markdown"]
            + "\n"
            + "\n".join(section["checks"])
        )
    reply["content"] = intro
    return reply


def _design_followup(messages, text, ticket_id):
    from .architect import validate_architecture_plan
    from .changes import fingerprint, prepare_change

    prior = next((m for m in reversed(messages) if m.get("plan")), None)
    if not prior:
        return {
            "content": "Generate a design first so I can use its approved segment names and platform placements."
        }
    plan = prior["plan"]
    if text.lower().startswith("check flow"):
        matched = re.fullmatch(
            r"check flow (.+?) to (.+?)(?: port| tcp) (\d+)[, ]+symmetric(?: return)? (yes|no)(?:[, ]+appliance (yes|no))?\.?",
            text.strip(),
            re.IGNORECASE,
        )
        names = {n.lower(): n for n in plan["segments"]}
        if not matched or any(matched[i].lower() not in names for i in (1, 2)):
            return {
                "content": "Use Check flow SOURCE to DESTINATION port 443, symmetric yes, appliance yes. Available segments: "
                + ", ".join(plan["segments"])
            }
        verdict = validate_architecture_plan(
            plan,
            names[matched[1].lower()],
            names[matched[2].lower()],
            int(matched[3]),
            matched[4].lower() == "yes",
            tgw_appliance_mode=(matched[5] or "yes").lower() == "yes",
        )
        return {
            "content": verdict["status"] + " - " + " ".join(verdict["reasons"]),
            "verification": verdict["commands"],
        }
    args = dict(re.findall(r"\b(device|location|revision|rollback)=([\w.-]+)", text))
    if (
        not ticket_id
        or not ticket_id.startswith("CHG")
        or not {"device", "location", "rollback"} <= args.keys()
    ):
        return {
            "content": "Use ticket=CHG0001234 prepare request device=alias location=AWS rollback=reference with your own change ID. Include revision=current for an update."
        }
    update = "revision" in args
    request = prepare_change(
        plan,
        operation="update" if update else "create",
        device=args["device"],
        location=args["location"],
        change_id=ticket_id,
        current_revision=args.get("revision", ""),
        rollback=args["rollback"],
        review_digest=fingerprint(prior["draft"]),
    )
    return {
        "content": "Pending peer review and independent approval. Keep this request with the original design draft.",
        "request": request,
    }


def _route(text, previous):
    if brain.GREETING.fullmatch(text.strip()):
        return "knowledge"
    if brain.TROUBLESHOOT.search(text):
        if re.match(
            r"(?i)^\s*(?:how (?:to|do (?:i|we)|can (?:i|we))|explain how to|steps to)\b",
            text,
        ) and not brain.FAULT.search(text):
            return "guide"
        return "rca"
    action = re.search(
        r"(?i)\b(?:configure|add|create|deploy|design|provision|draft|modify|architect|set up|update|generate)\b",
        text,
    )
    if brain.COMPARE.search(text):
        return "knowledge"
    if brain.FAULT.search(text) and (
        not brain.CONCEPT.search(text)
        or re.search(
            r"(?i)\b(?:my|our|this|users?|i|we|is down|is failing|can't|cannot|has stopped)\b",
            text,
        )
    ):
        return "rca"
    if brain.CONCEPT.search(text) and not (
        action and re.match(r"(?i)^how (?:to|do i|can i|do we|can we)\b", text)
    ):
        return "knowledge"
    return intent(text, previous) or "knowledge"


MENU_COMMANDS = {"go back", "back", "cancel", "menu", "reset", "start over"}


def chat_turn(
    messages,
    prompt="",
    *,
    files=(),
    context=(),
    ticket_id=None,
    session=None,
    new=False,
):
    """Append a user/assistant pair. State belongs to the caller, never a process global."""
    if not files and " ".join(prompt.casefold().split()) in MENU_COMMANDS:
        messages.clear()
        return {
            "role": "assistant",
            "content": "Main Menu",
            "state": {},
            "navigation": "menu",
        }
    guard = session or Session()
    prior = {} if new or not messages else messages[-1].get("state", {})
    # Only an explicit chat prefix can set metadata. Never infer it from evidence.
    prefix = re.match(r"(?i)^\s*ticket=([^\s]+)\s+", prompt)
    if prefix:
        ticket_id = prefix[1].upper()
        prompt = prompt[prefix.end() :]
    elif ticket_id is None and prior.get("ticket") not in (None, "UNASSIGNED"):
        ticket_id = prior["ticket"]
    ref = audit("chat_turn", ticket_id)
    if prior.get("ticket", ref) != ref:
        prior = {}
    clean = "\n".join(guard.scrub(line) for line in prompt.splitlines())[:12000]
    ranges = subnet_calc.EvidenceRanges(guard)
    safe_files = {}
    errors = []
    if len(files) > 8 or sum(len(data) for _, data in files) > MAX_BYTES * 2:
        raise ValueError("Use up to eight attachments and 16 MiB total.")
    index = len(messages) // 2 + 1
    ranges.add(f"turn {index} prompt", prompt)
    for i, (name, data) in enumerate(files, 1):
        kind = Path(name).suffix.lower()
        source = f"turn {index} file {i}{kind if kind[1:] in TYPES else ''}"
        try:
            safe_files[source] = extract(
                name,
                data,
                guard,
                examine=lambda text, source=source: ranges.add(source, text),
            )
        except (
            ValueError,
            TypeError,
            OSError,
            RecursionError,
            csv.Error,
            DecompressionBombError,
        ):
            errors.append(f"File {i} could not be read. Check the format and size.")
    user = {"role": "user", "content": clean, "files": list(safe_files)}
    if ticket_id:
        user["ticket"] = ref
    if not files and clean.lower().startswith(("check flow ", "prepare request")):
        reply = _design_followup(messages, clean, ticket_id)
        reply.update(role="assistant", state=prior)
        messages.extend([user, reply])
        return reply
    if not files and clean.strip().casefold() == "configure":
        reply = {
            "role": "assistant",
            "content": "Which change should we draft? Choose BGP, a static route, PBR, NAT, a firewall policy or a new device. Include the platform and any known CIDRs.",
            "state": {},
        }
        messages.extend([user, reply])
        return reply
    previous = prior.get("task")
    has_logs = any(_events("prompt", clean))
    if (
        not files
        and not has_logs
        and (calculation := _calculator_reply(prompt, previous))
    ):
        state = (
            prior
            if previous and not calculation.get("calculator")
            else {"task": "calculator", "ticket": ref}
        )
        calculation.update(role="assistant", state=state)
        messages.extend([user, calculation])
        return calculation
    task = _route(clean, None if previous == "calculator" else previous)
    if files or (
        has_logs
        and not (
            task == "policy"
            and not HOP.search(clean)
            and not re.search("rule_id|session_end_reason", clean, re.IGNORECASE)
        )
    ):
        task = "rca"
    if task == "knowledge" and ranges.findings() and not brain.CONCEPT.search(clean):
        task = "rca"
    if task == "knowledge":
        reply = dict(brain.answer(clean), role="assistant", state=prior)
        if "[REDACTED_" in clean:
            reply["preview"] = {"prompt": clean}
        messages.extend([user, reply])
        return reply
    guide = task == "guide"
    if guide:
        task = "rca"
    fresh_incident = (
        previous == task == "rca"
        and not has_logs
        and not files
        and not re.search(
            r"(?i)\b(?:same|still|also|again|previous|that|this|above)\b", clean
        )
        and (
            brain.TROUBLESHOOT.search(clean)
            or (not prior.get("missing") and brain.FAULT.search(clean))
        )
    )
    if (
        fresh_incident
        or previous != task
        or guide
        or (
            not prior.get("missing")
            and re.match(r"(?i)(create|configure|new|add|design|provision)\b", clean)
        )
    ):
        prior = {}
    # Only the typed configuration request supplies CLI parameters. File text is never parsed as instructions.
    if task == "rca":
        answers, extra = clean, {}
    else:
        answers, extra = subnet_calc.planning_inputs(task, prompt)
        if task in {"design", "provision"}:
            answers = guard.scrub(answers)
    pending = prior.get("missing", [])
    if pending and task != "rca":
        numbered = re.findall(r"(?m)^\s*(\d+)[.)]\s*(.+)$", answers)
        if numbered and all(0 < int(n) <= len(pending) for n, _ in numbered):
            answers = "; ".join(
                f"{pending[int(n) - 1]}: {answer}" for n, answer in numbered
            )
    params, missing, invalid = collect(task, prior.get("params", {}), answers, context)
    params.update(extra)
    state = {"task": task, "params": params, "missing": missing, "ticket": ref}
    if task == "rca":
        evidence = {
            **prior.get("evidence", {}),
            f"turn {index} prompt": clean,
            **safe_files,
        }
        state["guide"] = guide
        state["cidr_checks"] = (prior.get("cidr_checks", []) + ranges.findings())[-26:]
        reply = _triage(state, evidence, ref)
    elif missing:
        opening = "I need these details before I can draft the change."
        if invalid:
            opening += " Please clarify " + ", ".join(invalid) + "."
        questions = [f"{n}. {QUESTIONS[k]}" for n, k in enumerate(missing, 1)]
        opening += " You can answer in numbered lines or use field names."
        reply = {"content": opening + "\n\n" + "\n\n".join(questions)}
    else:
        reply = _draft(task, params, ticket_id)
    if errors:
        reply["errors"] = errors
        reply["content"] = "\n".join(errors) + "\n\n" + reply["content"]
    reply.update(role="assistant", state=state)
    messages.extend([user, reply])
    return reply


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--case", choices=[*s.CASES, "local"], default="local")
    p.add_argument("--ticket", "--ticket-id", default="")
    p.add_argument("--prompt", default="")
    p.add_argument("--file", type=Path)
    p.add_argument("--design", choices=PROFILES)
    p.add_argument("--cloud", default="AWS", choices=["AWS", "Azure", "Hybrid"])
    p.add_argument("--vendor", default="PAN-OS", choices=CLI)
    p.add_argument("--offline", action="store_true")
    a = p.parse_args()
    data = None
    if a.file:
        with a.file.open("rb") as f:
            data = f.read(MAX_BYTES + 1)
    result = (
        s.design_security_architecture(a.design, a.cloud, a.vendor, a.ticket)
        if a.design
        else run(
            a.case,
            a.ticket,
            not a.offline,
            prompt=a.prompt,
            name=a.file.name if a.file else "",
            data=data,
        )
    )
    for k, v in result.items():
        if k in {"playbook", "table"}:
            continue
        print(k, v if isinstance(v, str) else json.dumps(v, indent=2), sep="\n")


if __name__ == "__main__":
    main()
