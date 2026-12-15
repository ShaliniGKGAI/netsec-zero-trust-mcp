import json

import pytest
import yaml

from netsec_mcp import agent, grc_guard

HOPS = """[ZPA] request_id=abc status=connected src=192.0.2.4
[PAN-OS] request_id=abc action=allow session_end_reason=tcp-rst-from-server
[AWS-WAF] request_id=abc action=BLOCK rule_id=SizeRestrictions_BODY body_limit_bytes=6144 http_status=403"""


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        agent.s, "query_firewall_logs", lambda *_: pytest.fail("fixture called")
    )
    monkeypatch.setattr(
        agent, "interpret", lambda *_: pytest.fail("unexpected model call")
    )
    monkeypatch.setenv("OPENAI_API_KEY", "stub")


@pytest.mark.parametrize(
    "inputs",
    [
        {"prompt": "Why 403?\n" + HOPS},
        {"prompt": "Why 403?", "name": "case.log", "data": HOPS.encode()},
        {
            "prompt": HOPS.splitlines()[0],
            "name": "case.txt",
            "data": "\n".join(HOPS.splitlines()[1:]).encode(),
        },
        {"prompt": HOPS.replace("\n", " ")},
    ],
)
def test_multi_hop(inputs):
    report = agent.run(ticket_id="INC123456", **inputs)
    assert "questions" not in report and agent.NO_DATA not in str(report)
    rca = report["RCA"]
    assert len(rca) == 4
    assert [row["hop"] for row in rca["2 Evidence"]["observations"]] == [
        "[ZPA]",
        "[PAN-OS]",
        "[AWS-WAF]",
    ]
    assert "Denial recorded at [AWS-WAF]" in rca["3 Diagnosis"]
    assert "session_end_reason=tcp-rst-from-server" in rca["3 Diagnosis"]
    assert (
        "SizeRestrictions_BODY" in report["ServiceNow"]
        and "INC123456" in report["ServiceNow"]
    )
    assert "6144" in report["Terraform"]
    assert (
        yaml.safe_load(report["Ansible"])[0]["vars"]["change"]["desired"][
            "client_max_body_bytes"
        ]
        == 6144
    )
    assert "192.0.2.4" not in str(report)
    assert grc_guard.verify()[0]["tool"] == "analyze_evidence"


@pytest.mark.parametrize(
    "field", ["rule_id=r7", "session_end_reason=tcp-fin", "action=deny", "action=BLOCK"]
)
def test_partial_record(field):
    report = agent.run(prompt="403\n" + field)
    assert "questions" not in report
    assert field in report["RCA"]["3 Diagnosis"]
    assert "prompt line 2" in report["RCA"]["3 Diagnosis"]
    assert "8192" not in str(report) and "billing-api" not in str(report)


@pytest.mark.parametrize(
    "name,content",
    [
        (
            "records.csv",
            b"vendor,action,rule_id\nPAN-OS,allow,permit\nAWS-WAF,BLOCK,r42",
        ),
        (
            "records.json",
            json.dumps(
                [
                    {"vendor": "PAN-OS", "action": "allow"},
                    {"vendor": "AWS-WAF", "action": "BLOCK", "rule_id": "r42"},
                ]
            ).encode(),
        ),
    ],
)
def test_records(name, content):
    report = agent.run(prompt="Why 403?", name=name, data=content)
    assert "questions" not in report
    assert (
        "attachment[1]" in report["RCA"]["3 Diagnosis"]
        and "r42" in report["ServiceNow"]
    )


def test_do_not_mix_requests_or_render_arbitrary_config():
    report = agent.run(
        prompt='[PAN-OS] action=deny request_id=one\n[AWS-WAF] action=BLOCK request_id=two rule_id="{{ unsafe }}"'
    )
    assert "separately" in report["RCA"]["3 Diagnosis"]
    assert "unsafe" not in report["Terraform"] + report["Ansible"]


def test_generic_question_still_asks():
    result = agent.run(prompt="Why do I see a 403? Could [AWS-WAF] be responsible?")
    assert result["questions"] == agent.ACCESS_QUESTIONS
    assert "Terraform" not in result
