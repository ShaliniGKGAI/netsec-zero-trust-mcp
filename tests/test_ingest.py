import asyncio
import io
import json
from pathlib import Path

import dpkt
import pytest
import yaml
from PIL import Image
from streamlit.testing.v1 import AppTest

from netsec_mcp import agent, ingest, server
from netsec_mcp.grc_guard import Session, verify
from netsec_mcp.normalizer import normalize


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)


@pytest.mark.parametrize(
    "s,tag",
    [
        ("4111 1111 1111 1111", "PCI_PAN"),
        ("4222222222222", "PCI_PAN"),
        ("4000000000000000006", "PCI_PAN"),
        ("123-45-6789", "GLBA_SSN"),
        ("account=87654321", "GLBA_ACCT"),
        ("routing_number: 021000021", "GLBA_ACCT"),
        ("bank@example.com", "PII_EMAIL"),
    ],
)
def test_labels(s, tag):
    assert Session().scrub(s) == f"[REDACTED_{tag}]"


@pytest.mark.parametrize("kind", ["pcap", "pcapng"])
def test_capture(kind, tmp_path):
    stream = io.BytesIO()
    writer = getattr(dpkt, kind).Writer(stream)
    packet = dpkt.ethernet.Ethernet(
        data=dpkt.ip.IP(p=6, data=dpkt.tcp.TCP(flags=dpkt.tcp.TH_RST))
    )
    writer.writepkt(bytes(packet), ts=1)
    data = stream.getvalue()
    folder = tmp_path / "samples"
    folder.mkdir()
    name = "sample." + kind
    (folder / name).write_bytes(data)
    assert "TCP resets 1" in server.inspect_pcap_anomalies(filename=name)["records"][0]
    assert "resets observed" in agent.run(data=data, name=name)["RCA"]["3 Diagnosis"]


@pytest.mark.parametrize(
    "name,data",
    [
        ("a.log", b"account=87654321"),
        ("a.txt", b"acct: 87654321"),
        ("a.csv", b"account,action\n87654321,deny"),
        ("a.json", b'{"account":87654321,"api_key":"hidden"}'),
    ],
)
def test_upload(name, data, tmp_path):
    report = agent.run(name=name, data=data, prompt="a@example.com")
    text = str(report)
    assert (
        "87654321" not in text and "hidden" not in text and "a@example.com" not in text
    )
    assert "GLBA_ACCT" in text and "PII_EMAIL" in text and "billing-api" not in text
    assert verify()[0]["tool"] == "analyze_evidence"
    assert not (tmp_path / name).exists()


@pytest.mark.parametrize("ext", ["jpg", "jpeg", "png"])
def test_preview(ext, monkeypatch):
    stream = io.BytesIO()
    Image.new("RGB", (30, 30)).save(stream, format="PNG" if ext == "png" else "JPEG")
    data = stream.getvalue()
    assert ingest.image(data).size == (30, 30)
    monkeypatch.setattr(ingest, "ocr", lambda data: "Bearer secret")
    assert "secret" not in ingest.extract("screen." + ext, data, Session())


def test_vendor_ingest():
    row = {
        "vendor": "Check Point CloudGuard (AWS/Azure GWLB)",
        "src": "192.0.2.5",
        "action": "Drop",
    }
    result = json.loads(ingest.extract("a.json", json.dumps(row).encode(), Session()))[
        0
    ]
    assert (
        result["cim"]["action"] == "deny" and result["src"] == result["cim"]["src_ip"]
    )
    assert (
        normalize("AWS Network Firewall", {"event": {"alert": {"action": "blocked"}}})[
            "action"
        ]
        == "deny"
    )


def test_tools():
    tools = asyncio.run(server.mcp.list_tools())
    assert len(tools) == 6 and all(t.annotations.readOnlyHint for t in tools)
    assert {t.name for t in tools} == {
        "query_firewall_logs",
        "query_zscaler_logs",
        "query_waf_events",
        "inspect_pcap_anomalies",
        "design_security_architecture",
        "calculate_subnet",
    }


@pytest.mark.parametrize(
    "profile,marker",
    [("cde", "PCI-DB"), ("settlement", "clearing"), ("sase", "Prisma Access")],
)
def test_plan(profile, marker):
    d = server.design_security_architecture(profile)
    assert marker in d["topology"]
    policy = yaml.safe_load(d["ansible"])[0]["vars"]["inspection"]
    assert policy["default_action"] == "deny-log" and policy["rules"] == d["matrix"]
    assert verify()[0]["ticket_id"] == "UNASSIGNED"


def test_ui():
    path = Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"
    app = AppTest.from_file(str(path), default_timeout=30).run()
    assert app.chat_input and not app.exception
    app.chat_input[0].set_value("account=87654321").run()
    assert "GLBA_ACCT" in app.json[0].value
    next(b for b in app.button if b.label == "Design a hybrid network").click().run()
    assert not app.exception and any("PCI-DB" in c.value for c in app.code)


@pytest.mark.parametrize("question", ["", "Explain this event"])
def test_upload_submit(question):
    path = Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"
    app = AppTest.from_file(str(path), default_timeout=30).run()
    app.chat_input[0].set_value(question).upload(
        "event.log", b"policy deny", "text/plain"
    ).run()
    assert not app.exception
    values = json.loads(app.json[0].value)
    assert (
        values["turn 1 prompt"] == question
        and values["turn 1 file 1.log"] == "policy deny"
    )


def test_403_feedback():
    path = Path(__file__).resolve().parents[1] / "src/netsec_mcp/ui_demo.py"
    app = AppTest.from_file(str(path), default_timeout=30).run()
    app.chat_input[0].set_value(
        "why user is getting 403 error when trying to access a site?"
    ).run()
    assert "Which site" in app.text[-1].value
    app.chat_input[0].set_value(
        "billing.example.com, other users can connect, last worked Monday morning"
    ).run()
    assert not app.exception
    assert all(
        word in app.text[-1].value
        for word in ("roles", "Monday morning", "billing.example.com")
    )


def test_syslog():
    row = normalize(
        "FortiGate",
        'srcip=192.0.2.8 dstip=203.0.113.14 dstport=443 proto=6 action="deny"',
    )
    assert (
        row["dest_port"] == 443
        and row["action"] == "deny"
        and row["transport"] == "tcp"
    )
    row = normalize(
        "Cisco ASA", "Deny tcp src trust:192.0.2.8/50221 dst app:203.0.113.14/443"
    )
    assert row["src_ip"] == "192.0.2.8" and row["dest_port"] == 443
