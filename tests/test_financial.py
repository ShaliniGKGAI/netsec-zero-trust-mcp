import pytest

from netsec_mcp import agent
from netsec_mcp import architect as a
from netsec_mcp import grc_guard as g
from netsec_mcp import server as s
from netsec_mcp.normalizer import resolve

T = "INC0012345"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)


@pytest.mark.parametrize(
    "value",
    [
        "Bearer demo",
        "eyJh.bbb.ccc",
        "AKIA" + "A" * 16,
        "123-45-6789",
        "4111 1111 1111 1111",
        "a@example.com",
        "api_key=demovalue",
        "Routing number: 021000021",
        "\x00",
    ],
)
def test_sensitive(value):
    assert value not in g.Session().scrub(value)


def test_luhn():
    assert g.Session().scrub("4111111111111112") == "4111111111111112"


@pytest.mark.parametrize("ip", ["192.0.2.10", "2001:db8::1"])
def test_session(ip):
    session = g.Session()
    assert session.scrub(ip).startswith("IP_TOKEN_")
    assert session.scrub(ip) == session.scrub(ip) != g.Session().scrub(ip)


@pytest.mark.parametrize(
    "ticket_id", [None, "", "INC0012345", "RITM0012345", "CHG0012345", "PRB0012345"]
)
def test_ticket(ticket_id):
    assert len(agent.run("body", ticket_id=ticket_id)["RCA"]) == 4
    assert {r["ticket_id"] for r in g.verify()} == {ticket_id or "UNASSIGNED"}


def test_invalid():
    with pytest.raises(ValueError):
        s.query_waf_events("bad-ticket")
    assert g.verify()[0]["ticket_id"] == "INVALID"
    assert "bad-ticket" not in g.AUDIT.read_text()


def test_chain():
    result = agent.run("body", T)
    assert "8192" in str(result)
    assert "192.0.2." not in str(result)
    assert [r["tool"] for r in g.verify()] == [
        "query_zscaler_logs",
        "query_firewall_logs",
        "query_waf_events",
        "inspect_pcap_anomalies",
    ]
    g.AUDIT.write_text(g.AUDIT.read_text().replace("query_waf_events", "changed"))
    with pytest.raises(ValueError):
        g.verify()


@pytest.mark.parametrize("profile", a.PROFILES)
def test_plans(profile):
    for vendor in a.CLI:
        d = s.design_security_architecture(profile, "Hybrid", vendor)
        assert "NGFW" in d["topology"] and d["matrix"][0]["dest_port"] == 443
        assert "locals" in d["terraform"] and "hosts:" in d["ansible"] and d["cli"]


def test_all():
    rows = s.query_firewall_logs(T, "*")["records"]
    assert len({r["vendor"] for r in rows}) == 11
    assert all(
        r["src_ip"].startswith("IP_TOKEN_") and r["action"] != "unknown" for r in rows
    )
    assert resolve("Juniper SRX (RT_FLOW)") == "srx"


def test_capture_boundary():
    with pytest.raises(ValueError):
        s.inspect_pcap_anomalies(T, filename="../case.pcap")


def test_local_review_boundary(monkeypatch):
    def model(payload, fix):
        assert "192.0.2." not in str(payload)
        assert "8192" in fix
        return "review"

    monkeypatch.setenv("OPENAI_API_KEY", "stub")
    monkeypatch.setattr(agent, "interpret", model)
    assert agent.run("body", T, True)["Local review"] == "review"
    assert s.investigation.get() is None


def test_correlation(monkeypatch):
    monkeypatch.setitem(s.CASES["body"], "sase", ["192.0.2.10"])
    e = agent.run("body", T)["RCA"]["2 Evidence"]
    assert e["sase"][0] == e["firewall"][0]["src_ip"]


@pytest.mark.parametrize("case", ["policy", "tls", "syn", "tags"])
def test_outage(case):
    assert agent.run(case)["RCA"]["2 Evidence"]["firewall"][0]["action"] == "deny"
