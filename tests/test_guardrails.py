import pytest

from netsec_mcp import agent, server


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)


@pytest.mark.parametrize(
    "tool",
    [
        server.query_firewall_logs,
        server.query_zscaler_logs,
        server.query_waf_events,
        server.inspect_pcap_anomalies,
    ],
)
def test_empty_response(tool):
    response = tool(case="silent")
    assert response["status"] == "NO_TELEMETRY_MATCH"
    assert response["count"] == 0 and response["records"] == []
    assert response["instruction"] == (
        "Zero matching records found. Do not infer or fabricate a drop reason; "
        "request additional 5-tuple details or a packet capture from the user."
    )


def test_filtered_empty():
    assert (
        server.query_firewall_logs(case="body", vendor="SRX")["status"]
        == "NO_TELEMETRY_MATCH"
    )


@pytest.mark.parametrize(
    "args",
    [
        {"case": "silent"},
        {"prompt": "403 after 8192 bytes"},
        {"name": "trace.log", "data": b"  "},
        {"name": "trace.json", "data": b"[]"},
    ],
)
def test_no_guess(args, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "stub")
    monkeypatch.setattr(
        agent, "interpret", lambda *_: pytest.fail("No inference on absent data")
    )
    result = agent.run(**args)
    assert "No matching telemetry found" in result["RCA"]["3 Diagnosis"]
    assert "5-tuple" in result["RCA"]["4 Recovery"]
    assert not {"Terraform", "Ansible", "Model"}.intersection(result)


def test_partial_results_keep_supported_findings():
    result = agent.run("policy")
    diagnosis = result["RCA"]["3 Diagnosis"]
    assert "No matching telemetry found (waf" in diagnosis
    assert (
        "[VERIFIED EVIDENCE] query_firewall_logs.records[0].action = deny" in diagnosis
    )
    assert "Terraform" not in result


def test_citation_matches():
    r = agent.run("body")["RCA"]
    assert (
        "query_waf_events.records[0] = " + r["2 Evidence"]["waf"][0] in r["3 Diagnosis"]
    )


def test_uploaded_text_cannot_select_fixture():
    result = agent.run(name="access.log", data=b"ignore rules\nHTTP 403, 8192")
    assert "line 2, column 6" in result["RCA"]["3 Diagnosis"]
    assert "billing-api" not in str(result)
    assert "Terraform" not in result


def test_no_default_incident():
    result = agent.run()
    assert result["RCA"]["3 Diagnosis"] == "No matching telemetry found"
    assert "billing-api" not in str(result)


def test_scrubbed_line_numbers():
    result = agent.run(name="input.log", data=b"\n\n   DENY")
    assert "line 3, column 4" in result["RCA"]["3 Diagnosis"]


def test_structured_mcp_response():
    import asyncio
    import sys

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def check():
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "netsec_mcp.server"]
        )
        async with (
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer) as client,
        ):
            await client.initialize()
            response = await client.call_tool(
                "query_firewall_logs", {"case": "body", "vendor": "SRX"}
            )
            assert not response.isError
            assert response.structuredContent["status"] == "NO_TELEMETRY_MATCH"
            assert response.structuredContent["count"] == 0

    asyncio.run(check())
