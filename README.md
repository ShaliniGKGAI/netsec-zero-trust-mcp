# Financial services network security agent & MCP server

Investigate synthetic financial traffic, review local evidence, and draft Zero Trust changes. Python 3.11+ · MIT · [netsec-zero-trust-mcp](https://github.com/ShaliniGKGAI/netsec-zero-trust-mcp)

## 60-second hiring manager quickstart

Install once from the repository root. Allow additional time for the local OCR model and dependencies.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run src/netsec_mcp/ui_demo.py
```

On macOS or Linux use `source .venv/bin/activate`. On minimal Linux systems install the OpenCV runtime libraries listed in the Dockerfile.

1. **0–20 seconds** · Open http://localhost:8501 and select **billing-api.example.com**. Trace a 9,130-byte request through ZPA and PAN-OS to an 8,192-byte WAF rule. Review the four RCA sections and proposed GitOps changes.
2. **20–40 seconds** · Paste `WAF body limit exceeded src=192.0.2.42 account=12345678` into the question box. Analyze it and compare the scrubbed evidence with the original. Expand the live SHA-256 chain. A blank ServiceNow field records UNASSIGNED.
3. **40–60 seconds** · Open **Financial architecture & config planner**. Choose settlement, Hybrid and CloudGuard. Inspect egress restrictions, the policy matrix and review-ready Terraform and Ansible.

### Docker

```sh
docker build -t netsec-lab .
docker run --rm -p 127.0.0.1:8501:8501 netsec-lab
```

Container audit records disappear when the container is removed. Keep the console on a trusted local machine.

### CLI agent

```sh
python -m netsec_mcp.agent --offline --case body
python -m netsec_mcp.agent --offline --case tags --ticket-id INC0001234
python -m netsec_mcp.agent --offline --prompt "First packet is not SYN"
python -m netsec_mcp.agent --design sase --cloud Hybrid --vendor CloudGuard
```

Use `--file samples/flow.log` with your own synthetic fixture. File or prompt analysis runs independently of mock cases. The optional ticket accepts INC, CHG, PRB or RITM followed by 6–12 digits. The format check provides metadata only. It does not verify ownership or authorize access.

| Demo key | Observed failure | Proposed review |
|---|---|---|
| body | Billing WAF body limit | Bound client request size |
| tags | CloudGuard GWLB dynamic membership drop | Restore PCI-DB tag |
| policy | Juniper SRX settlement denial | Review exact HTTPS rule |
| syn | Check Point sees ACK before SYN | Check both transit paths |
| tls | FortiGate inspection disrupts banking mTLS | Validate identities and scope exceptions |

## Architecture

```text
 CLI agent / Streamlit console               MCP client
              |                                  | stdio
              +----> Financial GRC guard <-------+
                       |          |
           SHA-256 audit log      +--> Read-only tools
                                  |    |-- SASE / CIM firewall / WAF
  Local upload --> OCR / records -+    |-- Ethernet capture statistics
                                  |    +-- Financial enclave planner
                                  |
                         Redact + tokenize
                                  |
                         Evidence and RCA ----> optional model review
                                  |
                         GitOps and INC/CHG drafts
```

The Python agent calls the same tool functions registered with FastMCP. TELEMETRY_MODE defaults to mock. Only synthetic telemetry is supported. No vendor credentials, network changes or ticket submissions are involved.

| Tool | Input and result |
|---|---|
| query_zscaler_logs | Case → ZIA and ZPA evidence |
| query_firewall_logs | Case or * and optional vendor → normalized network sessions |
| query_waf_events | Case → AWS WAF, Cloudflare or CloudGuard AppSec evidence |
| inspect_pcap_anomalies | Case or local sample basename → observations or TCP flag counts |
| design_security_architecture | cde, settlement or sase plus AWS, Azure or Hybrid and platform → plan |

All five accept optional `ticket_id`. [Mappings](src/netsec_mcp/normalizer.py) cover structured PAN-OS, Gaia, CloudGuard, FortiGate, SRX RT_FLOW, FTD/ASA, AWS Network Firewall, Azure Firewall, SonicWall, Sophos XGS and WatchGuard exports. See [synthetic fixtures](data/sample_telemetry.json). JSON and CSV records with a vendor field can include native fields directly or under a JSON fields object. Free-form log interpretation uses keyword heuristics.

## Financial GRC compliance matrix

| Reference | Demonstrated control | Operational boundary |
|---|---|---|
| [PCI-DSS v4.0 family](https://www.pcisecuritystandards.org/document_library/) | Luhn-validated 13–19 digit PAN masking, CDE micro-segmentation and default deny | Validate actual scope, segmentation and evidence against the applicable revision |
| [GLBA Safeguards](https://www.ftc.gov/business-guidance/resources/ftc-safeguards-rule-what-your-business-needs-know) | SSN, labeled account and routing fields, email and credential minimization | Confirm applicable regulator, retention and access controls |
| [FFIEC IT Handbook](https://ithandbook.ffiec.gov/) | Session-scoped IP tokens, inspection paths, failover and reviewable event history | Test recovery and monitoring with authorized data |
| [SOX internal controls](https://www.sec.gov/rules-regulations/2003/06/managements-report-internal-control-over-financial-reporting-certification-disclosure-exchange-act) | Ticket references, chained tool records and review-only changes | Establish independent approval, retention and trusted checkpoints |

This lab demonstrates engineering controls. It cannot certify compliance. The specific salts, token lengths and chain design are implementation choices.

### Data handling

- Use synthetic data. Each investigation gets a fresh 16-byte salt. Standalone calls start new sessions. Short SHA-256 tokens can collide. Audit entries record time, tool, ticket metadata and chain links. Verification catches edits against retained hashes. Detecting complete rewrites and truncation requires independent checkpoints.
- The UI processes files in memory and displays the original screenshot locally. No temporary upload files are created. Inputs are limited to 8 MiB, 6 MP for PNG/JPG/JPEG and 256 KiB for UTF-8 LOG/TXT/JSON/CSV. Structured processing takes up to 100 records and evidence previews use up to 12,000 characters. PCAP/PCAPNG analysis reads up to 5,000 Ethernet frames. MCP capture reads are limited to simple basenames in ./samples/.
- Offline OCR, pattern filters and control stripping can miss secrets or misinterpret evidence. They cannot eliminate prompt injection. Inspect the preview. The UI requires a separate send action for model review. The CLI uses OPENAI_API_KEY automatically unless --offline is supplied. OPENAI_MODEL overrides the model. Only scrubbed evidence and a proposed plan enter the model conversation. The model can request one read-only plan function.
- Terraform locals and Ansible assertions describe and check proposed configuration. Bind them to reviewed provider modules before deployment. CLI examples assume existing zone aliases, address objects and policy ordering. Review TLS exceptions by owner, endpoint and expiry.

## Local stdio clients

Replace paths with absolute paths to the installed interpreter. On Unix use /path/to/repo/.venv/bin/python. Launch in a writable working directory for audit and samples. Restart the client after editing. No key is needed.

[Codex](https://developers.openai.com/codex/mcp/) · ~/.codex/config.toml

```toml
[mcp_servers.netsec]
command = 'C:\path\to\repo\.venv\Scripts\python.exe'
args = ["-m", "netsec_mcp.server"]
cwd = 'C:\path\to\repo'
```

[Claude Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers) · claude_desktop_config.json

```json
{"mcpServers":{"netsec":{"command":"C:/path/to/repo/.venv/Scripts/python.exe","args":["-m","netsec_mcp.server"]}}}
```

[VS Code](https://code.visualstudio.com/docs/copilot/customization/mcp-servers) · .vscode/mcp.json

```json
{"servers":{"netsec":{"type":"stdio","command":"C:/path/to/repo/.venv/Scripts/python.exe","args":["-m","netsec_mcp.server"]}}}
```


## Verification

```sh
python -m pip install ruff bandit
python -m pytest -q
ruff check src tests
ruff format --check src tests
bandit -r src
```

[Security CI](.github/workflows/security-ci.yml) also scans Git history with Gitleaks. Keep captures, secrets and local audit files out of version control.
