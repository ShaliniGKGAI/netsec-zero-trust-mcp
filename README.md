# NetSec Engineering Copilot

Multi-Vendor Firewall · SASE · WAF · Financial GRC & GitOps Lifecycle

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

1. **01 Troubleshoot & RCA** · Open http://localhost:8501 and choose the billing API demo. Inspect the cited WAF event, the PCI-DSS / GLBA / FFIEC redaction preview and the SHA-256 audit chain. You can also submit a question, log, screenshot or capture. The incident ID is optional.
2. **02 Architecture & Design Plan** · Enter the service objective, compliance frameworks, clouds, platforms, pattern and WAN requirements. Generate the design. Review requirement traceability, topology, WAN/NetSec RACI and the zone matrix. Compare Corporate Users to Application on TCP 443 with direct PCI-DB access on TCP 5432.
3. **03 Provision & Modify Devices (GitOps)** · Keep the design linked. Select Palo Alto and enter a synthetic scope such as `Provision the payment inspection pair and validate the canary flow`. Choose **Prepare for peer review**. Inspect the HA checks, declarative payload, vendor commands, rollback timeline and ServiceNow summary.

### Device provisioning and updates

Choose **Provision New Firewall / SASE Gateway** or **Modify Existing Device Policy / NAT / Route**. Select the target and, for updates, specify Policy, NAT or Route. Drafts accept an optional CHG reference. A blank ID produces an UNASSIGNED draft. A standalone draft has no deployment authority. Rehearse rollback and measure the **under-five-minute recovery target** before seeking approval.

For an inspection device assigned in stage 02, enter the inventory alias, rollback reference and a CHG followed by 6-12 digits. Updates also need a current inventory revision. Download the PR draft and device request together. The request binds the draft fingerprint. Reviewers must compare that fingerprint, verify the actual plan, confirm the ServiceNow approval and authorize the execution window. A ticket number does not establish approval. A standalone Zscaler draft requires a separate approved integration.

The Terraform output and local Ansible assertions carry reviewed fields and the intent digest. Free text stays in the JSON draft. Native verification commands are read-only. Linked Palo Alto and Check Point provisioning drafts also include example address configuration commands. Confirm the actual release and replace documentation addresses before use. No commands execute in the browser.

The [protected Terraform runner](docs/device-changes.md) checks the saved plan, inventory, separate peer and approver signatures and change window. The console and MCP tools have no apply action. Production requires your approved modules, controlled runner, signer integration and change process. This repository has no deployment credentials or automatic deployment workflow.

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
                         Evidence and RCA ----> optional CLI model review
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
| design_security_architecture | corporate, cde, settlement or sase with one or more clouds and platforms → plan |

All five accept optional `ticket_id`. [Mappings](src/netsec_mcp/normalizer.py) cover structured PAN-OS, Gaia, CloudGuard, FortiGate, SRX RT_FLOW, FTD/ASA, AWS Network Firewall, Azure Firewall, SonicWall, Sophos XGS and WatchGuard exports. See [synthetic fixtures](data/sample_telemetry.json). JSON and CSV records with a vendor field can include native fields directly or under a JSON fields object. Free-form log interpretation uses keyword heuristics.

### Evidence contract

Choose a mock case explicitly in the agent. Without a case or matching attachment it requests evidence. The four telemetry tools return JSON objects with source, origin, case, count, records, status, message and instruction. Clients that previously consumed arrays or strings should read records. For example, query_waf_events with case policy returns count 0 and status NO_TELEMETRY_MATCH.

Reports cite observed fields or scrubbed attachment locations. Empty sources trigger "No matching telemetry found" and a request for a log, packet capture or affected 5-tuple. Independent observations remain visible. Incomplete investigations withhold change drafts. See [AGENTS.md](AGENTS.md) for citation, hypothesis and command requirements.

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
- Offline OCR, pattern filters and control stripping can miss secrets or misinterpret evidence. They cannot eliminate prompt injection. Inspect the preview. Streamlit runs locally and never invokes the OpenAI API, even when a key is set. The CLI uses OPENAI_API_KEY automatically unless --offline is supplied. OPENAI_MODEL overrides the model. Only scrubbed evidence and a proposed plan enter the model conversation. For complete mock cases the model can select one supplied citation. Free-form model claims are discarded. Local uploads and incomplete cases skip model calls.
- Terraform locals and Ansible assertions describe and check proposed configuration. Bind them to reviewed provider modules before deployment. The planner displays PAN-OS 11.1 and Check Point R81.20 object examples separately from read-only checks. Confirm versions before use. The audit evaluates proposed TCP paths and design assumptions only. It cannot attest compliance or deployed state. Review TLS exceptions by owner, endpoint and expiry.

## Investigate in VS Code with Codex

Codex chat supplies the reasoning. The repository supplies four [native skills](https://developers.openai.com/codex/skills/) and a local read-only MCP server. Use [ChatGPT sign-in with a plan that includes Codex](https://help.openai.com/en/articles/11369540-using-codex-with-your-chatgpt-plan). Plan limits and workspace permissions apply. No separate OpenAI API key or vendor account is needed for this path.

1. Complete the Python installation above. Open the repository root in VS Code, install the [Codex extension](https://developers.openai.com/codex/ide/) and sign in with ChatGPT. Use a local workspace session.
2. Review [.codex/config.toml](.codex/config.toml) and the playbooks before trusting the project in Codex. Project configuration requires a trusted project. The checked-in Windows example uses the root as the working directory. On macOS or Linux change the command to `.venv/bin/python`.
3. Reload the extension and open a new chat. Type `$` to select a skill. Ask Codex to list the five tools on `netsec`. If the CLI is installed, run `codex mcp get netsec` at the root to check configuration. Listing the registration alone does not confirm server startup.
4. Try the examples below. Ask for a four-part RCA with supporting evidence and a proposed change for review. For an unspecified incident, answer the missing triage questions first.

| Playbook | Paste into Codex chat |
|---|---|
| [Firewall](.agents/skills/firewall-rca-triage/SKILL.md) | `$firewall-rca-triage Investigate mock case syn. Explain which observation supports asymmetric routing and what could disprove it.` |
| [HTTP 403](.agents/skills/waf-http403-investigation/SKILL.md) | `$waf-http403-investigation A user gets HTTP 403. Ask for missing context before deciding which logs to compare.` |
| [SASE](.agents/skills/sase-zerotrust-diagnostics/SKILL.md) | `$sase-zerotrust-diagnostics Trace mock case tls from ZIA through the firewall and capture. Separate observations from hypotheses.` |
| [Financial design](.agents/skills/financial-architecture-planner/SKILL.md) | `$financial-architecture-planner Plan a Hybrid settlement gateway with CloudGuard. Include the five-tuples, egress restrictions and rollback checks.` |

For a full demo, try `$waf-http403-investigation Use netsec mock case body for billing-api.example.com. Correlate SASE, firewall, WAF and capture evidence. Draft an INC summary and a review-only fix.`

Codex chat requires connectivity. Treat prompts and tool outputs as data shared with Codex. Use synthetic examples. The local DLP layer does not scrub text you type directly into chat. Live vendor logs are outside this server. Streamlit is a separate offline sandbox and does not load Codex skills or use subscription credentials.

### MCP registration

The [Codex MCP configuration](https://developers.openai.com/codex/mcp/) launches [server.py](src/netsec_mcp/server.py) as a package module so relative imports resolve. Streamlit does not need to run. The project example is ready to copy for Windows.

```toml
# Trusted project, launched from the repository root on Windows.
# For macOS/Linux replace the command with ".venv/bin/python".
# For user-level config set both command and cwd to absolute paths.
[mcp_servers.netsec]
command = ".venv/Scripts/python.exe"
args = ["-m", "netsec_mcp.server"]
cwd = "."
startup_timeout_sec = 30
env = { TELEMETRY_MODE = "mock" }
```

If the extension starts in a different folder, set both paths explicitly. For a user-level setup, merge the following into `~/.codex/config.toml` **instead of** registering the same server twice. Replace both example paths. Use a writable working directory for the audit file and samples.

```toml
[mcp_servers.netsec]
command = 'C:\path\to\repo\.venv\Scripts\python.exe'
args = ["-m", "netsec_mcp.server"]
cwd = 'C:\path\to\repo'
startup_timeout_sec = 30
env = { TELEMETRY_MODE = "mock" }
```

### Other stdio clients

Replace the interpreter path below with the absolute path to your virtual environment's Python. On Unix use /path/to/repo/.venv/bin/python.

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
