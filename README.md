# NetSec Engineering Copilot

Multi-Vendor Firewall · SASE · WAF · Financial GRC & GitOps Lifecycle

Investigate synthetic financial traffic, review local evidence, and draft Zero Trust changes. Python 3.11+ · MIT · [netsec-zero-trust-mcp](https://github.com/ShaliniGKGAI/netsec-zero-trust-mcp)

## 60-second quickstart

Install once from the repository root. Allow additional time for the local OCR model and dependencies.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run src/netsec_mcp/ui_demo.py
```

On macOS or Linux use `source .venv/bin/activate`. On minimal Linux systems install the OpenCV runtime libraries listed in the Dockerfile.

Open http://localhost:8501. Chat runs offline without an API key. Choose a workflow in the Main Menu or try a welcome card. Name the platform in your request. An optional prefix such as `ticket=CHG0001234` attaches a ticket to the workflow.

1. Ask `who are you` for copyable prompts or `Compare ZPA and ZIA` for an offline explanation with references.
2. Choose **Troubleshoot a 403** to see cited evidence, redaction and the audit trail. Attach multiple logs, captures or screenshots directly in chat.
3. Choose **Design a hybrid network** to review the topology, responsibilities and policy matrix. Try `Check flow Corporate Users to PCI-DB port 5432, symmetric yes`.
4. Ask `Configure FortiGate BGP`. Answer in numbered lines or with labeled phrases such as `local ASN 64512; peer ASN 64513`. Ask for an explanation mid-task, then continue. **+ Main Menu / New Chat** or typing **go back**, **back**, **cancel**, **menu**, **reset** or **start over** resets conversation memory and the masking session. The audit chain persists.

### Offline engineering workflows

Ask 'Who owns WAN failover?' or compare several terms with 'TCP vs UDP vs QUIC'. The [knowledge catalog](src/netsec_mcp/knowledge_brain.py) matches curated English terms in six areas covering protocols, VPN, SASE, hybrid WAN, firewalls and web security, and AI/MCP. Ownership is a proposed RACI. Unknown terms may need clarification.

Ask 'How to troubleshoot IKEv2' for a [four-step runbook](src/netsec_mcp/troubleshooting_playbooks.py). Report an active failure or attach synthetic evidence for triage. The engine separates scope, layer checks, read-only verification and controlled rollback. Evidence-backed proposals use Terraform inputs and Ansible assertions for peer review. Without evidence, a runbook offers verification steps and withholds a change. The recovery interval is a rehearsal target.

Examples use [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) against an existing authorized capture named capture.pcapng. Install it separately only to run those commands. The app never executes them. Offline packet summaries cannot prove correlation with a specific encrypted request. Local audit checks read the configured JSONL chain. Keep all examples synthetic and independent of employer systems.

### Subnet & CIDR Calculator

The Main Menu has three workflows. The [subnet engineering skill](.agents/skills/subnet-cidr-engineering/SKILL.md) describes the checks that run alongside them.

- **Troubleshoot** compares IPs and prefixes within the same prompt and attachments. The report cites masked address locations. Address math alone cannot establish an enforcement decision. The bounded review examines up to 24 distinct operands and reports at most 12 comparisons per turn.
- **Design** accepts a parent CIDR and proposes CDE, Transit, App and DB subnets. Without a supplied parent the plan uses a labeled synthetic example. Confirm available capacity and actual zone assignments in IPAM before approval. Explicit planning prefixes are included in change requests.
- **Configure** adds a CIDR and wildcard summary to completed drafts. Supply an interface CIDR for next-hop or BGP peer checks and a NAT pool CIDR for translated-address checks. Device drafts currently use IPv4.

Type `Subnet & CIDR Calculator` for the interactive card or send a direct planning request.

- `subnet 198.51.100.0/26`
- `split 203.0.113.0/24 into /26`
- `check overlap 198.51.100.0/25 and 198.51.100.64/26`
- `subnet 2001:db8::/64`

Host bits normalize to the containing network. A bare comparison address is a /32 or /128. Standard host ranges follow [Python ipaddress](https://docs.python.org/3/library/ipaddress.html), including point-to-point prefixes. IPv6 has no broadcast. The [AWS](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-sizing.html) and [Azure](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-faq) planning column subtracts the first four and final addresses from each subnet. Check provider prefix and service requirements separately. Splits are limited to 256 rows. Containment describes address coverage only.

The read-only calculator returns literal network values to the caller. Use synthetic examples. The audit records tool metadata only. Uploaded logs stay on the redacted investigation path.

### Device provisioning and updates

Describe the target and desired change. The offline parser recognizes English keywords and labeled IPv4 parameters. Drafts retain supplied network values locally. Use synthetic inputs. Review native snippets against the target release and supply missing bindings such as device-specific filters and object names. Unsupported combinations show verification checks only. Rehearse rollback before approval.

After a design, send `ticket=CHG0001234 prepare request device=edge location=AWS rollback=rb1` with your actual inventory details. For updates append `revision=current-revision` with the actual inventory revision. Download the PR draft and device request together. The request binds the draft fingerprint. Reviewers must compare that fingerprint, verify the actual plan, confirm the ServiceNow approval and authorize the execution window. A ticket number does not establish approval. A standalone Zscaler draft requires a separate approved integration.

The Terraform output and local Ansible assertions carry reviewed fields from the request. Native verification commands are read-only. Linked Palo Alto and Check Point provisioning drafts also include example address configuration commands. Confirm the actual release and replace documentation addresses before use. No commands execute in the browser.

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
                         Evidence and RCA ----> local citation review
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
| calculate_subnet | cidr, optional new_prefix or compare_cidr |

The five investigation and design tools accept optional `ticket_id`. [Mappings](src/netsec_mcp/normalizer.py) cover structured PAN-OS, Gaia, CloudGuard, FortiGate, SRX RT_FLOW, FTD/ASA, AWS Network Firewall, Azure Firewall, SonicWall, Sophos XGS and WatchGuard exports. See [synthetic fixtures](data/sample_telemetry.json). JSON and CSV records with a vendor field can include native fields directly or under a JSON fields object. Free-form log interpretation uses keyword heuristics.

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
- The UI processes files in memory and retains extracted evidence in the chat session. Each turn supports up to eight attachments totaling 16 MiB. No temporary upload files are created. Inputs are limited to 8 MiB, 6 MP for PNG/JPG/JPEG and 256 KiB for UTF-8 LOG/TXT/JSON/CSV. Structured processing takes up to 100 records and evidence previews use up to 12,000 characters. PCAP/PCAPNG analysis reads up to 5,000 Ethernet frames. MCP capture reads are limited to simple basenames in ./samples/.
- Offline OCR, pattern filters and control stripping can miss secrets or misinterpret evidence. They cannot eliminate prompt injection. Inspect the preview. Both Streamlit and the CLI run offline. The optional CLI citation review is deterministic and local. The legacy --offline flag skips that extra review. No paid API, vendor account or hosted model is required.
- Terraform locals and Ansible assertions describe and check proposed configuration. Bind them to reviewed provider modules before deployment. The planner displays PAN-OS 11.1 and Check Point R81.20 object examples separately from read-only checks. Confirm versions before use. The audit evaluates proposed TCP paths and design assumptions only. It cannot attest compliance or deployed state. Review TLS exceptions by owner, endpoint and expiry.

## Investigate in VS Code with Codex

Codex chat supplies the reasoning. The repository supplies five [native skills](https://developers.openai.com/codex/skills/) and a local read-only MCP server. Use [ChatGPT sign-in with a plan that includes Codex](https://help.openai.com/en/articles/11369540-using-codex-with-your-chatgpt-plan). Plan limits and workspace permissions apply. No separate OpenAI API key or vendor account is needed for this path.

1. Complete the Python installation above. Open the repository root in VS Code, install the [Codex extension](https://developers.openai.com/codex/ide/) and sign in with ChatGPT. Use a local workspace session.
2. Review [.codex/config.toml](.codex/config.toml) and the playbooks before trusting the project in Codex. Project configuration requires a trusted project. The checked-in Windows example uses the root as the working directory. On macOS or Linux change the command to `.venv/bin/python`.
3. Reload the extension and open a new chat. Type `$` to select a skill. Ask Codex to list the six tools on `netsec`. If the CLI is installed, run `codex mcp get netsec` at the root to check configuration. Listing the registration alone does not confirm server startup.
4. Try the examples below. Ask for a four-part RCA with supporting evidence and a proposed change for review. For an unspecified incident, answer the missing triage questions first.

| Playbook | Paste into Codex chat |
|---|---|
| [Firewall](.agents/skills/firewall-rca-triage/SKILL.md) | `$firewall-rca-triage Investigate mock case syn. Explain which observation supports asymmetric routing and what could disprove it.` |
| [HTTP 403](.agents/skills/waf-http403-investigation/SKILL.md) | `$waf-http403-investigation A user gets HTTP 403. Ask for missing context before deciding which logs to compare.` |
| [SASE](.agents/skills/sase-zerotrust-diagnostics/SKILL.md) | `$sase-zerotrust-diagnostics Trace mock case tls from ZIA through the firewall and capture. Separate observations from hypotheses.` |
| [Subnet engineering](.agents/skills/subnet-cidr-engineering/SKILL.md) | `$subnet-cidr-engineering Check whether 198.51.100.42 fits inside 198.51.100.0/26.` |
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
