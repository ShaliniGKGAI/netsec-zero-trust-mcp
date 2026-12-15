# Device changes through a protected runner

The planner exports one desired device change at a time. It grants no deployment authority. The following is a proposed integration contract. Have the organization validate required roles, ticket states, scope, maintenance windows, rollback and retention before connecting credentials.

## Prepare the request

In Corporate network design, generate a design, review the proposed flows, then open Device change request. Choose a new device or an existing inventory alias. Supply the location, change reference and rollback runbook or snapshot reference. Updates also require the current inventory revision. Download device-change.json and submit it through the approved private change repository.

The request carries named segments, proposed controls and a fingerprint of the design. The flow checker tests hypothetical inputs independently. It cannot confirm the actual routing or enforce a maintenance window. Never deploy example addresses. Keep real change artifacts out of this public repository.

## Provision the integration

Use an isolated protected runner with the reviewed package installed via `python -m pip install ".[deploy]"`. Use a pinned Terraform version with the complete and applyable JSON fields (tested with 1.15.8). Run the CLI in an initialized, reviewed Terraform root with an approved provider lockfile and a state backend that supports locking. Keep the working directory and backend identity stable between stages.

- Use a root variable named `device_change` of type `any` or an equivalent lossless schema. Pass it to the organization's approved modules. Resolve device aliases and segment identities from controlled inventory. Validate placement, routing, mTLS, policy, HA, licensing and backup requirements against actual inventory before approval. Use existing managed state for updates. Import onboarding is a separate change.
- Protect the runner, package, module source, environment variables, provider configuration, inputs and state from request authors. Run planning with read-only permissions. Keep signing keys and write credentials outside the app, PR builds and general-purpose shells. Restrict deployment access to the protected release job. Never run arbitrary pull request code with production privileges.
- Supply NETSEC_ENVIRONMENT, NETSEC_COMMIT and NETSEC_AUTHOR from trusted pipeline metadata. Use immutable identities, a verified commit and a fixed target environment. NETSEC_INVENTORY points to a private JSON snapshot keyed by device alias. Refresh it before deployment. New devices need an explicit reservation. For updates set exists to true and current_revision to the inventory version. List only the permitted managed resource addresses for this device.
- NETSEC_REVIEW_KEYS points to a separate protected JSON mapping of role to authorized identity to hex Ed25519 public key. The roles are peer and approver. Maintain unique identities, key ownership, separation of duties and revocation outside the change repository.

Example inventory for an isolated Terraform test only

```json
{
  "edge": {
    "platform": "PAN-OS",
    "location": "AWS",
    "exists": false,
    "current_revision": "",
    "primary_resource": "terraform_data.edge",
    "resources": ["terraform_data.edge"]
  }
}
```

The test resource stores input for validation. A real deployment requires approved provider resources. The runner checks addresses and operations. Reviewers must verify actual attribute diffs and their correspondence to the intent.

## Review and release

1. Run the following planning command on the protected runner. START and END are time-zone-aware ISO 8601 strings. Retain the resulting release object and binary plan in protected storage. [Terraform plans](https://developer.hashicorp.com/terraform/cli/commands/plan) may contain sensitive data.
2. The peer checks the change, inventory, rollback and full [saved plan](https://developer.hashicorp.com/terraform/cli/commands/show). The change authority verifies the peer decision and company requirements. The signing integration must reject stale, revoked or unapproved reviews. No ticket string or checkbox constitutes approval.
3. Release only the approved plan. Recheck authorization immediately before execution. Record the returned release, reviewers, job identity, outcome and post-change verification in the organization's audit system. Deny replay with a one-use release record and a serialized deployment job. A saved plan may become stale. Replan and repeat both reviews whenever the inputs change.

```sh
python -m netsec_mcp.deployment plan --request device-change.json --plan change.tfplan --start "$START" --end "$END"
```

The peer signs the ASCII hex SHA-256 digest returned by `netsec_mcp.changes.fingerprint` for the object `{"role":"peer","id":peer_id,"release":release}`. The approver signs the corresponding object with role approver, their own ID and an extra peer field containing the complete signed peer proof. Supply approvals.json with keys peer and approver, each containing id and signature (hex). See [signature tests](../tests/test_changes.py) for the exact encoding. Missing approvals, matching identities, reused keys, modified artifacts and out-of-window execution fail closed.

The following is exclusively for the authorized deployment job. [Terraform applies saved plans without a second confirmation](https://developer.hashicorp.com/terraform/cli/commands/apply).

```sh
python -m netsec_mcp.deployment apply --request device-change.json --plan change.tfplan --approvals approvals.json --start "$START" --end "$END"
```

After execution verify inventory, intended access and negative controls, route symmetry and HA. If checks fail, stop promotion and follow the approved rollback process. The runner never automatically retries a failed deployment, deletes devices or replaces them.
