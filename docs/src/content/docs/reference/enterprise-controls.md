---
title: Enterprise controls
description: Every identity, governance, security and operations control in Halos, what it does, and the guide for it.
---

What each control does, with its guide. For what has been tested against real systems and what has not, see [the path to 1.0](/halos/reference/path-to-1-0/) and [enterprise architecture](/halos/architecture/enterprise/#what-is-verified).

| Control | What it does | Docs |
|---|---|---|
| RBAC | IdP groups map to `viewer`, `operator`, `approver`, `auditor`, `admin`; role bindings can be scoped to rings and org units; every route is deny-by-default and denials are audited | [delegated administration](/halos/guides/delegated-administration/) |
| SCIM 2.0 | Okta and Entra provisioning; deprovisioning revokes sessions and device tokens at once | [SCIM](/halos/guides/scim-provisioning/) |
| Org units | Delegated owners and overlays that can tighten, never loosen, enforced fields | [org hierarchy](/halos/concepts/org-hierarchy/) |
| Cost budgets | Per user, group, ring or org caps in USD or tokens, warn or enforce, answered as 429 at the gateway | [budgets](/halos/guides/cost-budgets/) |
| Audit to SIEM | Hash-chained audit forwarded to Splunk HEC, signed webhook or syslog TLS, native or OCSF | [SIEM export](/halos/guides/siem-export/) |
| CI and workload identity | RFC 8693 exchange of a GitHub, GitLab, Buildkite, CircleCI or cloud OIDC token for a credential of at most 1 h | [CI and cloud agents](/halos/guides/ci-and-cloud-agents/) |
| Agent identity | Delegated agent credentials with an `act` chain, down-only model scope and an A2A allowlist | [agent identity](/halos/guides/agent-identity/) |
| Extension governance | Marketplace, plugin, skill and subagent policy, rendered where the vendor documents a key and warned elsewhere | [harness reference](/halos/reference/harness-matrix/) |
| OTel GenAI | `gen_ai.*` semantic-convention metrics and opt-in content-free spans from the gateway | [evidence plane](/halos/concepts/evidence-plane/) |
| HA on Postgres | Several `halo-server` replicas behind one load balancer with a fenced controller lease | [production deployment](/halos/guides/production-deployment/) |
| Vendor admin sync | One policy drives the vendors' cloud admin consoles; `halo admin plan` fails CI on drift, `apply` writes what has a public API and never loosens | [vendor admin sync](/halos/guides/vendor-admin-sync/) |
| Change governance | Freeze windows and an incident freeze hold advances and promotions, never rollbacks; N-of-M approvals with separation of duties and tickets; `halo plan --diff` previews who a change reaches | [change governance](/halos/guides/change-governance/) |
| Credential revocation | Revoke one agent or workload credential and everything exchanged from it by `jti`, or all of a subject's; every replica refuses it, gateways with a directory within 30 s | [agent identity](/halos/guides/agent-identity/#revoke-a-credential) |
| Egress and sandbox | One profile states what the agent's shell may read and write and which hosts it may reach; each adapter renders it natively and warns where a harness cannot | [egress and sandbox](/halos/guides/egress-and-sandbox/) |
| Gateway DLP | `halo-proxy` and `halo-kong` scan requests for secrets and tool results for prompt injection, act per ring and unit, and record findings without storing the secret | [DLP](/halos/guides/dlp/) |
| MCP registry | `halos.yaml` lists approved MCP servers; releases render them into every harness, `halod` reports unapproved ones, halo-server can authorize your own remote servers | [MCP registry](/halos/guides/mcp-registry/) |
| MCP tool pinning | `halo mcp tools lock` records each approved server's tool definitions in a reviewed lock file, and `verify` reports changes after approval | [MCP tool pinning](/halos/guides/mcp-tool-pinning/) |
| Agent supply chain | Skills, hooks, commands and subagents pinned by digest, scanned, signed with the release and checked by `halod`; CycloneDX AI-BOM and SLSA provenance | [agent supply chain](/halos/guides/agent-supply-chain/) |
| Cloud agents | `cloudAgents` governs agents no managed machine runs: the Claude Code GitHub Action, Copilot cloud agent, Codex cloud and Cursor cloud agents | [cloud agents](/halos/guides/cloud-agents/) |
| Session ledger | One record per agent session: who (and the delegated chain), release, ring, variant, models, MCP tools, repos, tokens, cost and outcome, from gateway, OTel and vendor audit APIs | [session ledger](/halos/guides/session-ledger/) |
| Delivery ROI | `halo roi` joins PR outcomes to randomized experiment arms, so the effect is the change's, not self-selection's; informational, never gates promotion | [delivery ROI](/halos/guides/delivery-roi/) |
| Policy copilot | `halo copilot` drafts a policy change from an intent, runs validate, plan, impact and stats on it, and commits only to a local branch; a human opens and merges the PR | [policy copilot](/halos/guides/policy-copilot/) |
| Test a change | `halo test` validates, renders every ring x harness x OS, checks invariants and releases, runs your `tests/` cases and simulates rollouts in seconds, offline, before any eval | [testing a policy change](/halos/guides/testing-policy/) |
| Admin credentials | Service-account API tokens (`halo_sat_`, always expiring, never stronger than their creator), a sealed break-glass admin, session idle and absolute timeouts, Entra groups overage and `acr`/`amr` MFA claims | [admin access](/halos/guides/admin-access/) |
| Signing keys | Release, kill-list and artifact signing keys by URI (`file://`, `awskms://`, or an `exec://` signer for an HSM); ECDSA P-256 and FIPS 140-3 builds | [key management](/halos/guides/key-management/) |
| Promotion PRs | Promotions open a PR or MR through the `gh` CLI, GitHub REST or GitLab REST; Halos never merges | [GitLab and GHES](/halos/guides/gitlab-and-ghes/) |
| Notifications | Slack, Microsoft Teams, PagerDuty and signed-webhook notifiers for rollout, freeze and kill-switch events | [notifications](/halos/guides/notifications/) |
| HTTP API | `/api/v1` is described by an OpenAPI 3.1 document generated from the server, with a drift test in CI | [API reference](/halos/reference/api/) |
| Ops kit | The Helm chart ships a PrometheusRule, PodDisruptionBudget and HPA, `global.imageRegistry`, an OCI chart and an air-gap install; `scripts/uat-dr.sh` runs a restore drill | [production deployment](/halos/guides/production-deployment/) |
| Fleet sizing | `make load-fleet` runs simulated `halod` devices (up to 10,000) against `halo-server`; the sizing guide turns the results into replica counts | [sizing](/halos/guides/operations/#sizing-halo-server) |
| Compliance mapping | Controls mapped to SOC 2, ISO 27001 and the EU AI Act, with data-flow and PII documents | [control mapping](/halos/compliance/control-mapping/) |
| Terraform / OpenTofu | The [`dshakes/halos` provider](https://github.com/dshakes/terraform-provider-halos) on the Terraform Registry (OpenTofu-compatible) manages service-account tokens and reads status; it never touches policy or approvals | [Terraform provider](/halos/guides/terraform-provider/) |
