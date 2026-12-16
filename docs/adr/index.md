---
title: Architecture decision records
description: Load-bearing decisions, in MADR format.
sidebar:
  order: 0
---

Decisions that shape Halos. New ADRs use [MADR](https://adr.github.io/madr/): context, drivers, options, outcome, consequences. Load-bearing changes get an ADR before code.

| ADR | Decision |
|---|---|
| [0001](/halos/adr/0001-environment-as-policy/) | Environment as policy is the primary delivery path |
| [0002](/halos/adr/0002-rings-point-at-immutable-releases/) | Rings point at immutable releases |
| [0003](/halos/adr/0003-experiments-on-traffic-plane-first/) | Experiments run on the traffic plane first |
| [0004](/halos/adr/0004-shadow-single-turn-only/) | Shadow traffic is single-turn only (amended by 0014) |
| [0005](/halos/adr/0005-signed-oci-bundles/) | Releases are signed OCI bundles |
| [0006](/halos/adr/0006-go-and-kong-go-pdk/) | Go, with the Kong Go PDK |
| [0007](/halos/adr/0007-guardrails-in-go-not-opa/) | Guardrails in Go, Rego pluggable later |
| [0008](/halos/adr/0008-signed-ring-pointers-and-verified-artifacts/) | Signed ring pointers and verified artifacts (refines 0005) |
| [0009](/halos/adr/0009-signed-kill-switch/) | Signed, poll-based kill switch for experiments |
| [0010](/halos/adr/0010-release-channels-for-client-experiments/) | Release channels for client-axis experiments (extends 0008) |
| [0011](/halos/adr/0011-gateway-enforced-posture-and-version/) | Gateway-enforced device posture and CLI version |
| [0012](/halos/adr/0012-policy-api-v1/) | halos.dev/v1 is the stable policy API |
| [0013](/halos/adr/0013-external-gateway-engine/) | Halos manages clients behind a gateway it does not run |
| [0014](/halos/adr/0014-step-level-multi-turn-shadow/) | Step-level shadowing of multi-turn agent sessions (amends 0004) |
| [0015](/halos/adr/0015-rbac-roles-for-halo-server/) | RBAC roles for halo-server |
| [0016](/halos/adr/0016-audit-export-to-siem/) | Audit export to SIEM, with rotation across a continuous hash chain |
| [0017](/halos/adr/0017-gateway-cost-budgets/) | Cost budgets and quotas enforced at the gateway |
| [0018](/halos/adr/0018-org-hierarchy-and-delegated-policy/) | Org hierarchy: units with delegated owners that can only tighten the baseline |
| [0019](/halos/adr/0019-harness-coverage-beyond-the-big-four/) | Harness coverage beyond the big four: OpenCode and Cursor CLI |
| [0020](/halos/adr/0020-harvest-shadow-sessions-into-replay-evals/) | Harvesting shadow sessions into replay evals (builds on 0014) |
| [0021](/halos/adr/0021-ha-control-plane-on-postgres/) | HA control plane on Postgres: shared state, leader lease, fencing |
| [0022](/halos/adr/0022-scim-provisioning/) | SCIM 2.0 provisioning: immediate deprovisioning, authoritative directory groups |
| [0023](/halos/adr/0023-workload-identity-federation/) | Workload identity federation for headless CI and cloud agents |
| [0024](/halos/adr/0024-agent-identity-and-delegation/) | Agent identity and delegation: RFC 8693 act chains, root-principal routing, remote A2A agent allowlist |
| [0025](/halos/adr/0025-vendor-admin-sync/) | Vendor admin sync: one policy drives the vendors' cloud admin consoles, with drift detection (amended after security review) |
| [0026](/halos/adr/0026-per-credential-revocation/) | Per-credential revocation: jti and per-subject epochs for agent and workload credentials, enforced by halo-server and gateways |
| [0027](/halos/adr/0027-randomized-roi/) | Randomized delivery ROI: PR outcomes joined to experiment arms for causal effects; ring comparisons labelled observational |
| [0028](/halos/adr/0028-agent-supply-chain-and-ai-bom/) | Agent supply chain and AI-BOM: digest-pinned, scanned and signed extensions; CycloneDX 1.6 AI-BOM with SLSA provenance |
| [0029](/halos/adr/0029-mcp-registry-and-authorization/) | MCP registry and authorization: approved, pinned servers rendered into every harness, drift from halod, audience-bound tokens from halo-server |
| [0030](/halos/adr/0030-change-governance/) | Change governance: freeze windows and an incident freeze (never holding rollbacks), approver quorums with separation of duties, and an impact preview |
| [0031](/halos/adr/0031-agent-session-ledger/) | Agent session ledger: one identity-linked, redacted record per agent session, stored in the audit chain |
| [0032](/halos/adr/0032-egress-and-sandbox-policy/) | Egress and sandbox policy: one harness-neutral policy rendered into each harness's native sandbox and egress controls, warned where a harness cannot hold it, verified on the device |
| [0033](/halos/adr/0033-gateway-dlp-and-injection-defense/) | Data-loss prevention and prompt-injection defense at the gateway: secrets monitored, redacted or blocked per ring and unit, injection signals on tool results, audited to the SIEM |
| [0034](/halos/adr/0034-cloud-agent-governance/) | Cloud agent governance: SHA-pinned rendered workflows, an identity-mapped task inventory from HMAC-verified webhooks and vendor APIs, kill fan-out and reversible over-limit pauses |
| [0035](/halos/adr/0035-policy-copilot/) | Policy copilot: the model drafts, Halos' validator, plan, impact and stats verify, a human approves; schema-checked output, capped spend, offline mode |
| [0036](/halos/adr/0036-admin-api-credentials-break-glass-and-session-policy/) | Admin API credentials, break-glass and session policy: role-bound expiring service-account tokens, a sealed and loudly audited break-glass admin, absolute and idle session timeouts, no silent no-roles login on Entra groups overage, optional acr/amr |
| [0037](/halos/adr/0037-scoped-role-bindings/) | Scoped role bindings: halo-server roles over rings and units, a per-route resource table, filtered lists, deny on unknown scope, scoped service tokens and quorum approvals; global roles unchanged |
| [0038](/halos/adr/0038-external-key-management-and-fips-builds/) | External key management and FIPS builds: release and kill-switch keys by URI (file, AWS KMS, external signer), ECDSA P-256 verified next to ed25519 with the algorithm bound per signature, FIPS 140-3 builds on Go's module tested in fips140=only |
| [0039](/halos/adr/0039-saml-login/) | SAML 2.0 login: halo-server as a SAML service provider next to OIDC (crewjam/saml), signed assertion or response, mandatory audience and bearer confirmation, 60s skew, single-use request and assertion ids, IdP-initiated off by default, same directory, grants, sessions and audit as OIDC |
| [0040](/halos/adr/0040-data-retention-and-erasure/) | Data retention and erasure: per-store age-based retention on both backends (off by default, leader-only sweep), and an admin-only erasure API that deletes a person's records and pseudonymises them in the audit chain, which still verifies |
| [0041](/halos/adr/0041-signed-audit-chain-heads/) | Signed audit chain heads: opt-in checkpoints signed by a file, KMS or external key, chained and exported to the SIEM, and a verifier that checks signatures and catches a recomputed or truncated chain against the SIEM's copy |
| [0042](/halos/adr/0042-self-hosted-agent-workspaces/) | Proposed, not implemented: halo-server would provision per-engineer agent workspaces and headless tasks on the customer's Kubernetes, from a governed image with gateway-only egress |
| [0044](/halos/adr/0044-mcp-tool-pinning/) | MCP tool pinning: a lock of each approved server's tool definitions (RFC 8785 digests, descriptions stored for review), a verify command that reports a rug pull, scanning of descriptions for known poisoning patterns, and the lock in the signed release. Detects change after approval and known patterns; does not make an approved description safe |

The canonical files live in `docs/adr/` in the repository; the docs build copies them into the site.
