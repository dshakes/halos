---
title: The path to 1.0
description: What is generally available today, what still needs proof in the field, and the exact criteria for calling Halos 1.0.
---

Halos is 0.x. A defined scope is ready for production use; the rest is built and tested but not yet proven on real customer systems. This page is the one place that says which is which.

## Scope today

**Generally available** means tested in CI against the real software, covered by the [support policy](/halos/reference/support-policy/), and stable under `halos.dev/v1`.

| Area | Generally available | Built, needs field proof |
|---|---|---|
| Hosts | Linux, macOS, dev containers | Windows laptops; MDM delivery (Jamf, Kandji, Intune) |
| Workspaces and CI | GitHub Actions, Coder (docker template) | Codespaces (run once by hand), Coder on Kubernetes, GitLab runners |
| Managed agent config | Claude Code, Codex, Gemini CLI, Copilot CLI | Grok Build, Cursor CLI, OpenCode |
| Model providers | Anthropic, OpenAI | Gemini API (passed by hand, 2026-12-22), Bedrock, Vertex, Azure OpenAI |
| Gateway | `halo-proxy`, `halo-kong` on open-source Kong | Kong Enterprise and Konnect |
| Control plane | Helm chart on Kubernetes (kind) | A managed cluster (EKS, GKE, AKS) |
| Console login | OIDC; SAML with Keycloak | SAML and OIDC with live Okta and Entra tenants |
| `halo run` | - | All seven agents (each answered a real prompt by hand; no repeatable test) |

## Feature freeze

From 0.8 until 1.0, `main` takes fixes, field proof, documentation and adapter updates that keep up with a vendor's release. New capabilities wait, unless a design partner is blocked without one.

## Criteria for 1.0

1.0 ships when every line is true, each with public evidence.

| # | Criterion | Status |
|---|---|---|
| 1 | Two organizations have run Halos for 60 days with at least two different agents each | Open |
| 2 | One of them delivers through a real MDM tenant | Open |
| 3 | Bedrock, Vertex and Azure OpenAI pass [provider smoke](/halos/guides/provider-smoke/) nightly for 14 days | Open: needs accounts |
| 4 | The Helm chart passes install, upgrade and restore on a managed cluster | Open: needs an account |
| 5 | Console login is verified on live Okta and Entra tenants | Open: needs tenants |
| 6 | An independent firm has completed a penetration test; no open critical or high finding; summary published | Open |
| 7 | A second maintainer can review and release | Open |
| 8 | Release branches exist, so a previous minor can be patched | Open |

## Become a design partner

A fit if you run two or more coding agents for 50 or more engineers and a bad upgrade has hurt you.

**You do:** run Halos on one team for 60 days, start with a canary of a real CLI or model change, and tell us what broke.
**You get:** direct access to the maintainer, your blockers first, and a say in what 1.0 means. No company is named without written consent.

[Open an issue](https://github.com/dshakes/halos/issues/new) saying which agents, provider, identity provider and MDM you use. Leave out anything confidential.

## Penetration test scope

What an independent tester is asked to cover, in priority order. The [threat model](/halos/reference/threat-model/) lists the residual risks already accepted.

1. **Signed delivery.** Make `halod` (root) apply an unsigned, tampered, expired, older or wrong-org release; escape its path allowlist; run an unverified installer.
2. **Gateway identity and policy.** Spoof a cohort or `x-halo-*` header, bypass JWT checks, reach a model outside the allowlist, evade budgets or DLP.
3. **Control plane.** Break OIDC, SAML, SCIM, session, enrollment, service-account or break-glass handling; cross a role or org-unit boundary; alter the audit log unnoticed.
4. **MCP server.** Make `halo mcp serve` publish, merge or push.
5. **Release pipeline.** Get an unreviewed change into a signed artifact.

Setup: `halo quickstart` for a local target, `make uat-k8s` with `UAT_KEEP=1` for a cluster. Source is open, so test white-box.
