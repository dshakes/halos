---
title: "Halos root"
description: "The policy repo root document (halos.yaml). The simple-mode keys (tools, provider, models, gateway, telemetry, team, safety, rollout) expand into the Gateway, the default Profile and the Rings; see `halo explain`."
---

The policy repo root document (halos.yaml). The simple-mode keys (tools, provider, models, gateway, telemetry, team, safety, rollout) expand into the Gateway, the default Profile and the Rings; see `halo explain`.

Generated from `schemas/halos.schema.json`; do not edit. Nested fields use dotted paths, `[]` marks array items and `.*` map values.

| Field | Type | Required | Default | Allowed values | Constraints | Description |
|---|---|---|---|---|---|---|
| `agents` | object |  |  |  |  | Agent identity and delegation (ADR-0024): which agents may act for a principal (RFC 8693 act chain), how deep and for how long, what delegated agents may not do, and the allowlist of remote A2A agents. |
| `agents.actors` | array of object |  |  |  |  | Agents that may act. Any other actor_id is refused. |
| `agents.actors[]` | object |  |  |  |  |  |
| `agents.actors[].groups` | array of string |  |  |  |  | The root must hold one of these groups; empty = any root. |
| `agents.actors[].groups[]` | string |  |  |  | minLength 1 |  |
| `agents.actors[].harnesses` | array of string |  |  |  |  | Harnesses it may run in (claude-code, codex, gemini-cli, copilot-cli, cursor-agent, opencode, grok-build); empty = any. |
| `agents.actors[].harnesses[]` | string |  |  |  | minLength 1 |  |
| `agents.actors[].models` | array of string |  |  |  |  | Narrows agents.allowedModels for this agent. |
| `agents.actors[].models[]` | string |  |  |  | minLength 1 |  |
| `agents.actors[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | The actor_id an exchange names. |
| `agents.allowedModels` | array of string |  |  |  |  | Gateway model aliases any delegated agent may call; empty = every alias the root may. |
| `agents.allowedModels[]` | string |  |  |  | minLength 1 |  |
| `agents.deniedTools` | array of string |  |  |  |  | Tools a delegated agent's model call may not declare: function names (case-insensitive) and hosted tool identifiers such as web_search, code_execution or mcp:&lt;server> (prefix match ignoring case and underscores). With any set, an agent call whose tools the gateway cannot read is refused. |
| `agents.deniedTools[]` | string |  |  |  | minLength 1 |  |
| `agents.experiments` | boolean |  |  |  |  | Enroll delegated callers in experiments with their root (default false: control routing, no shadow). |
| `agents.maxDepth` | integer |  |  |  | minimum 1; maximum 5 | Longest delegation chain (default 2). |
| `agents.maxTTLSeconds` | integer |  |  |  | minimum 1; maximum 3600 | Delegated credential lifetime cap (default 900). Never longer than the parent's remaining lifetime. |
| `agents.remote` | array of object |  |  |  |  | Allowlisted remote A2A agents. Answered by POST /api/v1/agents/egress and pinned into ring releases. |
| `agents.remote[]` | object |  |  |  |  |  |
| `agents.remote[].cardURL` | string | yes |  |  | format uri; pattern ^https:// | The AgentCard, usually https://host/.well-known/agent-card.json. |
| `agents.remote[].digest` | string | yes |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | sha256 of the card's RFC 8785 canonical JSON, as `halo agents verify` prints it. |
| `agents.remote[].jwksURL` | string |  |  |  | format uri; pattern ^https:// | https JWKS holding the card signing key. A jku in the card is never followed. |
| `agents.remote[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ |  |
| `agents.remote[].publicKey` | string |  |  |  | minLength 1 | PEM public key (Ed25519, ECDSA P-256/P-384, RSA >= 2048) the card's JWS signature must verify with. |
| `agents.remote[].rings` | array of string |  |  |  |  | Rings whose members may call it. |
| `agents.remote[].rings[]` | string |  |  |  | minLength 1 |  |
| `agents.remote[].skills` | array of string |  |  |  |  | Skill ids that may be invoked; empty = any. |
| `agents.remote[].skills[]` | string |  |  |  | minLength 1 |  |
| `agents.remote[].units` | array of string |  |  |  |  | Units (and units below them) whose members may call it. |
| `agents.remote[].units[]` | string |  |  |  | minLength 1 |  |
| `apiVersion` | string |  |  | const halos.dev/v1 |  | Document version. |
| `cloudAgents` | object |  |  |  |  | Cloud agent governance (ADR-0034): background coding agents on vendor or CI infrastructure (Claude Code GitHub Action and cloud sessions, Codex cloud, Copilot cloud agent, Cursor cloud agents, Gemini CLI GitHub Action). A vendor is governed when its key is present. Credentials never live here. |
| `cloudAgents.claude` | object |  |  |  |  | One vendor's cloud agent policy (ADR-0034). |
| `cloudAgents.claude.budgets` | array of object |  |  |  |  | Caps on vendor-reported task usage (ADR-0017 budget fields). |
| `cloudAgents.claude.budgets[]` | object |  |  |  |  | One budget (ADR-0017 fields) over vendor-reported task usage. action is warn only: cloud usage is reported after the fact, so onOverLimit decides whether to pause. |
| `cloudAgents.claude.budgets[].action` | string |  |  | warn |  | warn only (default); over-limit handling is onOverLimit. |
| `cloudAgents.claude.budgets[].alertAt` | array of number |  |  |  |  | Soft thresholds as fractions of the limit (default [0.8]): a header and a metric when crossed. |
| `cloudAgents.claude.budgets[].alertAt[]` | number |  |  |  |  |  |
| `cloudAgents.claude.budgets[].groups` | array of string |  |  |  |  | Scope group: the groups that each get a counter (required). Other scopes: count only callers in one of these groups. |
| `cloudAgents.claude.budgets[].groups[]` | string |  |  |  |  |  |
| `cloudAgents.claude.budgets[].limitTokens` | integer |  |  |  | minimum 0 | Token cap for the window (input + output + cache reads and writes). |
| `cloudAgents.claude.budgets[].limitUSD` | number |  |  |  | minimum 0 | Spend cap in USD for the window, priced from pricing. |
| `cloudAgents.claude.budgets[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Unique budget name. |
| `cloudAgents.claude.budgets[].period` | string |  |  |  | pattern ^([0-9]+(\.[0-9]+)?(h\|m\|s))+$ | Rolling window length as a Go duration between 1h and 2160h, e.g. 24h. Rolling only. |
| `cloudAgents.claude.budgets[].rings` | array of string |  |  |  |  | Count only callers routed to these rings (default every ring). |
| `cloudAgents.claude.budgets[].rings[]` | string |  |  |  |  |  |
| `cloudAgents.claude.budgets[].scope` | string | yes |  | user, group, ring, org |  | Counter key: user (per verified subject), group (per listed group), ring (per ring) or org (one shared counter). |
| `cloudAgents.claude.budgets[].window` | string | yes |  | day, week, month, rolling |  | day, week (from Monday) or month: calendar windows in UTC. rolling: the last period. |
| `cloudAgents.claude.enabled` | boolean | yes |  |  |  | false: nothing that runs the agent is rendered and every observed task is a violation. |
| `cloudAgents.claude.identity` | string |  |  | workload |  | workload: rendered workflows call the model through the Halos gateway with a short-lived workload credential (ADR-0023) instead of a repository secret (claude, gemini). |
| `cloudAgents.claude.maxConcurrent` | object |  |  |  |  | Caps on running tasks. |
| `cloudAgents.claude.maxConcurrent.groups` | array of string |  |  |  |  | Groups that each get a perGroup counter (required with perGroup). |
| `cloudAgents.claude.maxConcurrent.groups[]` | string |  |  |  |  |  |
| `cloudAgents.claude.maxConcurrent.perGroup` | integer |  |  |  | minimum 0 | Running tasks per listed group (0 = no cap). |
| `cloudAgents.claude.maxConcurrent.perUser` | integer |  |  |  | minimum 0 | Running tasks per Halos user (0 = no cap). |
| `cloudAgents.claude.models` | array of string |  |  |  |  | Vendor model ids the agent may use; the first is rendered as the default where the vendor takes one. |
| `cloudAgents.claude.models[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9._:@-]&#123;0,127}$ |  |
| `cloudAgents.claude.network` | object |  |  |  |  | Sandbox egress, where the vendor has a setting. |
| `cloudAgents.claude.network.allow` | array of string |  |  |  |  | Extra domains; a leading *. matches subdomains. |
| `cloudAgents.claude.network.allow[]` | string |  |  |  | pattern ^(\*\.)?([a-z0-9]([a-z0-9-]&#123;0,61}[a-z0-9])?\.)+[a-z]&#123;2,63}$ |  |
| `cloudAgents.claude.network.mode` | string | yes |  | none, allowlist, full |  | none: no egress; allowlist: only allow (plus the vendor's dependency list when recommended); full: any host (warned). |
| `cloudAgents.claude.network.recommended` | boolean |  |  |  |  | Keep the vendor's own dependency allowlist (allowlist only). |
| `cloudAgents.claude.onOverLimit` | string |  |  | alert, pause |  | alert (default) reports; pause also pauses the agent where the vendor API can, reversibly, and never resumes it. |
| `cloudAgents.claude.repos` | array of string |  |  |  |  | Repositories the agent may work in: owner/repo or owner/* (default every repository). |
| `cloudAgents.claude.repos[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}/([A-Za-z0-9._-]&#123;1,100}\|\*)$ |  |
| `cloudAgents.claude.timeoutMinutes` | integer |  |  |  | minimum 0 | Job timeout of rendered workflows (copilot at most 59). |
| `cloudAgents.claude.version` | string |  |  |  | pattern ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ | Agent CLI version pin where the vendor takes one (gemini). |
| `cloudAgents.codex` | object |  |  |  |  | One vendor's cloud agent policy (ADR-0034). |
| `cloudAgents.codex.budgets` | array of object |  |  |  |  | Caps on vendor-reported task usage (ADR-0017 budget fields). |
| `cloudAgents.codex.budgets[]` | object |  |  |  |  | One budget (ADR-0017 fields) over vendor-reported task usage. action is warn only: cloud usage is reported after the fact, so onOverLimit decides whether to pause. |
| `cloudAgents.codex.budgets[].action` | string |  |  | warn |  | warn only (default); over-limit handling is onOverLimit. |
| `cloudAgents.codex.budgets[].alertAt` | array of number |  |  |  |  | Soft thresholds as fractions of the limit (default [0.8]): a header and a metric when crossed. |
| `cloudAgents.codex.budgets[].alertAt[]` | number |  |  |  |  |  |
| `cloudAgents.codex.budgets[].groups` | array of string |  |  |  |  | Scope group: the groups that each get a counter (required). Other scopes: count only callers in one of these groups. |
| `cloudAgents.codex.budgets[].groups[]` | string |  |  |  |  |  |
| `cloudAgents.codex.budgets[].limitTokens` | integer |  |  |  | minimum 0 | Token cap for the window (input + output + cache reads and writes). |
| `cloudAgents.codex.budgets[].limitUSD` | number |  |  |  | minimum 0 | Spend cap in USD for the window, priced from pricing. |
| `cloudAgents.codex.budgets[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Unique budget name. |
| `cloudAgents.codex.budgets[].period` | string |  |  |  | pattern ^([0-9]+(\.[0-9]+)?(h\|m\|s))+$ | Rolling window length as a Go duration between 1h and 2160h, e.g. 24h. Rolling only. |
| `cloudAgents.codex.budgets[].rings` | array of string |  |  |  |  | Count only callers routed to these rings (default every ring). |
| `cloudAgents.codex.budgets[].rings[]` | string |  |  |  |  |  |
| `cloudAgents.codex.budgets[].scope` | string | yes |  | user, group, ring, org |  | Counter key: user (per verified subject), group (per listed group), ring (per ring) or org (one shared counter). |
| `cloudAgents.codex.budgets[].window` | string | yes |  | day, week, month, rolling |  | day, week (from Monday) or month: calendar windows in UTC. rolling: the last period. |
| `cloudAgents.codex.enabled` | boolean | yes |  |  |  | false: nothing that runs the agent is rendered and every observed task is a violation. |
| `cloudAgents.codex.identity` | string |  |  | workload |  | workload: rendered workflows call the model through the Halos gateway with a short-lived workload credential (ADR-0023) instead of a repository secret (claude, gemini). |
| `cloudAgents.codex.maxConcurrent` | object |  |  |  |  | Caps on running tasks. |
| `cloudAgents.codex.maxConcurrent.groups` | array of string |  |  |  |  | Groups that each get a perGroup counter (required with perGroup). |
| `cloudAgents.codex.maxConcurrent.groups[]` | string |  |  |  |  |  |
| `cloudAgents.codex.maxConcurrent.perGroup` | integer |  |  |  | minimum 0 | Running tasks per listed group (0 = no cap). |
| `cloudAgents.codex.maxConcurrent.perUser` | integer |  |  |  | minimum 0 | Running tasks per Halos user (0 = no cap). |
| `cloudAgents.codex.models` | array of string |  |  |  |  | Vendor model ids the agent may use; the first is rendered as the default where the vendor takes one. |
| `cloudAgents.codex.models[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9._:@-]&#123;0,127}$ |  |
| `cloudAgents.codex.network` | object |  |  |  |  | Sandbox egress, where the vendor has a setting. |
| `cloudAgents.codex.network.allow` | array of string |  |  |  |  | Extra domains; a leading *. matches subdomains. |
| `cloudAgents.codex.network.allow[]` | string |  |  |  | pattern ^(\*\.)?([a-z0-9]([a-z0-9-]&#123;0,61}[a-z0-9])?\.)+[a-z]&#123;2,63}$ |  |
| `cloudAgents.codex.network.mode` | string | yes |  | none, allowlist, full |  | none: no egress; allowlist: only allow (plus the vendor's dependency list when recommended); full: any host (warned). |
| `cloudAgents.codex.network.recommended` | boolean |  |  |  |  | Keep the vendor's own dependency allowlist (allowlist only). |
| `cloudAgents.codex.onOverLimit` | string |  |  | alert, pause |  | alert (default) reports; pause also pauses the agent where the vendor API can, reversibly, and never resumes it. |
| `cloudAgents.codex.repos` | array of string |  |  |  |  | Repositories the agent may work in: owner/repo or owner/* (default every repository). |
| `cloudAgents.codex.repos[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}/([A-Za-z0-9._-]&#123;1,100}\|\*)$ |  |
| `cloudAgents.codex.timeoutMinutes` | integer |  |  |  | minimum 0 | Job timeout of rendered workflows (copilot at most 59). |
| `cloudAgents.codex.version` | string |  |  |  | pattern ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ | Agent CLI version pin where the vendor takes one (gemini). |
| `cloudAgents.copilot` | object |  |  |  |  | One vendor's cloud agent policy (ADR-0034). |
| `cloudAgents.copilot.budgets` | array of object |  |  |  |  | Caps on vendor-reported task usage (ADR-0017 budget fields). |
| `cloudAgents.copilot.budgets[]` | object |  |  |  |  | One budget (ADR-0017 fields) over vendor-reported task usage. action is warn only: cloud usage is reported after the fact, so onOverLimit decides whether to pause. |
| `cloudAgents.copilot.budgets[].action` | string |  |  | warn |  | warn only (default); over-limit handling is onOverLimit. |
| `cloudAgents.copilot.budgets[].alertAt` | array of number |  |  |  |  | Soft thresholds as fractions of the limit (default [0.8]): a header and a metric when crossed. |
| `cloudAgents.copilot.budgets[].alertAt[]` | number |  |  |  |  |  |
| `cloudAgents.copilot.budgets[].groups` | array of string |  |  |  |  | Scope group: the groups that each get a counter (required). Other scopes: count only callers in one of these groups. |
| `cloudAgents.copilot.budgets[].groups[]` | string |  |  |  |  |  |
| `cloudAgents.copilot.budgets[].limitTokens` | integer |  |  |  | minimum 0 | Token cap for the window (input + output + cache reads and writes). |
| `cloudAgents.copilot.budgets[].limitUSD` | number |  |  |  | minimum 0 | Spend cap in USD for the window, priced from pricing. |
| `cloudAgents.copilot.budgets[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Unique budget name. |
| `cloudAgents.copilot.budgets[].period` | string |  |  |  | pattern ^([0-9]+(\.[0-9]+)?(h\|m\|s))+$ | Rolling window length as a Go duration between 1h and 2160h, e.g. 24h. Rolling only. |
| `cloudAgents.copilot.budgets[].rings` | array of string |  |  |  |  | Count only callers routed to these rings (default every ring). |
| `cloudAgents.copilot.budgets[].rings[]` | string |  |  |  |  |  |
| `cloudAgents.copilot.budgets[].scope` | string | yes |  | user, group, ring, org |  | Counter key: user (per verified subject), group (per listed group), ring (per ring) or org (one shared counter). |
| `cloudAgents.copilot.budgets[].window` | string | yes |  | day, week, month, rolling |  | day, week (from Monday) or month: calendar windows in UTC. rolling: the last period. |
| `cloudAgents.copilot.enabled` | boolean | yes |  |  |  | false: nothing that runs the agent is rendered and every observed task is a violation. |
| `cloudAgents.copilot.identity` | string |  |  | workload |  | workload: rendered workflows call the model through the Halos gateway with a short-lived workload credential (ADR-0023) instead of a repository secret (claude, gemini). |
| `cloudAgents.copilot.maxConcurrent` | object |  |  |  |  | Caps on running tasks. |
| `cloudAgents.copilot.maxConcurrent.groups` | array of string |  |  |  |  | Groups that each get a perGroup counter (required with perGroup). |
| `cloudAgents.copilot.maxConcurrent.groups[]` | string |  |  |  |  |  |
| `cloudAgents.copilot.maxConcurrent.perGroup` | integer |  |  |  | minimum 0 | Running tasks per listed group (0 = no cap). |
| `cloudAgents.copilot.maxConcurrent.perUser` | integer |  |  |  | minimum 0 | Running tasks per Halos user (0 = no cap). |
| `cloudAgents.copilot.models` | array of string |  |  |  |  | Vendor model ids the agent may use; the first is rendered as the default where the vendor takes one. |
| `cloudAgents.copilot.models[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9._:@-]&#123;0,127}$ |  |
| `cloudAgents.copilot.network` | object |  |  |  |  | Sandbox egress, where the vendor has a setting. |
| `cloudAgents.copilot.network.allow` | array of string |  |  |  |  | Extra domains; a leading *. matches subdomains. |
| `cloudAgents.copilot.network.allow[]` | string |  |  |  | pattern ^(\*\.)?([a-z0-9]([a-z0-9-]&#123;0,61}[a-z0-9])?\.)+[a-z]&#123;2,63}$ |  |
| `cloudAgents.copilot.network.mode` | string | yes |  | none, allowlist, full |  | none: no egress; allowlist: only allow (plus the vendor's dependency list when recommended); full: any host (warned). |
| `cloudAgents.copilot.network.recommended` | boolean |  |  |  |  | Keep the vendor's own dependency allowlist (allowlist only). |
| `cloudAgents.copilot.onOverLimit` | string |  |  | alert, pause |  | alert (default) reports; pause also pauses the agent where the vendor API can, reversibly, and never resumes it. |
| `cloudAgents.copilot.repos` | array of string |  |  |  |  | Repositories the agent may work in: owner/repo or owner/* (default every repository). |
| `cloudAgents.copilot.repos[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}/([A-Za-z0-9._-]&#123;1,100}\|\*)$ |  |
| `cloudAgents.copilot.timeoutMinutes` | integer |  |  |  | minimum 0 | Job timeout of rendered workflows (copilot at most 59). |
| `cloudAgents.copilot.version` | string |  |  |  | pattern ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ | Agent CLI version pin where the vendor takes one (gemini). |
| `cloudAgents.cursor` | object |  |  |  |  | One vendor's cloud agent policy (ADR-0034). |
| `cloudAgents.cursor.budgets` | array of object |  |  |  |  | Caps on vendor-reported task usage (ADR-0017 budget fields). |
| `cloudAgents.cursor.budgets[]` | object |  |  |  |  | One budget (ADR-0017 fields) over vendor-reported task usage. action is warn only: cloud usage is reported after the fact, so onOverLimit decides whether to pause. |
| `cloudAgents.cursor.budgets[].action` | string |  |  | warn |  | warn only (default); over-limit handling is onOverLimit. |
| `cloudAgents.cursor.budgets[].alertAt` | array of number |  |  |  |  | Soft thresholds as fractions of the limit (default [0.8]): a header and a metric when crossed. |
| `cloudAgents.cursor.budgets[].alertAt[]` | number |  |  |  |  |  |
| `cloudAgents.cursor.budgets[].groups` | array of string |  |  |  |  | Scope group: the groups that each get a counter (required). Other scopes: count only callers in one of these groups. |
| `cloudAgents.cursor.budgets[].groups[]` | string |  |  |  |  |  |
| `cloudAgents.cursor.budgets[].limitTokens` | integer |  |  |  | minimum 0 | Token cap for the window (input + output + cache reads and writes). |
| `cloudAgents.cursor.budgets[].limitUSD` | number |  |  |  | minimum 0 | Spend cap in USD for the window, priced from pricing. |
| `cloudAgents.cursor.budgets[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Unique budget name. |
| `cloudAgents.cursor.budgets[].period` | string |  |  |  | pattern ^([0-9]+(\.[0-9]+)?(h\|m\|s))+$ | Rolling window length as a Go duration between 1h and 2160h, e.g. 24h. Rolling only. |
| `cloudAgents.cursor.budgets[].rings` | array of string |  |  |  |  | Count only callers routed to these rings (default every ring). |
| `cloudAgents.cursor.budgets[].rings[]` | string |  |  |  |  |  |
| `cloudAgents.cursor.budgets[].scope` | string | yes |  | user, group, ring, org |  | Counter key: user (per verified subject), group (per listed group), ring (per ring) or org (one shared counter). |
| `cloudAgents.cursor.budgets[].window` | string | yes |  | day, week, month, rolling |  | day, week (from Monday) or month: calendar windows in UTC. rolling: the last period. |
| `cloudAgents.cursor.enabled` | boolean | yes |  |  |  | false: nothing that runs the agent is rendered and every observed task is a violation. |
| `cloudAgents.cursor.identity` | string |  |  | workload |  | workload: rendered workflows call the model through the Halos gateway with a short-lived workload credential (ADR-0023) instead of a repository secret (claude, gemini). |
| `cloudAgents.cursor.maxConcurrent` | object |  |  |  |  | Caps on running tasks. |
| `cloudAgents.cursor.maxConcurrent.groups` | array of string |  |  |  |  | Groups that each get a perGroup counter (required with perGroup). |
| `cloudAgents.cursor.maxConcurrent.groups[]` | string |  |  |  |  |  |
| `cloudAgents.cursor.maxConcurrent.perGroup` | integer |  |  |  | minimum 0 | Running tasks per listed group (0 = no cap). |
| `cloudAgents.cursor.maxConcurrent.perUser` | integer |  |  |  | minimum 0 | Running tasks per Halos user (0 = no cap). |
| `cloudAgents.cursor.models` | array of string |  |  |  |  | Vendor model ids the agent may use; the first is rendered as the default where the vendor takes one. |
| `cloudAgents.cursor.models[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9._:@-]&#123;0,127}$ |  |
| `cloudAgents.cursor.network` | object |  |  |  |  | Sandbox egress, where the vendor has a setting. |
| `cloudAgents.cursor.network.allow` | array of string |  |  |  |  | Extra domains; a leading *. matches subdomains. |
| `cloudAgents.cursor.network.allow[]` | string |  |  |  | pattern ^(\*\.)?([a-z0-9]([a-z0-9-]&#123;0,61}[a-z0-9])?\.)+[a-z]&#123;2,63}$ |  |
| `cloudAgents.cursor.network.mode` | string | yes |  | none, allowlist, full |  | none: no egress; allowlist: only allow (plus the vendor's dependency list when recommended); full: any host (warned). |
| `cloudAgents.cursor.network.recommended` | boolean |  |  |  |  | Keep the vendor's own dependency allowlist (allowlist only). |
| `cloudAgents.cursor.onOverLimit` | string |  |  | alert, pause |  | alert (default) reports; pause also pauses the agent where the vendor API can, reversibly, and never resumes it. |
| `cloudAgents.cursor.repos` | array of string |  |  |  |  | Repositories the agent may work in: owner/repo or owner/* (default every repository). |
| `cloudAgents.cursor.repos[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}/([A-Za-z0-9._-]&#123;1,100}\|\*)$ |  |
| `cloudAgents.cursor.timeoutMinutes` | integer |  |  |  | minimum 0 | Job timeout of rendered workflows (copilot at most 59). |
| `cloudAgents.cursor.version` | string |  |  |  | pattern ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ | Agent CLI version pin where the vendor takes one (gemini). |
| `cloudAgents.gemini` | object |  |  |  |  | One vendor's cloud agent policy (ADR-0034). |
| `cloudAgents.gemini.budgets` | array of object |  |  |  |  | Caps on vendor-reported task usage (ADR-0017 budget fields). |
| `cloudAgents.gemini.budgets[]` | object |  |  |  |  | One budget (ADR-0017 fields) over vendor-reported task usage. action is warn only: cloud usage is reported after the fact, so onOverLimit decides whether to pause. |
| `cloudAgents.gemini.budgets[].action` | string |  |  | warn |  | warn only (default); over-limit handling is onOverLimit. |
| `cloudAgents.gemini.budgets[].alertAt` | array of number |  |  |  |  | Soft thresholds as fractions of the limit (default [0.8]): a header and a metric when crossed. |
| `cloudAgents.gemini.budgets[].alertAt[]` | number |  |  |  |  |  |
| `cloudAgents.gemini.budgets[].groups` | array of string |  |  |  |  | Scope group: the groups that each get a counter (required). Other scopes: count only callers in one of these groups. |
| `cloudAgents.gemini.budgets[].groups[]` | string |  |  |  |  |  |
| `cloudAgents.gemini.budgets[].limitTokens` | integer |  |  |  | minimum 0 | Token cap for the window (input + output + cache reads and writes). |
| `cloudAgents.gemini.budgets[].limitUSD` | number |  |  |  | minimum 0 | Spend cap in USD for the window, priced from pricing. |
| `cloudAgents.gemini.budgets[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Unique budget name. |
| `cloudAgents.gemini.budgets[].period` | string |  |  |  | pattern ^([0-9]+(\.[0-9]+)?(h\|m\|s))+$ | Rolling window length as a Go duration between 1h and 2160h, e.g. 24h. Rolling only. |
| `cloudAgents.gemini.budgets[].rings` | array of string |  |  |  |  | Count only callers routed to these rings (default every ring). |
| `cloudAgents.gemini.budgets[].rings[]` | string |  |  |  |  |  |
| `cloudAgents.gemini.budgets[].scope` | string | yes |  | user, group, ring, org |  | Counter key: user (per verified subject), group (per listed group), ring (per ring) or org (one shared counter). |
| `cloudAgents.gemini.budgets[].window` | string | yes |  | day, week, month, rolling |  | day, week (from Monday) or month: calendar windows in UTC. rolling: the last period. |
| `cloudAgents.gemini.enabled` | boolean | yes |  |  |  | false: nothing that runs the agent is rendered and every observed task is a violation. |
| `cloudAgents.gemini.identity` | string |  |  | workload |  | workload: rendered workflows call the model through the Halos gateway with a short-lived workload credential (ADR-0023) instead of a repository secret (claude, gemini). |
| `cloudAgents.gemini.maxConcurrent` | object |  |  |  |  | Caps on running tasks. |
| `cloudAgents.gemini.maxConcurrent.groups` | array of string |  |  |  |  | Groups that each get a perGroup counter (required with perGroup). |
| `cloudAgents.gemini.maxConcurrent.groups[]` | string |  |  |  |  |  |
| `cloudAgents.gemini.maxConcurrent.perGroup` | integer |  |  |  | minimum 0 | Running tasks per listed group (0 = no cap). |
| `cloudAgents.gemini.maxConcurrent.perUser` | integer |  |  |  | minimum 0 | Running tasks per Halos user (0 = no cap). |
| `cloudAgents.gemini.models` | array of string |  |  |  |  | Vendor model ids the agent may use; the first is rendered as the default where the vendor takes one. |
| `cloudAgents.gemini.models[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9._:@-]&#123;0,127}$ |  |
| `cloudAgents.gemini.network` | object |  |  |  |  | Sandbox egress, where the vendor has a setting. |
| `cloudAgents.gemini.network.allow` | array of string |  |  |  |  | Extra domains; a leading *. matches subdomains. |
| `cloudAgents.gemini.network.allow[]` | string |  |  |  | pattern ^(\*\.)?([a-z0-9]([a-z0-9-]&#123;0,61}[a-z0-9])?\.)+[a-z]&#123;2,63}$ |  |
| `cloudAgents.gemini.network.mode` | string | yes |  | none, allowlist, full |  | none: no egress; allowlist: only allow (plus the vendor's dependency list when recommended); full: any host (warned). |
| `cloudAgents.gemini.network.recommended` | boolean |  |  |  |  | Keep the vendor's own dependency allowlist (allowlist only). |
| `cloudAgents.gemini.onOverLimit` | string |  |  | alert, pause |  | alert (default) reports; pause also pauses the agent where the vendor API can, reversibly, and never resumes it. |
| `cloudAgents.gemini.repos` | array of string |  |  |  |  | Repositories the agent may work in: owner/repo or owner/* (default every repository). |
| `cloudAgents.gemini.repos[]` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}/([A-Za-z0-9._-]&#123;1,100}\|\*)$ |  |
| `cloudAgents.gemini.timeoutMinutes` | integer |  |  |  | minimum 0 | Job timeout of rendered workflows (copilot at most 59). |
| `cloudAgents.gemini.version` | string |  |  |  | pattern ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ | Agent CLI version pin where the vendor takes one (gemini). |
| `cloudAgents.haloVersion` | string |  |  |  | pattern ^v[0-9]+\.[0-9]+\.[0-9]+$ | halo release tag rendered workflows install for the exchange (identity: workload). |
| `cloudAgents.identities` | array of object |  |  |  |  | Vendor logins mapped to Halos users, so a cloud task resolves to its human's ring, experiments and budgets. |
| `cloudAgents.identities[]` | object |  |  |  |  |  |
| `cloudAgents.identities[].github` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}$ | GitHub login (Claude and Gemini actions, Copilot cloud agent). |
| `cloudAgents.identities[].user` | string | yes |  |  |  | Halos user id. |
| `cloudAgents.server` | string |  |  |  | pattern ^https:// | halo-server base URL rendered workflows exchange their OIDC token at (identity: workload). |
| `delegation` | object |  |  |  |  | What units (ADR-0018) may add on top of the baseline; anything else a unit adds is a loosening that validate rejects. MCP servers a unit adds must be exact selfService.catalog entries. |
| `delegation.allowHooks` | boolean |  |  |  |  | Let units add hooks.items (shell commands every member's harness runs). Default false. |
| `delegation.envKeys` | array of string |  |  |  |  | Env names units may add. Provider, cloud, base-URL, proxy, telemetry, CA-trust and runtime-injection names (*_BASE_URL, *_API_KEY, ANTHROPIC_*, OPENAI_*, GEMINI_*, CLAUDE_CODE_*, AWS_*, GOOGLE_*, CLOUD_ML_REGION, HTTP(S)_PROXY, ALL_PROXY, NO_PROXY, OTEL_EXPORTER_OTLP_*, SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, NODE_EXTRA_CA_CERTS, PATH, BASH_ENV, ENV, GIT_SSH_COMMAND, GIT_CONFIG_*, GIT_EXEC_PATH, npm_config_*, JAVA_TOOL_OPTIONS, _JAVA_OPTIONS, PERL5OPT, RUBYOPT, NODE_*, LD_*, DYLD_*, PYTHON*, every GIT_* but commit identity, CC, CXX, CGO_*, GO module sources (GOPROXY, GOSUMDB, GONOSUMDB, GOPRIVATE, ...), PIP_*, UV_*, YARN_*, BUNDLE_*, GEM_*, build tool options and DOCKER_HOST; any case) are refused even here. |
| `delegation.envKeys[]` | string |  |  |  | minLength 1 |  |
| `gateway` | string |  |  |  | format uri | Simple mode: the gateway base URL clients are pointed at. |
| `gatewayEngine` | string |  |  | halo-proxy, kong, external |  | Simple mode: what serves gateway: halo-proxy (default), kong, or external (your own API gateway; clients are sent provider model ids). |
| `governance` | object |  |  |  |  | Change governance (ADR-0030): freeze windows that hold rollout advances and promotions (never rollbacks or the kill switch), and approver quorums with separation of duties. halo-server adds an incident freeze (`halo freeze on\|off`). |
| `governance.approvals` | array of object |  |  |  |  | Approver quorums. Every rule whose scope covers a change (access request, rollout step) must be met; the requester never counts. |
| `governance.approvals[]` | object |  |  |  |  |  |
| `governance.approvals[].distinctGroups` | boolean |  |  |  |  | Each counted approval must come from a different group. |
| `governance.approvals[].groups` | array of string | yes |  |  | minItems 1 | IdP or SCIM groups an approver must hold one of. |
| `governance.approvals[].groups[]` | string |  |  |  | minLength 1 |  |
| `governance.approvals[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Unique rule name. |
| `governance.approvals[].quorum` | integer | yes |  |  | minimum 1 | Approvals needed. |
| `governance.approvals[].scope` | object |  |  |  |  | What a window or rule covers: changes to any listed ring, or reaching any listed unit's members (a ring change reaches every unit). Empty = org-wide. |
| `governance.approvals[].scope.rings` | array of string |  |  |  |  | Ring names. |
| `governance.approvals[].scope.rings[]` | string |  |  |  | minLength 1 |  |
| `governance.approvals[].scope.units` | array of string |  |  |  |  | Unit names (ADR-0018). |
| `governance.approvals[].scope.units[]` | string |  |  |  | minLength 1 |  |
| `governance.approvals[].ticket` | string |  |  |  |  | Regular expression (matched whole) a change ticket reference must match, e.g. CHG[0-9]&#123;7}. Recorded in the audit log and PR body. |
| `governance.freezes` | array of object |  |  |  |  | Change-freeze windows: one-off (start, end) or weekly, in a time zone. |
| `governance.freezes[]` | object |  |  |  |  |  |
| `governance.freezes[].end` | string |  |  |  |  | One-off end (exclusive), same formats as start. |
| `governance.freezes[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Unique window name (not `incident`, halo-server's incident freeze). |
| `governance.freezes[].reason` | string | yes |  |  | minLength 1 | Shown to whoever the freeze stops. |
| `governance.freezes[].scope` | object |  |  |  |  | What a window or rule covers: changes to any listed ring, or reaching any listed unit's members (a ring change reaches every unit). Empty = org-wide. |
| `governance.freezes[].scope.rings` | array of string |  |  |  |  | Ring names. |
| `governance.freezes[].scope.rings[]` | string |  |  |  | minLength 1 |  |
| `governance.freezes[].scope.units` | array of string |  |  |  |  | Unit names (ADR-0018). |
| `governance.freezes[].scope.units[]` | string |  |  |  | minLength 1 |  |
| `governance.freezes[].start` | string |  |  |  |  | One-off start: 2026-12-18T18:00, 2026-12-18 (midnight) or RFC 3339 with an offset. |
| `governance.freezes[].timezone` | string |  |  |  |  | IANA time zone, e.g. America/New_York (default UTC). Times are wall-clock there: DST moves the instant, not the time. |
| `governance.freezes[].weekly` | object |  |  |  |  | Recurs every week from `from` to `to`; a `to` at or before `from` ends the next week. |
| `governance.freezes[].weekly.from` | string | yes |  |  | pattern ^[A-Za-z]&#123;3} [0-2][0-9]:[0-5][0-9]$ | Day and 24-hour time, e.g. "Fri 18:00". |
| `governance.freezes[].weekly.to` | string | yes |  |  | pattern ^[A-Za-z]&#123;3} [0-2][0-9]:[0-5][0-9]$ | Day and 24-hour time, e.g. "Mon 06:00". |
| `identity` | object |  |  |  |  | The org's OIDC provider (any compliant IdP: Okta, Entra ID, Google, Keycloak, Ping, Auth0...). Used by the portal, halo-proxy / halo-kong and enrollment. |
| `identity.adminGroups` | array of string |  |  |  |  | Groups holding halo-server's admin role. Same as roles.admin; kept for existing policy repos. |
| `identity.adminGroups[]` | string |  |  |  |  |  |
| `identity.audience` | string |  |  |  |  | Audience expected in gateway bearer tokens; defaults to clientID. |
| `identity.clientID` | string |  |  |  |  | OAuth client id used by the portal. |
| `identity.groupsClaim` | string |  |  |  |  | JWT claim holding the user's groups (default "groups"). |
| `identity.groupsOverage` |  |  |  | deny, graph |  | Console login when the ID token says the user's groups did not fit (Entra ID groups overage: _claim_names / hasgroups): deny (default) refuses the login with a clear error; graph reads them from Microsoft Graph /me/getMemberObjects with the login's access token (ADR-0036). |
| `identity.issuer` | string |  |  |  | format uri | OIDC issuer URL; discovery is fetched from &lt;issuer>/.well-known/openid-configuration. |
| `identity.requireAcr` | array of string |  |  |  |  | Console login only: the ID token's acr must be one of these (sent as acr_values), e.g. Okta urn:okta:loa:2fa:any. |
| `identity.requireAcr[]` | string |  |  |  | pattern ^\S&#123;1,256}$ |  |
| `identity.requireAmr` | array of string |  |  |  |  | Console login only: the ID token's amr must contain at least one of these, e.g. [mfa]. |
| `identity.requireAmr[]` | string |  |  |  | pattern ^\S&#123;1,256}$ |  |
| `identity.roleBindings` | array of object |  |  |  |  | Scoped halo-server roles (ADR-0037): each binding grants a role to groups and users over a scope of rings and units. An empty scope is global, the same as identity.roles. |
| `identity.roleBindings[]` | object |  |  |  |  |  |
| `identity.roleBindings[].groups` | array of string |  |  |  |  | IdP (or SCIM) groups that hold the binding. |
| `identity.roleBindings[].groups[]` | string |  |  |  | minLength 1 |  |
| `identity.roleBindings[].role` |  | yes |  | viewer, operator, approver, auditor, admin |  | The role granted. Audit routes are global only: a scoped auditor grants nothing. |
| `identity.roleBindings[].scope` | object |  |  |  |  | What the role covers: resources wholly inside any listed ring and, when units are listed too, belonging to a listed unit or a descendant. Empty is global. |
| `identity.roleBindings[].scope.rings` | array of string |  |  |  |  | Ring names defined in policy. |
| `identity.roleBindings[].scope.rings[]` | string |  |  |  | minLength 1 |  |
| `identity.roleBindings[].scope.units` | array of string |  |  |  |  | Unit names defined in policy (ADR-0018); each covers its descendants. |
| `identity.roleBindings[].scope.units[]` | string |  |  |  | minLength 1 |  |
| `identity.roleBindings[].users` | array of string |  |  |  |  | User ids that hold the binding (compared case-insensitively). |
| `identity.roleBindings[].users[]` | string |  |  |  | minLength 1 |  |
| `identity.roles` | object |  |  |  |  | halo-server roles (ADR-0015): IdP groups per role. A user holds every role any of their groups maps to. |
| `identity.roles.admin` | array of string |  |  |  |  | Everything, including devices, sessions and toggle proposals. Same as adminGroups. |
| `identity.roles.admin[]` | string |  |  |  | minLength 1 |  |
| `identity.roles.approver` | array of string |  |  |  |  | Viewer plus approving and denying access requests. |
| `identity.roles.approver[]` | string |  |  |  | minLength 1 |  |
| `identity.roles.auditor` | array of string |  |  |  |  | Read and export the audit log; nothing else. |
| `identity.roles.auditor[]` | string |  |  |  | minLength 1 |  |
| `identity.roles.operator` | array of string |  |  |  |  | Viewer plus kill switch and experiment status (pause, resume, conclude). |
| `identity.roles.operator[]` | string |  |  |  | minLength 1 |  |
| `identity.roles.viewer` | array of string |  |  |  |  | Read fleet, releases, rollouts, experiments, toggles and policy. |
| `identity.roles.viewer[]` | string |  |  |  | minLength 1 |  |
| `identity.userClaim` | string |  |  |  |  | JWT claim holding the user id (default "email"). |
| `kind` | string |  |  | const Halos |  | Document kind. |
| `mcp` | object |  |  |  |  | Approved MCP server registry (ADR-0029). Releases render each ring's and unit's servers into every harness's native MCP settings; halod reports other or version-drifted servers in user configs. |
| `mcp.mode` | string |  |  | allowlist, warn |  | allowlist (default): the registry is each harness's managed MCP allowlist and profiles, units and toggles may name only registry servers. warn: render the registry, block nothing else, report drift. |
| `mcp.servers` | array of object | yes |  |  |  |  |
| `mcp.servers[]` | object |  |  |  |  | One approved MCP server: exactly one transport (url, package, or command with a binary package), pinned. |
| `mcp.servers[].allowToolFindings` | array of object |  |  |  |  | Scanner findings in locked tool descriptions a human has reviewed, each by tool, rule and tool digest (from the lock), with a reason. A changed tool needs a new entry. An entry that suppresses nothing warns. |
| `mcp.servers[].allowToolFindings[]` | object |  |  |  |  |  |
| `mcp.servers[].allowToolFindings[].digest` | string | yes |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | The tool's digest in mcp-tools.lock.json. |
| `mcp.servers[].allowToolFindings[].reason` | string | yes |  |  | minLength 1 | Why the finding is acceptable. |
| `mcp.servers[].allowToolFindings[].rule` | string | yes |  |  |  | A supply-chain scan rule id, or a tool rule: model-directive, conceal-from-user, cross-tool-instruction, tool-shadowing, file-contents-to-argument, mixed-script, control-characters. |
| `mcp.servers[].allowToolFindings[].tool` | string | yes |  |  | pattern ^([A-Za-z0-9_.-]&#123;1,128}\|@instructions)$ | The MCP tool name, or @instructions for the server's initialize instructions. |
| `mcp.servers[].auth` | object |  |  |  |  | How clients authorize to a remote server (ADR-0029). |
| `mcp.servers[].auth.clientID` | string |  |  |  |  | Pre-registered OAuth client id (oauth, enterprise). |
| `mcp.servers[].auth.clientIDMetadataURL` | string |  |  |  | format uri; pattern ^https:// | https URL of an org-hosted Client ID Metadata Document (oauth); the URL is the client id. |
| `mcp.servers[].auth.issuer` | string |  |  |  | format uri; pattern ^https:// | Authorization server issuer (oauth, enterprise). |
| `mcp.servers[].auth.mode` | string |  |  | none, oauth, enterprise, halos |  | none (default) \| oauth (the server's authorization server) \| enterprise (Enterprise-Managed Authorization: an ID-JAG from identity.issuer) \| halos (halo-server mints audience-bound tokens). |
| `mcp.servers[].auth.scopes` | array of string |  |  |  |  | Scopes to request (oauth, enterprise). |
| `mcp.servers[].auth.scopes[]` | string |  |  |  | pattern ^\S+$ |  |
| `mcp.servers[].command` | array of string |  |  |  |  | stdio command line; only with a binary package (the executable first). |
| `mcp.servers[].command[]` | string |  |  |  |  |  |
| `mcp.servers[].headers` | object |  |  |  |  | HTTP headers; secrets as $&#123;VAR} references resolved on the client. |
| `mcp.servers[].headers.*` | string |  |  |  |  |  |
| `mcp.servers[].id` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9-]&#123;0,62}$ | Server name rendered into every harness (no '_' or '.': harnesses join it into tool names). |
| `mcp.servers[].package` | object |  |  |  |  | Pins a stdio server's code. |
| `mcp.servers[].package.args` | array of string |  |  |  |  | Appended to the derived command line. |
| `mcp.servers[].package.args[]` | string |  |  |  |  |  |
| `mcp.servers[].package.identifier` | string |  |  |  |  | Package name (npm, pypi) or image reference without tag or digest (oci). |
| `mcp.servers[].package.sha256` | string |  |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | Image digest (oci) or executable digest (binary); required for both. |
| `mcp.servers[].package.type` | string | yes |  | npm, pypi, oci, binary |  |  |
| `mcp.servers[].package.version` | string |  |  |  |  | Exact version (npm, pypi): no range, tag or latest. |
| `mcp.servers[].pinEnv` | array of string |  |  |  |  | Environment variable names a stdio server gets while `halo mcp tools lock\|verify` lists it, besides a minimal base (PATH, HOME, temp dir, locale). Values come from the operator's environment; nothing else is passed. |
| `mcp.servers[].pinEnv[]` | string |  |  |  | pattern ^[A-Za-z_][A-Za-z0-9_]*$ |  |
| `mcp.servers[].pinTools` | boolean |  |  |  |  | Pin the server's tool definitions (name, description, schemas, annotations) in mcp-tools.lock.json (ADR-0044). Validation fails when the lock has no entry for the server; `halo mcp tools lock --apply` writes it and `halo mcp tools verify --apply` detects a changed definition. |
| `mcp.servers[].registryName` | string |  |  |  |  | Official MCP Registry server.json name it was imported from. |
| `mcp.servers[].rings` | array of string |  |  |  |  | Rings whose members get it. |
| `mcp.servers[].rings[]` | string |  |  |  |  |  |
| `mcp.servers[].tools` | object |  |  |  |  | Narrows the server's tools (ADR-0029). deny wins over allow; empty allow = every tool. |
| `mcp.servers[].tools.allow` | array of string |  |  |  |  | Only these tools (where the harness supports an allowlist; else a manifest warning). |
| `mcp.servers[].tools.allow[]` | string |  |  |  | pattern ^[A-Za-z0-9_.-]&#123;1,128}$ |  |
| `mcp.servers[].tools.deny` | array of string |  |  |  |  | Never these tools. |
| `mcp.servers[].tools.deny[]` | string |  |  |  | pattern ^[A-Za-z0-9_.-]&#123;1,128}$ |  |
| `mcp.servers[].units` | array of string |  |  |  |  | Units (and units below them) whose members get it. Rings and units both empty = approved only (a toggle may deliver it). |
| `mcp.servers[].units[]` | string |  |  |  |  |  |
| `mcp.servers[].url` | string |  |  |  | format uri; pattern ^https:// | Remote (streamable HTTP) server URL; also the audience of Halos-minted tokens. |
| `mcp.servers[].version` | string |  |  |  |  | server.json version it was imported at. |
| `models` | object |  |  |  |  | Simple mode: model alias -> provider model id, or a list of ids in failover order. An id may be prefixed &lt;provider>/ (required with provider multi). The default alias is required. |
| `models.*` |  |  |  |  |  |  |
| `org` | string | yes |  |  | minLength 1 | Organisation name. |
| `provider` |  |  |  |  |  | Simple mode: where models run. A name, or a mapping with its settings. |
| `rollout` |  |  |  | fast, standard, careful |  | Simple mode: rollout preset (rings and step template; default standard). |
| `safety` |  |  |  | strict, standard, relaxed |  | Simple mode: safety preset (default standard). No preset bypasses permissions. |
| `selfService` | object |  |  |  |  | The developer portal (kiosk). |
| `selfService.catalog` | array of object |  |  |  |  | MCP servers developers may request that aren't in their profile yet. |
| `selfService.catalog[]` | object |  |  |  |  |  |
| `selfService.catalog[].command` | array of string |  |  |  |  |  |
| `selfService.catalog[].command[]` | string |  |  |  |  |  |
| `selfService.catalog[].headers` | object |  |  |  |  |  |
| `selfService.catalog[].headers.*` | string |  |  |  |  |  |
| `selfService.catalog[].name` | string | yes |  |  |  |  |
| `selfService.catalog[].url` | string |  |  |  | format uri |  |
| `selfService.enabled` | boolean |  |  |  |  | Turn the portal's self-service features on. |
| `selfService.enrollmentTTLSeconds` | integer |  |  |  | minimum 1 | Lifetime of one-time laptop bootstrap tokens (default 900). |
| `selfService.launchers` | array |  |  |  |  | Launchers offered to developers. |
| `selfService.launchers[]` |  |  |  | devcontainer, codespaces, coder, laptop |  |  |
| `selfService.requestable` | array |  |  |  |  | Kinds of access developers may request (approval opens a policy PR). |
| `selfService.requestable[]` |  |  |  | mcp-server, model, ring-opt-in, harness |  |  |
| `supplyChain` | object |  |  |  |  | Agent supply chain (ADR-0028): the skills, plugins, hooks, slash commands and agent definitions releases deliver, each pinned by content digest, statically scanned at `halo validate` and `halo release build`, optionally signature-checked, and listed in the release AI-BOM. |
| `supplyChain.allowFindings` | array of object |  |  |  |  | Scan findings suppressed by content digest; changed content is scanned afresh. An entry that suppresses nothing warns. |
| `supplyChain.allowFindings[]` | object |  |  |  |  | A justified scan-finding suppression. |
| `supplyChain.allowFindings[].digest` | string | yes |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | The artifact digest (any of its files) or one file's sha256 (that file only). |
| `supplyChain.allowFindings[].path` | string |  |  |  | pattern ^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$ | File inside the artifact (default any). |
| `supplyChain.allowFindings[].reason` | string | yes |  |  | minLength 1 | Why the finding is acceptable. |
| `supplyChain.allowFindings[].rule` |  | yes |  | hidden-unicode, html-comment-instruction, permission-bypass, remote-exec, credential-path, exfil-url, base64-blob, executable-binary |  | Scan rule id. |
| `supplyChain.artifacts` | array of object |  |  |  |  | Extension artifacts, referenced by name from a profile's extensions.artifacts. |
| `supplyChain.artifacts[]` | object |  |  |  |  | One extension artifact. Set exactly one source: path, git or oci. |
| `supplyChain.artifacts[].digest` | string |  |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | Artifact digest (`halo artifact digest &lt;path>`): sha256 of the sorted `sha256sum` listing of its files. Required for git and oci; checked for path when set. |
| `supplyChain.artifacts[].git` | object |  |  |  |  | A git repository pinned to a full commit id (branches and tags are refused). |
| `supplyChain.artifacts[].git.commit` | string | yes |  |  | pattern ^([0-9a-f]&#123;40}\|[0-9a-f]&#123;64})$ | Full commit id. |
| `supplyChain.artifacts[].git.path` | string |  |  |  | pattern ^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$ | Path within the repository (default its root). |
| `supplyChain.artifacts[].git.url` | string | yes |  |  | pattern ^(https\|ssh\|file):// | https://, ssh:// or file:// URL. |
| `supplyChain.artifacts[].kind` |  | yes |  | skill, plugin, hook, command, agent |  | skill: a directory holding SKILL.md; plugin: a plugin directory; hook: scripts a hooks.items command runs; command: one Markdown slash command; agent: one Markdown subagent definition. |
| `supplyChain.artifacts[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Name profiles reference. |
| `supplyChain.artifacts[].oci` | string |  |  |  | pattern @sha256:[0-9a-f]&#123;64}$ | Digest-pinned OCI reference host/repo@sha256:&lt;hex>; each layer is one file named by its org.opencontainers.image.title annotation (`oras push`). |
| `supplyChain.artifacts[].path` | string |  |  |  | pattern ^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$ | File or directory in the policy repo, relative to its root. |
| `supplyChain.artifacts[].signature` | object |  |  |  |  | Signature over the artifact digest. |
| `supplyChain.artifacts[].signature.file` | string | yes |  |  | pattern ^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$ | Signature file in the policy repo: base64 ed25519 (`halo artifact sign`) or cosign sign-blob output. |
| `supplyChain.artifacts[].signature.identity` | string | yes |  |  |  | A supplyChain.trustedIdentities name. |
| `supplyChain.requireSignatures` | boolean |  |  |  |  | Refuse a git or oci artifact unless it is signed by a trusted identity. |
| `supplyChain.scan` |  |  |  | off, warn, enforce |  | Static scan mode: warn (default) reports findings as warnings, enforce makes them errors (as does `--strict`), off skips the scan. |
| `supplyChain.trustedIdentities` | array of object |  |  |  |  | Keys artifact signatures may be made with. |
| `supplyChain.trustedIdentities[]` | object |  |  |  |  | A signing identity. Set exactly one of publicKey and cosignKey. |
| `supplyChain.trustedIdentities[].cosignKey` | string |  |  |  | minLength 1 | cosign public key reference: a file in the policy repo, an absolute path, or a KMS URI. |
| `supplyChain.trustedIdentities[].name` | string | yes |  |  | pattern ^[a-z0-9][a-z0-9._-]&#123;0,62}$ | Name signatures reference. |
| `supplyChain.trustedIdentities[].publicKey` | string |  |  |  | pattern ^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$ | ed25519 public key PEM in the policy repo (`halo keys generate`). |
| `team` | array of string |  |  |  |  | Simple mode: ring0 members, IdP groups or user ids (containing @). Default: identity.adminGroups, else &lt;org>-ai-platform. |
| `team[]` | string |  |  |  | minLength 1 |  |
| `telemetry` | string |  |  |  | format uri | Simple mode: OTLP/HTTP endpoint. Telemetry is always on. |
| `tools` | object |  |  |  |  | Simple mode: harnesses to enable, each pinned to an exact CLI version: a bare version, or &#123;version, model} where model is a models alias the tool starts on instead of default. |
| `tools.*` |  |  |  |  |  |  |
| `vendorAdmin` | object |  |  |  |  | Vendor admin sync (ADR-0025): drive the vendors' cloud admin consoles from one ring's profile with `halo admin plan\|apply\|export`. A vendor is managed when its key is present. Credentials never live here. |
| `vendorAdmin.claude` | object |  |  |  |  |  |
| `vendorAdmin.claude.location` | string |  |  |  | pattern ^([a-z]+-[a-z]+[0-9]+\|global)$ | Location of the Gemini settings resources (gemini only; default global). |
| `vendorAdmin.claude.org` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}$ | Tenant: the GitHub organization login (copilot, required), or the Claude organization / ChatGPT workspace / Cursor team id recorded in exports. |
| `vendorAdmin.claude.project` | string |  |  |  | pattern ^[a-z][a-z0-9-]&#123;4,28}[a-z0-9]$ | Google Cloud project holding the Gemini Code Assist settings (gemini only, required). |
| `vendorAdmin.claude.releaseChannel` |  |  |  | stable, experimental |  | Gemini Code Assist release channel (gemini only); unset leaves it unmanaged. |
| `vendorAdmin.codex` | object |  |  |  |  |  |
| `vendorAdmin.codex.location` | string |  |  |  | pattern ^([a-z]+-[a-z]+[0-9]+\|global)$ | Location of the Gemini settings resources (gemini only; default global). |
| `vendorAdmin.codex.org` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}$ | Tenant: the GitHub organization login (copilot, required), or the Claude organization / ChatGPT workspace / Cursor team id recorded in exports. |
| `vendorAdmin.codex.project` | string |  |  |  | pattern ^[a-z][a-z0-9-]&#123;4,28}[a-z0-9]$ | Google Cloud project holding the Gemini Code Assist settings (gemini only, required). |
| `vendorAdmin.codex.releaseChannel` |  |  |  | stable, experimental |  | Gemini Code Assist release channel (gemini only); unset leaves it unmanaged. |
| `vendorAdmin.copilot` | object |  |  |  |  |  |
| `vendorAdmin.copilot.location` | string |  |  |  | pattern ^([a-z]+-[a-z]+[0-9]+\|global)$ | Location of the Gemini settings resources (gemini only; default global). |
| `vendorAdmin.copilot.org` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}$ | Tenant: the GitHub organization login (copilot, required), or the Claude organization / ChatGPT workspace / Cursor team id recorded in exports. |
| `vendorAdmin.copilot.project` | string |  |  |  | pattern ^[a-z][a-z0-9-]&#123;4,28}[a-z0-9]$ | Google Cloud project holding the Gemini Code Assist settings (gemini only, required). |
| `vendorAdmin.copilot.releaseChannel` |  |  |  | stable, experimental |  | Gemini Code Assist release channel (gemini only); unset leaves it unmanaged. |
| `vendorAdmin.cursor` | object |  |  |  |  |  |
| `vendorAdmin.cursor.location` | string |  |  |  | pattern ^([a-z]+-[a-z]+[0-9]+\|global)$ | Location of the Gemini settings resources (gemini only; default global). |
| `vendorAdmin.cursor.org` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}$ | Tenant: the GitHub organization login (copilot, required), or the Claude organization / ChatGPT workspace / Cursor team id recorded in exports. |
| `vendorAdmin.cursor.project` | string |  |  |  | pattern ^[a-z][a-z0-9-]&#123;4,28}[a-z0-9]$ | Google Cloud project holding the Gemini Code Assist settings (gemini only, required). |
| `vendorAdmin.cursor.releaseChannel` |  |  |  | stable, experimental |  | Gemini Code Assist release channel (gemini only); unset leaves it unmanaged. |
| `vendorAdmin.gemini` | object |  |  |  |  |  |
| `vendorAdmin.gemini.location` | string |  |  |  | pattern ^([a-z]+-[a-z]+[0-9]+\|global)$ | Location of the Gemini settings resources (gemini only; default global). |
| `vendorAdmin.gemini.org` | string |  |  |  | pattern ^[A-Za-z0-9][A-Za-z0-9-]&#123;0,38}$ | Tenant: the GitHub organization login (copilot, required), or the Claude organization / ChatGPT workspace / Cursor team id recorded in exports. |
| `vendorAdmin.gemini.project` | string |  |  |  | pattern ^[a-z][a-z0-9-]&#123;4,28}[a-z0-9]$ | Google Cloud project holding the Gemini Code Assist settings (gemini only, required). |
| `vendorAdmin.gemini.releaseChannel` |  |  |  | stable, experimental |  | Gemini Code Assist release channel (gemini only); unset leaves it unmanaged. |
| `vendorAdmin.ring` | string |  |  |  |  | Ring whose profile the consoles get; console settings are org-wide (default: the last ring, GA). |
| `workloads` | object |  |  |  |  | Workload identity federation for headless CI / cloud agents (ADR-0023): halo-server exchanges a token from a trusted OIDC issuer for a short-lived gateway credential when a rule matches its claims. |
| `workloads.audience` | string | yes |  |  | minLength 1 | aud the CI token must carry (e.g. halos); an issuer may override it. |
| `workloads.experiments` | boolean |  |  |  |  | Enroll workloads in experiments and shadows like humans (default false: control routing). |
| `workloads.issuers` | array of object | yes |  |  | minItems 1 | Trusted OIDC issuers, e.g. GitHub Actions https://token.actions.githubusercontent.com, GitLab https://gitlab.com, Buildkite https://agent.buildkite.com, CircleCI https://oidc.circleci.com/org/&lt;org-id>, Google https://accounts.google.com. |
| `workloads.issuers[]` | object |  |  |  |  |  |
| `workloads.issuers[].audience` | string |  |  |  | minLength 1 | Overrides workloads.audience for this issuer (CircleCI's default aud is the organization id). |
| `workloads.issuers[].name` | string | yes |  |  | minLength 1 | Name rules refer to. |
| `workloads.issuers[].tenantClaim` | string |  |  |  | minLength 1 | The claim naming the tenant (org, group, account) a token was minted for; every rule of this issuer must match it exactly. Required for issuers Halos does not know; for GitHub, GitLab.com, Buildkite, CircleCI, Google and Entra ID it may only pick one of their tenant claims. |
| `workloads.issuers[].url` | string | yes |  |  | format uri | Exact iss claim; discovery is &lt;url>/.well-known/openid-configuration. https (http only for loopback). |
| `workloads.rules` | array of object | yes |  |  |  | Tried in order; the first rule of the token's issuer whose every match entry holds mints the credential. |
| `workloads.rules[]` | object |  |  |  |  |  |
| `workloads.rules[].groups` | array of string |  |  |  |  | Groups the workload gets (ring membership, budgets) like a human's IdP groups. |
| `workloads.rules[].groups[]` | string |  |  |  | minLength 1 |  |
| `workloads.rules[].issuer` | string | yes |  |  | minLength 1 | An issuers[].name. |
| `workloads.rules[].match` | object | yes |  |  |  | Claim name -> exact value or glob (* never crosses /). One of the issuer's tenant claims must be matched exactly, or as literal/* (GitHub: repository_owner_id, repository_owner, repository or repository_id; GitLab.com: namespace_id, namespace_path, project_id or project_path; Buildkite: organization_id or organization_slug; CircleCI: oidc.circleci.com/org-id; Google: email or sub; Entra ID: tid; other issuers: their tenantClaim). |
| `workloads.rules[].match.*` | string |  |  |  | minLength 1 |  |
| `workloads.rules[].maxTTLSeconds` | integer |  |  |  | minimum 1; maximum 3600 | Credential lifetime (default 900). |
| `workloads.rules[].name` | string | yes |  |  | minLength 1 |  |
| `workloads.rules[].subject` | string | yes |  |  | pattern ^workload:.+ | Workload subject id; &#123;claim} expands to that claim's value, e.g. workload:gh:&#123;repository}. |

## Constraints

- `provider`: exactly one of `name`
- `tools.*`: exactly one of `version`
