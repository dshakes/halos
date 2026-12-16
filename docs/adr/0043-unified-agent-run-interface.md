---
title: "ADR-0043: One run interface for every coding agent"
description: halo run launches any supported coding agent headlessly with one option set and one event stream, and the Grok Build adapter joins the config side, so a team writes settings once instead of once per vendor SDK.
status: accepted
date: 2026-12-15
---

# ADR-0043: One run interface for every coding agent

- Status: accepted
- Date: 2026-12-15

## Context and problem statement

A company that uses more than one coding agent maintains its settings once per vendor. Claude Code, Codex, Gemini CLI, Grok Build, Copilot CLI, Cursor and OpenCode each have their own flag names, config file, permission vocabulary and output stream. The vendor SDKs repeat the split: the Claude Agent SDK and the Codex SDK each take their own options object and each spawn their own CLI binary.

Halos already unifies the admin half. One policy profile renders into each CLI's managed configuration (`internal/harness`), and where the vendor SDK spawns the CLI, that managed configuration governs SDK runs too (documented for Claude Code and Copilot CLI; see `internal/harness/FACTS.md`).

Two things are missing:

1. Grok Build has no adapter.
2. There is no unified way to run an agent. Scripts, CI jobs and internal tools that call an agent non-interactively pick one vendor's flags and one vendor's stream format. `internal/eval/driver.go` has headless drivers for three CLIs, but only for evals and with no shared event stream.

## Decision drivers

- One set of options and one output schema, whichever agent runs.
- No new trust: `halo run` starts the vendor's own binary, which still reads its managed configuration. Halos does not proxy credentials or reimplement an agent loop.
- Invariant 1 holds on this path too: no mapping may produce a bypass-permissions or full-access flag.
- Invariant 2 holds: an option an agent cannot honour is reported, never silently dropped.
- Facts about each CLI come from primary sources and are recorded with their verification status.

## Decision

### Config side

Add `internal/harness/grok`, an adapter for xAI Grok Build (binary `grok`). It renders the profile into Grok Build's admin files (`requirements.toml` for pinned keys, `managed_config.toml` for defaults) and reports everything it cannot express as a warning.

### Run side

Add `internal/agentrun` and the command `halo run`.

```
halo run --agent codex --model gpt-6.2-sol --permission edit "fix the failing test"
halo run --agent claude --file run.yaml --json "fix the failing test"
halo run --agent gemini --print-command "fix the failing test"
```

**Options** (flags, or the same keys in a YAML file given with `--file`; flags win):

| Option | Meaning |
|---|---|
| `agent` | `claude`, `codex`, `gemini`, `grok`, `copilot`, `cursor`, `opencode` |
| `model` | Model name, passed through to the agent |
| `cwd` | Working directory |
| `permission` | `plan` (read only), `ask` (the agent's default; in headless mode an action that needs approval is denied, except where the agent's default allows it, see below), `edit` (file edits in the workspace without asking) |
| `allowTools`, `denyTools` | Tool rules in the agent's own syntax |
| `appendSystemPrompt` | Text added to the agent's instructions |
| `maxTurns`, `maxBudgetUSD` | Limits |
| `effort` | Reasoning effort |
| `resume` | Session id to continue |
| `timeout` | Overall time limit for the run (for example `10m`); no limit by default |

**No bypass, and no passthrough.** There is no option that maps to a bypass or full-access mode, and `halo run` accepts no passthrough arguments: anything after `--` is a usage error (exit 2). An earlier draft refused only passthrough arguments that selected a bypass mode. That cannot be sound: each vendor has flags that carry whole configurations (`--settings`, `--mcp-config` and their equivalents), and a denylist cannot bound seven vendors' flags. `halo run` is the common denominator; a caller who needs a vendor-specific flag runs the vendor CLI. The same refusal applies in the YAML file (there is no `extra` key). The drivers' own command lines still pass a bypass guard as defence in depth.

**Environment.** The agent starts with the caller's environment minus the variables that by themselves switch on auto-approval (`COPILOT_ALLOW_ALL`, `COPILOT_ASSISTED_APPROVAL`, `OPENCODE_PERMISSION`; the list and its sources are in `internal/harness/FACTS.md`). One `warning` event names each variable dropped, never its value. Config-location variables (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GROK_HOME` and the like) are passed through: they are legitimate, and the vendor CLI run directly honours them too.

**Allow rules.** An `allowTools` rule that grants an agent's shell tool with no restriction (the tool name alone, or an empty, `*` or `:*` specifier) or a bare `*` is refused with exit 2, because it auto-approves every command. Scoped rules such as `Bash(npm test:*)` and all deny rules are accepted.

**Unsupported options.** Each driver declares which options it maps. An option the chosen agent cannot honour produces a `warning` event and a line on stderr; with `--strict` the run is refused before the agent starts. One exception: `permission: plan` that the agent cannot express (Grok Build documents no headless read-only mode) is refused outright, with or without `--strict`, because falling back to the agent's default would grant more than read only. An unmapped `edit` only falls back to less access, so it stays a warning.

**Mode caveats.** `ask` is whatever the agent does by default: OpenCode's default agent allows tools, so `ask` there may still edit. Claude Code's `acceptEdits` (the `edit` mapping) also auto-approves a small set of filesystem commands (`mkdir`, `touch`, `rm`, `rmdir`, `mv`, `cp`, `sed`) inside the working directory, as the vendor defines that mode. Pair `edit` with a deny rule where that matters.

**Events.** With `--json`, stdout is one JSON object per line, schema `halo.run/v1`:

| `type` | Fields |
|---|---|
| `session.start` | `schema` (always `halo.run/v1`), `agent`, `session`, `model`, `cwd` |
| `message` | `role`, `text` |
| `tool.call` | `id`, `name`, `input` |
| `tool.result` | `id`, `ok`, `output` |
| `warning` | `message` |
| `error` | `message` |
| `result` | `ok`, `text`, `session`, `turns`, `durationMs`, `usage` (`inputTokens`, `outputTokens`, `cachedTokens`), `costUSD` |

`result` is always the last event and is emitted exactly once, including when the agent crashes or prints nothing parseable. Without `--json`, `halo run` prints the final text, with control characters in it (and in warning and error lines) replaced by a visible escape so agent output cannot drive the terminal. The exit code is 0 when `result.ok` is true, 1 otherwise, 2 for a usage error. When `timeout` expires the agent is killed and the result is `ok: false` after an `error` event saying the run timed out after the duration, which a user cancel does not say. A single stdout line over 8 MiB is dropped whole with a `warning` event, never parsed in part.

**Drivers** build the vendor command line and translate the vendor stream. `--print-command` prints the exact argv and environment additions and runs nothing, so the mapping can be reviewed and tested without spending credentials.

**Evals.** `internal/eval` keeps its own command lines (trial sandboxes need different flags) but reads usage through the `agentrun` parsers, so there is one parser per vendor stream.

## Consequences

- A script written against `halo run --json` works with any supported agent, and switching agent is one flag.
- The stream is a common denominator. Vendor-specific events (plans, subagent updates, partial deltas) are not in `halo.run/v1`.
- Headless runs cannot answer a permission prompt, so `ask` behaves as "deny what needs approval". Interactive approval needs a protocol with a permission request, which is the Agent Client Protocol (ACP); see below.
- Vendor CLIs change their flags and streams. Each driver's facts carry a version and a status in `FACTS.md`, and a driver whose stream could not be confirmed on a primary source is marked UNVERIFIED there and in `halo run --list`.
- Cost is reported only where the vendor reports it. Where it does not, `costUSD` is absent, not zero.

## Considered options

1. **Speak ACP to every agent.** ACP is the one protocol that carries every event including permission requests, and Gemini CLI, Copilot CLI, Grok Build, Cursor and OpenCode serve it natively. Claude Code and Codex need a separate adapter process installed from npm, the protocol's v2 is in preview and changes the turn lifecycle, and a client must answer permission and file-system requests. Rejected for the first version: more moving parts than a one-shot run needs. `halo.run/v1` event names follow ACP's so an ACP backend can be added behind the same interface, and that backend is where a policy-decided answer to a permission request would live.
2. **Wrap each vendor SDK.** Rejected: the SDKs are TypeScript and Python, several spawn the CLI anyway, and Gemini's is unpublished.
3. **Generate vendor flags only (a translator, no runner).** Kept as `--print-command`, but on its own it leaves every caller to parse seven stream formats.
