---
title: Run any coding agent with halo run
description: One command, one option set and one JSON event stream for Claude Code, Codex, Gemini CLI, Grok Build, Copilot CLI, Cursor CLI and OpenCode, with no bypass mode and no passthrough arguments.
---

Each coding agent has its own flags, permission words and output stream, so a script or CI job that calls one agent headlessly has to be rewritten for the next. `halo run` takes one set of options, starts the agent's own binary and prints one event stream (`halo.run/v1`), whichever of the seven agents runs. It is the run-side counterpart of the adapters: one policy renders each agent's settings, and one command runs them ([ADR-0043](/halos/adr/0043-unified-agent-run-interface/)).

:::caution[Verification status]
All seven agents have answered a real prompt through `halo run`, by hand, on one machine (2026-12-15 to 2026-12-21). No CI job repeats those runs, so no driver is marked `verified`. See [Verification status](#verification-status) before relying on a driver.
:::

## First run

Look at what a run would do before it spends anything. `--print-command` prints the exact command line and starts nothing:

```console
$ halo run --agent claude --permission edit --max-turns 5 --print-command "fix the failing test"
claude -p --output-format=stream-json --verbose --permission-mode=acceptEdits --max-turns=5
stdin: the prompt (20 bytes)
```

Then run it. Without `--json`, only the final text is printed; with it, stdout is one JSON event per line:

```sh
halo run --agent claude --permission edit --max-turns 5 --json "fix the failing test"
```

`halo run --list` shows the agents, whether each binary is on `PATH` and which options each maps. The prompt is the argument; `-` reads it from stdin.

## Options

Flags, or the same keys in a YAML file given with `--file` (flags win). The key names are `agent`, `prompt`, `model`, `cwd`, `permission`, `allowTools`, `denyTools`, `appendSystemPrompt`, `maxTurns`, `maxBudgetUSD`, `effort`, `resume`, `timeout` and `strict`.

| Flag | Meaning |
|---|---|
| `--agent` | `claude`, `codex`, `gemini`, `grok`, `copilot`, `cursor` or `opencode` |
| `--model` | Model name, passed through to the agent |
| `--cwd` | Working directory |
| `--permission` | `plan`, `ask` or `edit` (see [Permission modes](#permission-modes)); default `ask` |
| `--allow-tool`, `--deny-tool` | Tool rule in the agent's own syntax, repeatable |
| `--append-system-prompt` | Text added to the agent's instructions |
| `--max-turns`, `--max-budget-usd` | Turn and spend limits |
| `--effort` | Reasoning effort |
| `--resume` | Session id to continue |
| `--timeout` | Overall limit, for example `10m`; no limit by default |
| `--json` | Print events instead of the final text |
| `--strict` | Refuse to start when the agent cannot honour an option |
| `--print-command` | Print the command and start nothing |
| `--file` | Read the options from YAML |
| `--list` | List the agents and the options each maps |

Which options each agent honours (from `halo run --list` and the drivers):

| Option | claude | codex | gemini | grok | copilot | cursor | opencode |
|---|---|---|---|---|---|---|---|
| `model`, `cwd`, `resume` | yes | yes | yes | yes | yes | yes | yes |
| `permission` | plan, ask, edit | plan, ask, edit | plan, ask, edit | ask, edit | plan, ask, edit | plan, ask | plan, ask |
| `allowTools` | yes | no | yes | yes | yes | no | no |
| `denyTools` | yes | no | no | yes | yes | no | no |
| `appendSystemPrompt` | yes | yes | no | yes | no | no | no |
| `maxTurns` | yes | no | no | yes | no | no | no |
| `maxBudgetUSD` | yes | no | no | no | no | no | no |
| `effort` | yes | yes | no | yes | yes | no | no |

An option the agent cannot honour produces a `warning` event and a line on stderr, and the run goes ahead without it. With `--strict` the run is refused before the agent starts (exit 2). For example:

```console
$ halo run --agent cursor --permission edit --strict --print-command "x"
error: --strict: cursor cannot honour permission: edit: the only flag that applies changes headless is --force (alias --yolo), which force-allows commands
```

## Permission modes

Three modes, with the same meaning for every agent: `plan` is read only, `ask` is the agent's own default (headless, a call that needs approval is denied or not asked), and `edit` is file edits in the workspace without asking and nothing broader. Where an agent has no flag that expresses a mode without also granting more, the mode is unsupported and is never mapped to a yolo flag. These are the real `--print-command` results:

| Agent | `plan` | `ask` | `edit` |
|---|---|---|---|
| claude | `--permission-mode=plan` | no flag | `--permission-mode=acceptEdits` |
| codex | `--sandbox=read-only` | no flag | `--sandbox=workspace-write` |
| gemini | `--approval-mode=plan` plus `--policy` with a rule that denies `exit_plan_mode` | no flag | `--approval-mode=auto_edit` |
| grok | refused (exit 2) | no flag | `--permission-mode=acceptEdits` |
| copilot | `--mode=plan` | no flag | `--allow-tool=write` |
| cursor | `--mode=plan` | no flag | unsupported (warns, runs as `ask`) |
| opencode | `--agent=plan` | no flag | unsupported (warns, runs as `ask`) |

The cases that are refused or unsupported, and why:

- **Gemini CLI `plan` needs a policy file.** Run headless, Gemini CLI 0.74 calls `exit_plan_mode`, approves it itself and then writes files. `halo run` writes a one-rule policy file (denying `exit_plan_mode`) to a private temp directory for the run and passes it with `--policy`; `--print-command` shows its text. Claude Code and Gemini still write their own plan notes outside the workspace (`~/.claude/plans`, `~/.gemini/tmp`).
- **Grok Build `plan` is refused, with or without `--strict`.** Grok Build documents no headless read-only mode (`--permission-mode plan` is accepted for compatibility only). Falling back to the default would grant more than read only, so the run does not start. An unsupported `edit` only falls back to less access, so it stays a warning.
- **Cursor CLI and OpenCode `edit` are unsupported.** The only flag that applies changes headless is `--force` (alias `--yolo`) for Cursor and `--auto` for OpenCode. Both approve more than workspace edits, so neither is used.
- **`ask` is whatever the agent does by default.** OpenCode's default agent allows tools, so `ask` there may still edit. Codex's `ask` is its default read-only sandbox for `codex exec`.
- **Claude Code `edit` is wider than file edits.** `acceptEdits` also auto-approves a small set of filesystem commands (`mkdir`, `touch`, `rm`, `rmdir`, `mv`, `cp`, `sed`) inside the working directory, as the vendor defines that mode. Pair it with a deny rule where that matters, for example `--deny-tool 'Bash(rm *)'`.

## Event stream

With `--json`, stdout is one JSON object per line. The lines below are real output of `halo run --json` against the drivers' test fixtures (the fixtures stand in for the agent; see [Verification status](#verification-status)).

| `type` | Fields | Example |
|---|---|---|
| `session.start` | `schema` (always `halo.run/v1`), `agent`, `session`, `model`, `cwd` | `{"type":"session.start","schema":"halo.run/v1","agent":"claude","session":"s1","model":"claude-sonnet","cwd":"/work"}` |
| `message` | `role`, `text` | `{"type":"message","role":"assistant","text":"Reading."}` |
| `tool.call` | `id`, `name`, `input` | `{"type":"tool.call","id":"t1","name":"Read","input":{"file_path":"a.go"}}` |
| `tool.result` | `id`, `ok`, `output` | `{"type":"tool.result","id":"t1","ok":true,"output":"package a"}` |
| `warning` | `message` | `{"type":"warning","message":"codex: option maxTurns not applied: codex exec has no turn limit"}` |
| `error` | `message` | `{"type":"error","message":"Invalid API key"}` |
| `result` | `ok`, `text`, `session`, `turns`, `durationMs`, `usage` (`inputTokens`, `outputTokens`, `cachedTokens`), `costUSD` | `{"type":"result","session":"s1","text":"Done.","ok":true,"turns":3,"durationMs":9000,"usage":{"inputTokens":130,"outputTokens":5,"cachedTokens":100},"costUSD":0.42}` |

- `result` is always the last event and is emitted exactly once, including when the agent crashes or prints nothing parseable.
- `costUSD` and `turns` appear only where the vendor reports them. Codex reports neither, and Grok Build reports cost only when the server did. An absent field means unknown, not zero.
- The stream is a common denominator. Vendor-specific events (plans, subagent updates, partial deltas) are not in `halo.run/v1`.
- A single stdout line over 8 MiB is dropped whole with a `warning` event, never parsed in part.
- Without `--json`, the final text is printed with control characters (also in warning and error lines) replaced by a visible escape, so agent output cannot drive your terminal.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The agent reported success (`result.ok` is true) |
| 1 | It did not, or could not start |
| 2 | The request could not be run as given: a usage error, an option the agent cannot honour under `--strict`, a refused `plan`, a refused allow rule, or arguments after `--` |

## `--timeout`, `--strict`, `--file`, `--print-command`

- `--timeout 10m` kills the agent when it expires. The run ends with an `error` event that says it timed out after the duration, then a `result` with `ok: false`, and exit 1.
- `--strict` turns every "option not applied" warning into a refusal before anything starts.
- `--file run.yaml` reads the same options as YAML. A flag on the command line wins over the file. The file has no key for passthrough arguments.
- `--print-command` prints the command line and the stdin size, plus any warnings, and runs nothing. With `--json` it prints `{"agent":"claude","argv":[...],"stdin":"..."}`. Use it to review a mapping, or in a test, without spending credentials.

## What is deliberately absent

| Absent | Why |
|---|---|
| Passthrough arguments (anything after `--`) | Each vendor has flags that carry whole configurations (`--settings`, `--mcp-config` and their equivalents), and a denylist cannot bound seven vendors' flags. Exit 2. For a vendor-specific flag, run that vendor's CLI |
| A bypass or auto-approve-everything mode | Halos never emits `bypassPermissions` or `danger-full-access`, and no option maps to a yolo, always-approve or force flag. Every driver's command line also passes a bypass guard as defence in depth |
| Unscoped shell allow rules | An `--allow-tool` rule that grants an agent's shell tool without restriction (the tool name alone, or an empty, `*` or `:*` specifier) or a bare `*` approves every command. It is refused (exit 2); a scoped rule such as `Bash(npm test:*)` and every deny rule pass |
| Variables that switch on auto-approval | The agent starts with your environment minus `COPILOT_ALLOW_ALL`, `COPILOT_ASSISTED_APPROVAL` and `OPENCODE_PERMISSION`. A `warning` event names each variable dropped, never its value |
| Interactive approval | A headless run cannot answer a permission prompt, so `ask` means "deny what needs approval". Answering prompts needs a protocol with permission requests (the Agent Client Protocol), which `halo run` does not speak yet |

Config-location variables (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GROK_HOME` and similar) are passed through, because the vendor CLI honours them when you run it directly. A user-level config an attacker controls can still select a looser mode. Managed settings, not `halo run`, are the control for that.

Allow-rule refusal covers the shell tool names recorded in `internal/harness/FACTS.md` for Claude Code, Copilot CLI, Gemini CLI and Grok Build. `halo run` maps no allow rules for Codex, Cursor CLI or OpenCode.

## Relation to managed settings

`halo run` starts the vendor's own binary, so that binary still reads the admin configuration Halos renders (for example `/etc/claude-code/managed-settings.json` or `/etc/grok/requirements.toml`). A run through `halo run` is governed by the same release as an interactive session. Halos does not proxy credentials and does not reimplement an agent loop.

The same holds for vendor SDK runs where the vendor documents it. Anthropic's Agent SDK reference says endpoint-managed policy loads regardless of the SDK's `settingSources` option, and GitHub's Copilot CLI reference says managed settings apply across every session mode, including `-p`, `--acp` and `--server`. For Codex, Gemini CLI, Grok Build, Cursor CLI and OpenCode no vendor document says so: **UNVERIFIED**. Sources are in `internal/harness/FACTS.md`.

## Verification status

Status is as `internal/harness/FACTS.md` records it (facts read 2026-12-15). `docs` means confirmed on a primary vendor source opened that day. `UNVERIFIED` means not confirmed, so the driver reads stdout as plain final text and guesses no event schema. The status covers the flags and event schema. **No driver is marked `verified`:** all seven have answered real prompts, but by hand, on one machine, with a handful of prompts ([live runs](#live-runs)), and no CI job repeats it because that spends real credentials.

| Agent | Binary | Status | What that means |
|---|---|---|---|
| Claude Code | `claude` | `docs` | Flags and stream read from the vendor docs and `claude --help` 2.1.348. The stream parser is the one the eval driver used in `make uat-clis` at Claude Code 2.1.280 |
| Codex | `codex` | `docs` | Flags read from the docs and `codex exec --help` 0.142.5. The stream parser is shared with the eval driver (real 0.99.0 streams are the fixtures); no cost and no turn count in the stream |
| Gemini CLI | `gemini` | `docs` | Flags read from the docs and `gemini --help` 0.26.0 (older than the docs describe). The fixture is built from the vendor's type definitions, not captured from a run |
| Grok Build | `grok` | `docs` | Flags and stream read from the vendor's user guide. The fixture holds the guide's example lines |
| Copilot CLI | `copilot` | `UNVERIFIED` | Flags are in the docs, but no event schema is documented for the CLI. Stdout is the final text: `session.start`, one `message`, `result` |
| Cursor CLI | `cursor-agent` | `UNVERIFIED` | Read from archived pages of a CLI that may have changed. Stdout is the final text |
| OpenCode | `opencode` | `UNVERIFIED` | Only the 2.x docs were read, and `--format json` is not confirmed. Stdout is the final text |

### Live runs

One text-only prompt was sent through `halo run --json` in `plan` mode on one machine, on 2026-12-15 and again on 2026-12-18 after upgrading the CLIs. On 2026-12-18 two more prompts went to Claude Code, Codex and Gemini in `plan` mode: read a file (all three read it with one tool call and answered from it) and create a file (Claude Code and Codex refused; Gemini created it, which led to the policy file above, and refused once it was in place). The statuses above stay `docs`: one machine, a handful of prompts.

| Agent | Version | Outcome |
|---|---|---|
| Claude Code | 2.1.348 | Worked: `session.start`, `message`, `result` with usage and cost; exit 0 |
| Codex | 0.179.0 | Worked: `message` and `result` with usage; exit 0 (5 s). With 0.142.5 the same model was refused as unsupported, so keep Codex current |
| Gemini CLI | 0.74.1 | Worked with a Gemini API key in a trusted folder: `session.start`, `message`, `result` with usage; exit 0 (3 s). In an untrusted folder it exits 55 before any model call, and a personal Google login is refused (Google no longer supports Gemini Code Assist for individuals in this client): use an API key or a Google Cloud project (Vertex AI) |
| Gemini CLI | 0.26.0 | Not run: refuses `--approval-mode=plan` unless `experimental.plan` is set |
| Copilot CLI | 1.0.129 | Worked (2026-12-20, `plan`): read `note.txt` and answered from it; asked to create a file, it refused and the workspace was unchanged. Plain stream: `session.start`, `message`, `result`, no tool events |
| OpenCode | 1.19.6 | Worked (2026-12-20, `plan`): same two prompts, same outcome as Copilot CLI |
| Cursor CLI | 2026.04.17 | Worked (2026-12-21, `plan`) once the folder was trusted: read `note.txt` and answered from it; asked to create a file, it created none (empty reply). Plain stream |
| Grok Build | 1.0.112 | Worked (2026-12-21, `ask`; `halo run` refuses `plan` for Grok): `read_file` tool call paired with its result, correct answer, $0.02. The binary was installed from xAI's download after checking it against the SHA-256 the v0.8.0 release build recorded |

What this showed:

- Codex refuses to run outside a git repository ("Not inside a trusted directory"). `halo run` does not add `--skip-git-repo-check`; run it in a repository.
- `plan` on Gemini CLI needs a version where plan mode is on. An older one exits before any model call, so the run fails closed.
- Cursor CLI runs headless only in a trusted folder ("Workspace Trust Required", exit 1). Its only switches are `--trust` and the `--yolo`/`-f` bypass, and it has no environment variable for trust, so `halo run` adds none: run `agent` once in the folder and accept the prompt.
- Gemini CLI 0.74 runs headless only in a trusted folder (exit 55 otherwise). `halo run` does not trust folders for you: trust the folder once in interactive `gemini`, or set `GEMINI_CLI_TRUST_WORKSPACE=true` for the run.
- When an agent exits non-zero, the `error` event carries the exit status only. The agent's own explanation is on stderr, which `halo run` passes through and keeps out of the event stream; keep stderr when you run with `--json`.
- A headless run loads the user's whole agent setup. The Claude Code run reported 48,507 input tokens and $0.78 for a four-token answer on a machine with many plugins and MCP servers.

Run `halo run --list` to see the same statuses for your build. The adapter side (what each agent's managed configuration contains) is a separate matter, covered in the [harness matrix](/halos/reference/harness-matrix/).
