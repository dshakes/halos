---
title: "halo run"
description: "Run a coding agent headlessly with one option set and one event stream (ADR-0043)"
---

Run a coding agent headlessly with one option set and one event stream (ADR-0043)

Starts the agent's own binary, which still reads its managed configuration, and
translates its output into halo.run/v1 events. The prompt is the argument; - reads it from stdin.
Without --json, only the final result text is printed. --print-command shows the command line
and starts nothing. --file reads the same options from YAML; flags win. Arguments after -- are
refused: only mapped options reach the agent, and the agent starts without the environment
variables that switch on auto-approval (a warning names each one dropped).

Exit codes: 0 the agent reported success, 1 it did not (or could not start), 2 the request
could not be run as given (usage, an option the agent cannot honour under --strict, or an
argument that selects a bypass-permissions or full-access mode, which is never passed on).

## Usage

```console
halo run [flags] <prompt|->
```

## Flags

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| `--agent` |  | string |  | agent: claude, codex, gemini, grok, copilot, cursor, opencode |
| `--allow-tool` |  | stringArray | [] | tool rule to allow, in the agent's own syntax (repeatable) |
| `--append-system-prompt` |  | string |  | text added to the agent's instructions |
| `--cwd` |  | string |  | working directory |
| `--deny-tool` |  | stringArray | [] | tool rule to deny, in the agent's own syntax (repeatable) |
| `--effort` |  | string |  | reasoning effort |
| `--file` |  | string |  | read options from this YAML file (flags win) |
| `--json` |  | bool | false | write halo.run/v1 events, one JSON object per line, instead of the final text |
| `--list` |  | bool | false | list the agents, whether their binary is on PATH and which options each maps |
| `--max-budget-usd` |  | float64 | 0 | spend limit in USD |
| `--max-turns` |  | int | 0 | turn limit |
| `--model` |  | string |  | model name, passed through to the agent |
| `--permission` |  | string |  | plan (read only) \| ask (the agent's default; headless, what needs approval is denied) \| edit (workspace file edits without asking); default ask |
| `--print-command` |  | bool | false | print the command line, environment additions and warnings; start nothing |
| `--resume` |  | string |  | session id to continue |
| `--strict` |  | bool | false | refuse to start when the agent cannot honour an option |
| `--timeout` |  | duration | 0s | stop the agent and fail the run after this long, for example 10m (default: no limit) |

## Global flags

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| `--output` |  | string | text | output format: text\|json |

## Examples

```console
halo run --agent codex --model gpt-6.2-sol --permission edit "fix the failing test"
  halo run --agent claude --file run.yaml --json "fix the failing test"
  halo run --agent gemini --print-command "fix the failing test"
```

## Parent

[`halo`](/halos/reference/cli/)
