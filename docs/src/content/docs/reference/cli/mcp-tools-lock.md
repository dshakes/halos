---
title: "halo mcp tools lock"
description: "Record the tool definitions of the servers with pinTools in mcp-tools.lock.json"
---

Record the tool definitions of the servers with pinTools in mcp-tools.lock.json

Starts each stdio server (its policy command, without a shell) or contacts each
remote server (https, the policy headers, the SSRF-safe client), calls initialize
and tools/list, scans every description, the server's instructions and every string and
property name in the schemas and, when the
scanner has no unacknowledged finding, writes mcp-tools.lock.json: per server its
name, version and protocol version, and per tool a SHA-256 over the RFC 8785
canonical {name, title, description, inputSchema, outputSchema, annotations},
stored with the readable definition. Review the lock in the pull request like any
policy change.

Without --apply it only prints what it would run or contact. A finding blocks the
lock; acknowledge it in halos.yaml (mcp.servers[].allowToolFindings: tool, rule,
digest, reason) after a human has read it. Nothing is written when any server fails.

## Usage

```console
halo mcp tools lock [flags]
```

## Flags

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| `--allow-private` |  | bool | false | allow loopback, private and link-local destinations (an internal remote server) |
| `--apply` |  | bool | false | run or contact the servers and write the lock (default: only show which commands would run and which servers would be contacted) |
| `--dry-run` |  | bool | false | show what would change without writing (the default without --apply) |
| `--policy-dir` |  | string |  | policy repo directory (default ".") |
| `--server` |  | string |  | only this registry server id (default: every server with pinTools) |
| `--timeout` |  | duration | 30s | time limit per server |

## Global flags

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| `--output` |  | string | text | output format: text\|json |

## Parent

[`halo mcp tools`](/halos/reference/cli/mcp-tools/)
