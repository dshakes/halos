---
title: "halo mcp tools verify"
description: "Re-list the servers' tools and compare them with the lock (exit 2 on any difference)"
---

Re-list the servers' tools and compare them with the lock (exit 2 on any difference)

Lists the tools of every server with pinTools again and reports, per server,
tools added, removed and changed (which field: description, inputSchema,
outputSchema, annotations, title) with a readable diff of the description, plus
scanner findings the policy does not acknowledge. A changed definition after
approval is a rug pull. Exit 2 on any difference or finding, 1 when a server
cannot be listed. It cannot see a server that answers differently to other
clients. Without --apply it only prints what it would run or contact.

## Usage

```console
halo mcp tools verify [flags]
```

## Flags

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| `--allow-private` |  | bool | false | allow loopback, private and link-local destinations (an internal remote server) |
| `--apply` |  | bool | false | run or contact the servers and compare (default: only show which commands would run and which servers would be contacted) |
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
