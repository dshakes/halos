---
title: "halo mcp tools"
description: "Pin and verify what MCP servers tell the model: tool descriptions and schemas (ADR-0044)"
---

Pin and verify what MCP servers tell the model: tool descriptions and schemas (ADR-0044)

## Usage

```console
halo mcp tools
```

## Flags

None.

## Global flags

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| `--output` |  | string | text | output format: text\|json |

## Commands

| Command | Description |
|---|---|
| [`halo mcp tools lock`](/halos/reference/cli/mcp-tools-lock/) | Record the tool definitions of the servers with pinTools in mcp-tools.lock.json |
| [`halo mcp tools verify`](/halos/reference/cli/mcp-tools-verify/) | Re-list the servers' tools and compare them with the lock (exit 2 on any difference) |

## Parent

[`halo mcp`](/halos/reference/cli/mcp/)
