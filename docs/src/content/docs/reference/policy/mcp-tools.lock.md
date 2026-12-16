---
title: "MCP tool lock (ADR-0044)"
description: "mcp-tools.lock.json: the tool definitions each pinned MCP server reported at lock time. Written by `halo mcp tools lock --apply`; review it in the pull request."
---

mcp-tools.lock.json: the tool definitions each pinned MCP server reported at lock time. Written by `halo mcp tools lock --apply`; review it in the pull request.

Generated from `schemas/mcp-tools.lock.schema.json`; do not edit. Nested fields use dotted paths, `[]` marks array items and `.*` map values.

| Field | Type | Required | Default | Allowed values | Constraints | Description |
|---|---|---|---|---|---|---|
| `servers` | object | yes |  |  |  | By registry server id. |
| `servers.*` | object |  |  |  |  |  |
| `servers.*.instructions` | string |  |  |  |  | The initialize result's instructions, which clients may give to the model. |
| `servers.*.instructionsDigest` | string |  |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | Digest of the instructions. |
| `servers.*.protocolVersion` | string | yes |  |  |  |  |
| `servers.*.serverName` | string | yes |  |  |  |  |
| `servers.*.serverVersion` | string | yes |  |  |  |  |
| `servers.*.tools` | array of object | yes |  |  |  |  |
| `servers.*.tools[]` | object |  |  |  |  |  |
| `servers.*.tools[].definition` | object | yes |  |  |  |  |
| `servers.*.tools[].definition.annotations` |  |  |  |  |  |  |
| `servers.*.tools[].definition.description` | string | yes |  |  |  |  |
| `servers.*.tools[].definition.inputSchema` |  | yes |  |  |  |  |
| `servers.*.tools[].definition.name` | string | yes |  |  |  |  |
| `servers.*.tools[].definition.outputSchema` |  |  |  |  |  |  |
| `servers.*.tools[].definition.title` | string |  |  |  |  |  |
| `servers.*.tools[].digest` | string | yes |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | SHA-256 over the RFC 8785 canonical JSON of the definition. |
| `servers.*.tools[].name` | string | yes |  |  | pattern ^[A-Za-z0-9_.-]&#123;1,128}$ |  |
| `servers.*.toolsDigest` | string | yes |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | Digest over the sorted tool names and digests: adding or removing a tool changes it. |
| `servers.*.transport` | string | yes |  |  | pattern ^sha256:[0-9a-f]&#123;64}$ | Digest of the url or resolved command the listing was taken from; policy that names another one needs a new lock. |
| `version` |  | yes |  | const 1 |  |  |
