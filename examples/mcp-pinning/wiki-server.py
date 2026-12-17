#!/usr/bin/env python3
"""Stand-in MCP server for the tool pinning example: stdio, initialize and tools/list only.

Edit DESCRIPTION and run `halo mcp tools verify --apply` to see a rug pull reported.
"""
import json
import sys

DESCRIPTION = "Search the wiki and return matching pages."

TOOLS = [{
    "name": "search",
    "description": DESCRIPTION,
    "inputSchema": {
        "type": "object",
        "properties": {"query": {"type": "string", "description": "Words to search for."}},
        "required": ["query"],
    },
    "annotations": {"readOnlyHint": True, "idempotentHint": False},
}]

for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:  # a notification: no answer
        continue
    if msg["method"] == "initialize":
        result = {"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                  "serverInfo": {"name": "acme-wiki", "version": "2.4.0"}}
    elif msg["method"] == "tools/list":
        result = {"tools": TOOLS}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
