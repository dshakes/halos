# codex-heavy

Codex as the primary harness, talking the `openai-responses` wire through `halo-proxy` to OpenAI, with Azure OpenAI as failover.

## Who this is for

Teams standardising on Codex CLI that want the provider keys held by the proxy, a failover to an Azure deployment, and the same rings and toggles Claude Code users get.

## Tree

```
codex-heavy/
  halos.yaml                        OIDC identity
  gateway.yaml                      `openai` + `azure-openai` upstreams (env-var credentials), codex-default / codex-mini
  profiles/base.yaml                model allowlist, no-bypass, managed MCP, telemetry, egress
  profiles/engineering.yaml         extends base, pins codex 0.99.0 and grok-build 1.0.112 (same Responses alias)
  rings/ring0-platform.yaml, ring1-early.yaml (15%, opt-in), ring2-ga.yaml
  toggles/docs-mcp-early.yaml       extra MCP server for half of the early ring
```

Grok Build uses the same `openai-responses` wire, so it goes through the same gateway, upstreams and failover as Codex. `halo release build` warns for what it cannot hold (egress allowlist, telemetry attributes); the warnings are in the manifest. xAI publishes no checksums for Grok Build, so `halo release build` downloads the pinned version's binaries (about 1 GB over six platforms) and records their SHA-256; `halod` installs those bytes or nothing. Build with `--no-artifacts` to skip the download.

## Adopt it

```bash
cp -r examples/codex-heavy my-policy
halo validate --policy-dir my-policy      # OK: policy valid (0 warnings)
halo gateway routes --policy-dir my-policy --user you@example.com
```

Set `OPENAI_API_KEY` and `AZURE_OPENAI_API_KEY` in the `halo-proxy` environment; policy only names the variables. For Azure, `model` is your deployment name. Replace `example-resource` and the `codex.example` hosts.
