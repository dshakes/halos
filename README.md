<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <img src="assets/hero-light.svg" alt="Halos: policy to signed release to rollout rings to every environment, with an evidence loop back" width="880">
</picture>

<h3 align="center">Roll out AI coding agents like you roll out code.</h3>

<p align="center">
  <a href="https://github.com/dshakes/halos/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/dshakes/halos/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/dshakes/halos/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/dshakes/halos?display_name=tag&color=c93a12"></a>
  <a href="https://pkg.go.dev/github.com/dshakes/halos"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/dshakes/halos.svg"></a>
  <a href="LICENSE"><img alt="Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <a href="https://dshakes.github.io/halos/"><img alt="Docs" src="https://img.shields.io/badge/docs-dshakes.github.io%2Fhalos-c93a12.svg"></a>
</p>

A new model or CLI version can break every engineer's workflow on the same morning. **Halos gives it to 5% of them first, measures it against the old one, and stops it if it's worse.** One policy repo covers Claude Code, Codex, Gemini CLI, Copilot CLI and three more. Self-hosted, Apache-2.0.

<img src="assets/rollout.gif" alt="halo rollout plan prints a six-step dark-launch, canary and holdout plan; halo rollout simulate shows a regression caught and rolled back at the 1% step" width="880">

## Try it

```sh
brew trust dshakes/tap && brew install dshakes/tap/halo
halo quickstart          # the whole stack on Docker, with mock models: no API keys, 1 to 3 minutes
```

[Linux, Windows, npm and packages](https://dshakes.github.io/halos/getting-started/install/) · [Set up your machine or company](https://dshakes.github.io/halos/getting-started/start-here/)

## What you get

**Canary any change.** Move a model, CLI version or setting to 5%, then 25%, then everyone. The same person always gets the same variant, so an agent never switches models mid-task. [Rollouts](https://dshakes.github.io/halos/concepts/rollouts/)

**Know if it's better.** Replay your own tasks before launch, shadow real sessions, then compare error rate, latency and cost between the two groups. [Evals](https://dshakes.github.io/halos/concepts/evals/) · [Experiments](https://dshakes.github.io/halos/concepts/experiments/)

**Undo it fast.** A regression measured at the gateway trips a signed kill switch served by `halo-server`, and gateways pick it up in about 10 seconds. Anything else opens a rollback PR. Moving forward always takes a human merge. [Kill switch](https://dshakes.github.io/halos/concepts/experiments/#kill-switch)

## How it works

```yaml
# halos.yaml: the whole policy
org: acme
tools: {claude-code: 2.1.280, codex: {version: 0.99.0, model: codex}}
provider: anthropic
models: {default: claude-sonnet-5-5, strong: claude-opus-5-5, codex: openai/gpt-5-codex}
gateway: https://ai.acme.example
safety: standard      # never bypasses permissions
rollout: standard     # rings, canary steps, bake times, gates
```

You change this file in a pull request. CI validates it and runs evals. Merging publishes a signed release, `halod` applies it on each machine, and the gateway routes the models. Developers keep using their usual CLI.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works-dark.svg">
  <img src="assets/how-it-works-light.svg" alt="Platform team: policy repo, pull request, CI checks, human merge, signed release. Fleet: rings point at releases; halod applies them on every machine and the gateway routes models; developers keep running their CLI as usual." width="880">
</picture>

## Why not the vendor's admin console?

If you use one agent and per-group settings are enough, use the console. Halos is for when you have several agents, or need proof before a change reaches everyone.

| | Vendor consoles | LLM gateways | Halos |
|---|:---:|:---:|:---:|
| Several agents, one policy | - | model traffic only | ✓ |
| Percentage canary of a CLI version or setting | - | - | ✓ |
| Eval gate before promotion | - | - | ✓ |
| Automatic stop on a model regression | - | varies | ✓ |
| Hosted, with vendor support | ✓ | often | - |

From public docs, December 2026. [Full comparison](https://dshakes.github.io/halos/reference/comparison/), including where the others are better.

## Built for enterprises

- **Identity:** OIDC, SAML, SCIM and scoped roles.
- **Control:** budgets, model allowlists, DLP, approvals and change freezes.
- **Evidence:** tamper-evident audit log with SIEM export, SBOMs, signed releases, FIPS builds.

[All controls](https://dshakes.github.io/halos/reference/enterprise-controls/) · [Threat model](https://dshakes.github.io/halos/reference/threat-model/) · [Security overview](https://dshakes.github.io/halos/compliance/security-overview/) · [Agent support matrix](https://dshakes.github.io/halos/reference/harness-matrix/)

## Status

[v0.8.1](https://github.com/dshakes/halos/releases/tag/v0.8.1), with a stable policy API. Linux, macOS and dev containers, four agents (Claude Code, Codex, Gemini CLI, Copilot CLI), and Anthropic and OpenAI traffic are tested in CI against the real software.

Not yet proven in the field: MDM tenants, Bedrock, Vertex, Azure OpenAI and managed Kubernetes. There has been no third-party penetration test. [The path to 1.0](https://dshakes.github.io/halos/reference/path-to-1-0/) has the full list and the criteria.

**Running two or more coding agents across a team? [Become a design partner](https://dshakes.github.io/halos/reference/path-to-1-0/#become-a-design-partner).**

[Docs](https://dshakes.github.io/halos/) · [Contributing](CONTRIBUTING.md) · [Support](SUPPORT.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)
