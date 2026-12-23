---
title: Tech stack
description: Every language, library, image and tool Halos is built, shipped and tested with, read from go.mod, the package.json files, deploy/ and the CI workflows.
---

This page lists everything Halos depends on, grouped by what it is for. Each entry comes from a source file in the repo, not from memory:

- **Go modules** come from [`go.mod`](https://github.com/dshakes/halos/blob/main/go.mod).
- **npm packages** come from [`web/package.json`](https://github.com/dshakes/halos/blob/main/web/package.json) and [`docs/package.json`](https://github.com/dshakes/halos/blob/main/docs/package.json).
- **Container images** come from `deploy/` and `test/uat/`.
- **CI tooling** comes from `.github/workflows/` and [`.goreleaser.yaml`](https://github.com/dshakes/halos/blob/main/.goreleaser.yaml).

:::note[Drift check]
A test in [`internal/docgen/architecture_test.go`](https://github.com/dshakes/halos/blob/main/internal/docgen/architecture_test.go) checks this page against the source files:

- **Go module tables:** they must list exactly the direct requirements in `go.mod`, with the same versions. For each module, the "Used by" column must match what `go list` reports across `GOOS=linux`, `darwin` and `windows`. Packages that import a module only from tests are listed after `tests:`.
- **npm tables:** they must match both `package.json` files.

Edit a dependency and forget this page, and `go test ./internal/docgen` fails.
:::

## Language and runtime

| Piece | Version | Where it is pinned | Notes |
| --- | --- | --- | --- |
| Go language | `go 1.26.0` | [`go.mod:3`](https://github.com/dshakes/halos/blob/main/go.mod#L3) | Minimum language version. |
| Go toolchain | `go1.26.12` | [`go.mod:5`](https://github.com/dshakes/halos/blob/main/go.mod#L5) | CI uses `go-version-file: go.mod` ([`ci.yml`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml)). |
| Go build images | `golang:1.25` | [`deploy/compose/Dockerfile.svc:2`](https://github.com/dshakes/halos/blob/main/deploy/compose/Dockerfile.svc#L2) | Demo and compose builds. The eval images pin `golang:1.25-bookworm` by digest ([`evals/images/claude/Dockerfile:4`](https://github.com/dshakes/halos/blob/main/evals/images/claude/Dockerfile#L4)). |
| Node.js | `22` | [`ci.yml`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml) (`setup-node` with `node-version: 22`), [`docs.yml`](https://github.com/dshakes/halos/blob/main/.github/workflows/docs.yml) | Builds the web console and the docs only. No Node runs in a Halos binary at run time. |
| Binaries | `CGO_ENABLED=0`, `-trimpath` | [`.goreleaser.yaml:16-20`](https://github.com/dshakes/halos/blob/main/.goreleaser.yaml#L16-L20) | Static binaries for darwin, linux and windows, amd64 and arm64. `halo-kong` is linux only. |

Most of the core is the Go standard library:

- **Reverse proxy:** `net/http` and `net/http/httputil.ReverseProxy` ([`cmd/halo-proxy/proxy.go:131-168`](https://github.com/dshakes/halos/blob/main/cmd/halo-proxy/proxy.go#L131-L168)).
- **Signatures:** `crypto/ed25519` and `crypto/ecdsa` (P-256) for release, pointer and kill-list signatures ([`internal/bundle/sign.go`](https://github.com/dshakes/halos/blob/main/internal/bundle/sign.go), [`internal/bundle/keys.go`](https://github.com/dshakes/halos/blob/main/internal/bundle/keys.go), [`internal/gateway/killswitch.go:50-95`](https://github.com/dshakes/halos/blob/main/internal/gateway/killswitch.go#L50-L95)).
- **Hashing:** `crypto/sha256` for content addressing and assignment hashing ([`internal/assign/assign.go:16-19`](https://github.com/dshakes/halos/blob/main/internal/assign/assign.go#L16-L19)).
- **Bundles:** `archive/tar` for the release bundle ([`internal/release/release.go:284-316`](https://github.com/dshakes/halos/blob/main/internal/release/release.go#L284-L316)).
- **Logs:** `log/slog` for structured logs.

## Go modules

### CLI

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `github.com/spf13/cobra` | `v1.10.2` | The `halo` command tree; the CLI reference pages are generated from it. | `cmd/halo`, `internal/docgen` |
| `github.com/spf13/pflag` | `v1.0.9` | Reading flag definitions when generating the CLI reference. | `internal/docgen` |
<!-- /check -->

### Policy and configuration

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `gopkg.in/yaml.v3` | `v3.0.1` | Policy YAML with strict decoding and line-numbered errors ([`internal/policy/load.go:143-144`](https://github.com/dshakes/halos/blob/main/internal/policy/load.go#L143-L144)), binary configs, and comment-preserving YAML edits for PRs. | `cmd/halo-proxy`, `cmd/halo-shadow`, `cmd/halo`, `cmd/halod`, `internal/cloudagents/workflow`, `internal/copilot`, `internal/eval`, `internal/gateway/kong`, `internal/intent`, `internal/mcpserver`, `internal/obsassets`, `internal/policy`, `internal/policytest`, `internal/promote`, `internal/rollout`, `internal/server`, `internal/telemetry`, `internal/upgrade`, `internal/yamledit`; tests: `internal/gateway/adapters` |
| `github.com/pelletier/go-toml/v2` | `v2.4.3` | Codex `config.toml` rendering, the rendered-config backstop, toggle fragment merges, reading users' Codex MCP servers for drift, and reading Codex settings for the sandbox/egress posture. | `cmd/halod`, `internal/harness/codex`, `internal/harness/grok`, `internal/harness`, `internal/policytest`, `internal/release`, `internal/toggle` |
| `github.com/santhosh-tekuri/jsonschema/v6` | `v6.0.3` | Tests that validate policy documents against `schemas/*.schema.json` and the OpenAPI description against the OpenAPI 3.1 schema. | tests: `internal/mcppin`, `internal/policy`, `internal/policytest`, `internal/server` |
| `howett.net/plist` | `v1.0.1` | macOS MDM configuration profile export. | `internal/delivery/mdm` |
<!-- /check -->

### Crypto and supply chain

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `oras.land/oras-go/v2` | `v2.6.2` | Pushing and pulling release bundles and signed ring pointers as OCI artifacts, and fetching digest-pinned supply-chain artifacts ([`internal/bundle/bundle.go:50-228`](https://github.com/dshakes/halos/blob/main/internal/bundle/bundle.go#L50-L228)). | `cmd/halo`, `cmd/halod`, `internal/bundle`, `internal/server`, `internal/supplychain`; tests: `internal/signer` |
| `github.com/opencontainers/image-spec` | `v1.1.1` | OCI manifest and descriptor types. | `internal/bundle`, `internal/supplychain`; tests: `cmd/halo`, `cmd/halod` |
| `github.com/opencontainers/go-digest` | `v1.0.0` | Content digests for blobs and pointer statements. | `internal/bundle`, `internal/supplychain` |
<!-- /check -->

Signing itself uses the standard library: ed25519 or ECDSA P-256 primary signatures in [`internal/bundle/sign.go`](https://github.com/dshakes/halos/blob/main/internal/bundle/sign.go) and [`keys.go`](https://github.com/dshakes/halos/blob/main/internal/bundle/keys.go); AWS KMS through its JSON API with the AWS SDK core already used for Bedrock, and external signers as a subprocess ([`internal/signer`](https://github.com/dshakes/halos/tree/main/internal/signer)). cosign is an optional co-signer, called as an external `cosign sign-blob` process ([`internal/bundle/sign.go:124-211`](https://github.com/dshakes/halos/blob/main/internal/bundle/sign.go#L124-L211)); it is not a Go dependency.

### Identity

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `github.com/coreos/go-oidc/v3` | `v3.21.0` | OIDC discovery and JWT / ID-token verification against the issuer's JWKS: gateway callers ([`internal/identity/oidc.go:158-194`](https://github.com/dshakes/halos/blob/main/internal/identity/oidc.go#L158-L194)) and console login. | `internal/identity`, `internal/server` |
| `github.com/go-jose/go-jose/v4` | `v4.1.6` | Halos's own JWKS cache for OIDC verification ([`internal/identity/jwks.go`](https://github.com/dshakes/halos/blob/main/internal/identity/jwks.go)), which can verify from cached keys only, so a client IP blocked for failed token exchanges cannot make `halo-server` fetch the issuer's JWKS. Already required by go-oidc. | `internal/identity` |
| `golang.org/x/oauth2` | `v0.36.0` | The console's OIDC authorization-code flow. | `internal/server` |
| `golang.org/x/time` | `v0.15.0` | Per-IP rate limiting of failed token attempts. | `internal/server` |
| `github.com/crewjam/saml` | `v0.5.2` | SAML 2.0 Service Provider: AuthnRequests, response and assertion signature checks, decryption (ADR-0039). | `internal/server` |
| `github.com/beevik/etree` | `v1.8.1` | XML element tree for the SAML pre-parse screen and assertion handling. | `internal/server` |
<!-- /check -->

### Gateway

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `github.com/Kong/go-pdk` | `v0.11.2` | The Kong Go plugin server and PDK that `halo-kong` runs on ([`cmd/halo-kong/main.go:577`](https://github.com/dshakes/halos/blob/main/cmd/halo-kong/main.go#L577)). | `cmd/halo-kong` |
| `github.com/aws/aws-sdk-go-v2` | `v1.47.0` | SigV4 signing of direct Bedrock requests and of AWS KMS `GetPublicKey` / `Sign` calls (`aws/signer/v4`) ([`internal/gateway/upstreamauth/bedrock.go:139-194`](https://github.com/dshakes/halos/blob/main/internal/gateway/upstreamauth/bedrock.go#L139-L194), [`internal/signer/awskms.go`](https://github.com/dshakes/halos/blob/main/internal/signer/awskms.go)). | `internal/gateway/upstreamauth`, `internal/signer`; tests: `cmd/halo-proxy` |
| `github.com/aws/aws-sdk-go-v2/config` | `v1.33.4` | The default AWS credential chain for those signers. | `internal/gateway/upstreamauth`, `internal/signer` |
| `github.com/aws/aws-sdk-go-v2/credentials` | `v1.20.4` | Static credentials in the SigV4 and fake-KMS tests. | tests: `cmd/halo-proxy`, `internal/gateway/upstreamauth`, `internal/signer` |
| `github.com/aws/smithy-go` | `v1.28.1` | Used by the SigV4 tests. | tests: `internal/gateway/upstreamauth` |
<!-- /check -->

The gateway's data path is `net/http` and `httputil.ReverseProxy`. Vertex tokens come from the metadata server, or from a service-account JWT signed with the standard library ([`internal/gateway/upstreamauth/vertex.go:205-214`](https://github.com/dshakes/halos/blob/main/internal/gateway/upstreamauth/vertex.go#L205-L214)); no Google SDK is used.

### Telemetry

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `google.golang.org/protobuf` | `v1.36.11` | Hand-encodes OTLP/HTTP protobuf with `protowire` for `halo.gateway.*` metrics ([`internal/telemetry/gwmetrics/gwmetrics.go`](https://github.com/dshakes/halos/blob/main/internal/telemetry/gwmetrics/gwmetrics.go)). | `internal/telemetry/gwmetrics` |
| `go.opentelemetry.io/proto/otlp` | `v1.10.0` | Decodes that output in tests. | tests: `internal/telemetry/gwmetrics` |
<!-- /check -->

No OpenTelemetry SDK runs in a Halos binary. The collector, ClickHouse and Grafana run as containers (see [Images](#container-images)).

### Agents (MCP)

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `github.com/google/jsonschema-go` | `v0.4.3` | Reads tool input schemas so the MCP envelope can name a missing or mistyped argument, its type, example and allowed values ([`internal/mcpserver/flow.go`](https://github.com/dshakes/halos/blob/main/internal/mcpserver/flow.go)). Already required by the MCP go-sdk. | `internal/mcpserver` |
| `github.com/modelcontextprotocol/go-sdk` | `v1.8.0` | The MCP server behind `halo mcp serve`, and the client `halo mcp tools` lists tools with ([`internal/mcpserver/server.go:81-112`](https://github.com/dshakes/halos/blob/main/internal/mcpserver/server.go#L81-L112)). | `cmd/halo`, `internal/mcppin`, `internal/mcpserver` |
<!-- /check -->

### Storage (HA)

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `github.com/jackc/pgx/v5` | `v5.10.0` | Postgres driver behind `database/sql` (`pgx/v5/stdlib`) for the optional HA backend of `halo-server` and `halo-shadow` ([ADR-0021](/halos/adr/0021-ha-control-plane-on-postgres/)). | `internal/pgstore` |
<!-- /check -->

The file backend (JSONL under `--data-dir`) needs no module; without `--database-url-file` the driver is linked but never opened.

### Platform

<!-- check: go.mod -->
| Module | Version | Used for | Used by |
| --- | --- | --- | --- |
| `golang.org/x/sys` | `v0.49.0` | Windows ACL and ownership checks on halod's trusted files and private files (`windows` build tag only). | `cmd/halod`, `internal/fsutil` |
<!-- /check -->

## Web console

[`web/package.json`](https://github.com/dshakes/halos/blob/main/web/package.json) is a React single-page app built with Vite. With the `webdist` build tag it is embedded in `halo-server` ([`.goreleaser.yaml:29-33`](https://github.com/dshakes/halos/blob/main/.goreleaser.yaml#L29-L33)).

<!-- check: web/package.json -->
| Package | Range | Role |
| --- | --- | --- |
| `react` | `^19.3.0` | UI |
| `react-dom` | `^19.3.0` | DOM renderer |
| `@tanstack/react-query` | `^5.104.0` | Server state and caching for the `/api/v1` calls |
| `zod` | `^4.6.5` | Runtime validation of API responses |
| `vite` | `^8.3.1` | Dev server and bundler |
| `@vitejs/plugin-react` | `^6.1.1` | React support for Vite |
| `tailwindcss` | `^4.3.3` | Styling |
| `@tailwindcss/vite` | `^4.3.3` | Tailwind Vite plugin |
| `typescript` | `^7.0.2` | Type checking (`tsc --noEmit` in `npm run build`) |
| `@types/react` | `^19.3.0` | React types |
| `@types/react-dom` | `^19.3.0` | React DOM types |
| `@types/node` | `^22.20.5` | Node types for the Playwright config |
| `@playwright/test` | `^1.63.0` | Headless Chromium click-through of the console (`make demo-e2e`) |
<!-- /check -->

## Docs site

[`docs/package.json`](https://github.com/dshakes/halos/blob/main/docs/package.json) is Astro with Starlight, deployed to GitHub Pages by [`docs.yml`](https://github.com/dshakes/halos/blob/main/.github/workflows/docs.yml) (`withastro/action`).

<!-- check: docs/package.json -->
| Package | Range | Role |
| --- | --- | --- |
| `astro` | `^7.3.5` | Static site generator |
| `@astrojs/starlight` | `^0.42.4` | Docs theme, search, sidebar |
| `@fontsource-variable/inter` | `^5.3.0` | Body font |
| `@fontsource-variable/jetbrains-mono` | `^5.3.0` | Code font |
| `@fontsource-variable/sora` | `^5.3.0` | Display font |
<!-- /check -->

The diagrams on these pages are SVGs generated by [`assets/src/build.py`](https://github.com/dshakes/halos/blob/main/assets/src/build.py), with light and dark versions. They are not Mermaid.

## Container images

| Image | Tag / digest | Where | Role |
| --- | --- | --- | --- |
| `gcr.io/distroless/static-debian12:nonroot` | `sha256:afa5c872…` | [`deploy/docker/Dockerfile.service:4`](https://github.com/dshakes/halos/blob/main/deploy/docker/Dockerfile.service#L4) | Base image of the released `halo-server`, `halo-proxy` and `halo-shadow` images ([`.goreleaser.yaml:68-92`](https://github.com/dshakes/halos/blob/main/.goreleaser.yaml#L68-L92)). |
| `kong` | `3.9`, `sha256:12972ce1…` | [`deploy/docker/Dockerfile.kong:6`](https://github.com/dshakes/halos/blob/main/deploy/docker/Dockerfile.kong#L6), [`scripts/uat-kong.sh:15-16`](https://github.com/dshakes/halos/blob/main/scripts/uat-kong.sh#L15-L16) | Kong OSS that `halo-kong` runs inside (`ghcr.io/dshakes/kong-halo`). The compose stack pins the same digest ([`deploy/compose/Dockerfile.kong:9`](https://github.com/dshakes/halos/blob/main/deploy/compose/Dockerfile.kong#L9)). |
| `otel/opentelemetry-collector-contrib` | `0.161.0`, `sha256:fd328de2…` | [`deploy/observability/docker-compose.yml:28`](https://github.com/dshakes/halos/blob/main/deploy/observability/docker-compose.yml#L28), [`deploy/helm/halos/values.yaml:374`](https://github.com/dshakes/halos/blob/main/deploy/helm/halos/values.yaml#L374) | OTLP receivers to ClickHouse. Its config is generated by `internal/telemetry` ([`internal/telemetry/collector.go:233-364`](https://github.com/dshakes/halos/blob/main/internal/telemetry/collector.go#L233-L364)). |
| `clickhouse/clickhouse-server` | `26.9.7.9`, `sha256:1f9c29a7…` | [`deploy/observability/docker-compose.yml:16`](https://github.com/dshakes/halos/blob/main/deploy/observability/docker-compose.yml#L16) | Evidence store; schema in [`deploy/observability/clickhouse/schema.sql`](https://github.com/dshakes/halos/blob/main/deploy/observability/clickhouse/schema.sql). |
| `grafana/grafana` | `13.2.3`, `sha256:b28bae15…` | [`deploy/observability/docker-compose.yml:73`](https://github.com/dshakes/halos/blob/main/deploy/observability/docker-compose.yml#L73) | Dashboards ([`deploy/observability/grafana/dashboard.json`](https://github.com/dshakes/halos/blob/main/deploy/observability/grafana/dashboard.json)). |
| `registry.k8s.io/git-sync/git-sync` | `v4.4.0` | [`deploy/helm/halos/values.yaml:54`](https://github.com/dshakes/halos/blob/main/deploy/helm/halos/values.yaml#L54) | Keeps the served policy directory in sync in the Helm chart. |
| `registry:2` | `2` | [`deploy/compose/docker-compose.demo.yml:23`](https://github.com/dshakes/halos/blob/main/deploy/compose/docker-compose.demo.yml#L23), [`ci.yml`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml) (`e2e` service) | OCI registry for the demo and the e2e tests. |
| `alpine` | `3.20` / `3.22` | [`deploy/compose/Dockerfile.svc:10`](https://github.com/dshakes/halos/blob/main/deploy/compose/Dockerfile.svc#L10), [`test/uat/k8s/Dockerfile:4`](https://github.com/dshakes/halos/blob/main/test/uat/k8s/Dockerfile#L4) | Runtime images for the demo and UAT. |
| `node` | `22-alpine`, `22-bookworm-slim` (digest) | [`deploy/compose/demo/Dockerfile.console:4`](https://github.com/dshakes/halos/blob/main/deploy/compose/demo/Dockerfile.console#L4), [`evals/images/claude/Dockerfile:6`](https://github.com/dshakes/halos/blob/main/evals/images/claude/Dockerfile#L6) | Builds the console in the demo; base image of the eval images that run the real CLIs. |

## Packaging and deploy

| Tool | Version | Where | What it does |
| --- | --- | --- | --- |
| GoReleaser | `~> v2` (config `version: 2`) | [`.goreleaser.yaml`](https://github.com/dshakes/halos/blob/main/.goreleaser.yaml), [`ci.yml` `packaging` job](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml) | Archives, checksums, multi-arch images (`dockers_v2`), Homebrew, Scoop and a winget manifest. |
| nfpm (via GoReleaser) | n/a | [`.goreleaser.yaml:158-183`](https://github.com/dshakes/halos/blob/main/.goreleaser.yaml#L158-L183) | `deb`, `rpm` and `apk` packages for `halo` and `halod`, plus the `halod` systemd unit ([`deploy/packaging/halod.service`](https://github.com/dshakes/halos/blob/main/deploy/packaging/halod.service)). |
| cosign (via GoReleaser) | n/a | [`.goreleaser.yaml:220-232`](https://github.com/dshakes/halos/blob/main/.goreleaser.yaml#L220-L232) | Keyless `sign-blob` of `checksums.txt` and keyless `sign` of images. |
| syft (via GoReleaser) | n/a | [`.goreleaser.yaml:218-219`](https://github.com/dshakes/halos/blob/main/.goreleaser.yaml#L218-L219) | SBOMs for archives (needs `syft` on `PATH`). |
| Helm chart `halos` | chart `0.8.1`, `kubeVersion >=1.27.0-0` | [`deploy/helm/halos/Chart.yaml`](https://github.com/dshakes/halos/blob/main/deploy/helm/halos/Chart.yaml) | `halo-server`, `halo-proxy`, `halo-shadow`, an optional OTel collector and the Kong plugin CR, plus a database migration Job, NetworkPolicies, Ingress, and ServiceMonitor, PrometheusRule and dashboard objects ([`templates/`](https://github.com/dshakes/halos/tree/main/deploy/helm/halos/templates)). |
| npm (`release.yml` `npm` job) | Node `22` | [`release.yml`](https://github.com/dshakes/halos/blob/main/.github/workflows/release.yml#L257-L305), [`scripts/npm-build.sh`](https://github.com/dshakes/halos/blob/main/scripts/npm-build.sh) | After `verify` passes, repackages the verified archives as `@dshakesnotbot/halo` plus one package per OS/CPU, published with npm provenance. |
| Docker Compose | v2 | [`deploy/compose/`](https://github.com/dshakes/halos/tree/main/deploy/compose), [`deploy/observability/`](https://github.com/dshakes/halos/tree/main/deploy/observability) | `make demo` (the whole stack, seeded from `examples/acme-corp`) and the observability stack. |

:::note[Release signing is verified for v0.8.1]
The `packaging` job in [`ci.yml`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml) runs GoReleaser as a snapshot with `--skip=publish,sign,sbom,docker`. The tag-triggered [`release.yml`](https://github.com/dshakes/halos/blob/main/.github/workflows/release.yml) runs GoReleaser for real, and its `verify` job checks the published release. For v0.8.1 (run 51259989177) its `verify` job passed every check: the keyless cosign bundle on `checksums.txt`, the archive checksums, the build-provenance attestation, the cosign signatures on the `ghcr.io/dshakes` images, the FIPS archive, the OCI chart signature, version and default images, `install.sh`, and the Homebrew and Scoop manifests. Its `npm` job published `@dshakesnotbot/halo` and the six platform packages with npm provenance. Not Authenticode-signed; the winget manifest is built but not submitted.
:::

## CI and quality tooling

| Tool | Version | Where |
| --- | --- | --- |
| golangci-lint | `v2.14.0` (golangci-lint-action `v8.0.0`) | [`ci.yml` `lint`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml) |
| govulncheck | `v1.1.4` | [`scripts/vuln.sh`](https://github.com/dshakes/halos/blob/main/scripts/vuln.sh), run by [`ci.yml` `vuln`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml) and `make vuln`. Fails on any vulnerability our code calls unless [`.govulncheck-accept`](https://github.com/dshakes/halos/blob/main/.govulncheck-accept) lists it with a mitigation and an expiry |
| `go test -race` | toolchain from `go.mod` | [`ci.yml` `test`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml), plus macOS and Windows in the `cross` job |
| `go mod tidy` drift check | n/a | [`ci.yml` `tidy`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml) |
| shellcheck | runner default | [`ci.yml` `packaging`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml) (`install/install.sh`, `deploy/packaging/*.sh`) |
| GitHub Actions | pinned by commit SHA | every `uses:` in [`.github/workflows/`](https://github.com/dshakes/halos/tree/main/.github/workflows) |

## Test tooling

| Tool | Version | Where | What it tests |
| --- | --- | --- | --- |
| kind | `v0.27.0` (`go install sigs.k8s.io/kind@v0.27.0`) | [`ci.yml` `uat-k8s`](https://github.com/dshakes/halos/blob/main/.github/workflows/ci.yml), [`scripts/uat-k8s.sh`](https://github.com/dshakes/halos/blob/main/scripts/uat-k8s.sh) | The Helm chart on a throwaway cluster, with user stories in `test/uat/k8s`. |
| Kong OSS | `3.9.x` by digest | [`scripts/uat-kong.sh:15-16`](https://github.com/dshakes/halos/blob/main/scripts/uat-kong.sh#L15-L16), [`test/uat/kong`](https://github.com/dshakes/halos/tree/main/test/uat/kong) | `halo-kong` inside a real DB-less Kong. |
| Real CLIs | acme pins | [`scripts/uat-clis.sh`](https://github.com/dshakes/halos/blob/main/scripts/uat-clis.sh), [`test/uat/clis_test.go`](https://github.com/dshakes/halos/blob/main/test/uat/clis_test.go) | Claude Code, Codex, Gemini CLI and Copilot CLI behind `halo-proxy`. |
| Mock OIDC IdP | in repo | [`deploy/compose/mockidp`](https://github.com/dshakes/halos/tree/main/deploy/compose/mockidp), [`internal/identity/identitytest`](https://github.com/dshakes/halos/tree/main/internal/identity/identitytest) | JWT issuance and JWKS for the demo, e2e and unit tests. |
| Mock model APIs | in repo | [`deploy/compose/mockllm`](https://github.com/dshakes/halos/tree/main/deploy/compose/mockllm), [`test/uat/mock`](https://github.com/dshakes/halos/tree/main/test/uat/mock) | Provider wire formats without API keys. |
| vhs | not pinned | [`assets/tapes/`](https://github.com/dshakes/halos/tree/main/assets/tapes), [`docs/scripts/record-media.sh`](https://github.com/dshakes/halos/blob/main/docs/scripts/record-media.sh) | Records the README GIFs and the site's terminal clips from the real binaries. |
| Headless Chrome over CDP | not pinned | [`docs/scripts/record-console.mjs`](https://github.com/dshakes/halos/blob/main/docs/scripts/record-console.mjs) | Records the console walkthrough on `make demo`. |
