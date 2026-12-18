---
title: Binaries and runtime configuration
description: halod, halo-proxy, halo-server, halo-shadow flags and config, plus signing, export and controller notes for halo. Per-command halo pages are in the CLI reference.
---

Per-command `halo` flags are in the generated [CLI reference](/halos/reference/cli/). This page keeps the notes that are not per-command (signing continuity, export, controller behavior) and the other binaries: `halod`, `halo-proxy`, `halo-server`, `halo-shadow`.

## `halo` notes

Commands that need a signing key take `--key <ed25519 or ECDSA P-256 private key PEM>` or `--key-uri` (`file://PATH`, `awskms://KEY?region=R`, `exec:///SIGNER` for an external signer such as an HSM; [key management](/halos/guides/key-management/)). `publish`, `promote`, `refresh` and `rollback` also accept `--co-key-uri` (a second key of the other algorithm that co-signs while rotating), `--cosign-key` (file or KMS URI; cosign can only co-sign, alongside the signing key) and `--cosign-keyless`. `--plain-http` allows a local HTTP registry.

### Signing continuity flags

`publish`, `promote`, `refresh` and `rollback` take `--state-file` and `--adopt-existing`; `promote`, `refresh` and `rollback` also take `--expect-digest`. Concepts: [signer continuity](/halos/concepts/security-model/#signer-continuity), [ADR-0008 addendum](/halos/adr/0008-signed-ring-pointers-and-verified-artifacts/#addendum-2026-09-30-signer-side-continuity).

| Flag | Meaning |
|---|---|
| `--state-file PATH` | Signer state file: the last pointer written per registry repo and ring (`seq`, `digest`, `issuedAt`). A registry serving a lower `seq`, the same `seq` with another digest, or no pointer where one was written is refused. Default `$XDG_STATE_HOME/halos/pointers.json` (`~/.local/state/halos/pointers.json`). A missing file is empty state, but a pointer the registry already serves that the file has no record of is **refused** unless confirmed with `--expect-digest` or `--adopt-existing`; an unparseable file blocks signing. One signer per file. **In CI, cache this file between runs** |
| `--adopt-existing` | Trust a served pointer the state file has no record of (first run with a new state file, or after a CI cache eviction) and continue the checks from it. Prefer `--expect-digest` when you know the digest the ring must serve |
| `--expect-digest sha256:...` | Refuse unless the release involved has this **release** digest (`refresh`: what the ring serves now; `promote`: what `--from-ring` serves; `rollback`: what `--to` resolves to). The stateless replay guard for CI |

New pointers get `seq = max(served + 1, recorded + 1, unix now)`. Before each signature the command prints one line per pointer (the ring and each experiment channel) to **stderr**, so `--output json` stays parseable:

```text
Signing ring ring1-canary → version 1.4.2 (digest sha256:..., seq 1790784827)
```

The release digest (this line, `publish` text output, JSON `digest`) differs from the OCI manifest digest (JSON `manifest`), which is what `rollback --to sha256:` takes.

### Experiment channels in release commands

Text output, one line per pointer or channel:

```text
published ghcr.io/acme/halos tags v1.0.0, ring-ring1-ga (sha256:...)
  channel experiment cli-upgrade variant control: tags v1.0.0-x-cli-upgrade.control, ring-ring1-ga.x-cli-upgrade.control (sha256:...)
  channel experiment cli-upgrade variant treatment: tags v1.0.0-x-cli-upgrade.treatment, ring-ring1-ga.x-cli-upgrade.treatment (sha256:...)
```

`refresh`, `rollback` and `promote` print `ok refreshed|rolled back|promoted ring-<name>: version V, seq N, digest ..., expires ...` for the ring first, then for each channel.

With `--output json`, `publish` returns `registry`, `digest` (release), `manifest` (OCI manifest), `tags` and `"channels": ["ring1-ga.x-cli-upgrade.control", ...]` (the `tags` string lists every tag written). `refresh`, `rollback` and `promote` return the ring's `ring`, `version`, `seq`, `digest`, `expiresAt` plus `"channels": [{"channel", "version", "seq", "digest", "expiresAt"}]` (empty when the ring runs no client-axis experiment). Concepts: [rings and releases](/halos/concepts/rings-and-releases/#experiment-channels).

### `halo telemetry collector-config`

Generates a collector with two OTLP receivers (three with `--eval-receiver`) so experiment evidence can be trusted ([evidence trust](/halos/concepts/evidence-plane/#evidence-trust)).

| Flag | Default | Purpose |
|---|---|---|
| `--clickhouse ENDPOINT` | (required) | ClickHouse endpoint, for example `tcp://clickhouse:9000`. The config reads `${env:CLICKHOUSE_USER}` and `${env:CLICKHOUSE_PASSWORD}` |
| `--database` | `halo` | ClickHouse database |
| `--grpc-endpoint` / `--http-endpoint` | `0.0.0.0:4317` / `0.0.0.0:4318` | CLI receiver (developer machines). Drops `halo.gateway.*`, stamps `halo.source=cli`, request size capped at 4 MiB |
| `--gateway-endpoint` | `0.0.0.0:4319` | `halo-proxy` OTLP/HTTP receiver. Requires the bearer token in the **collector's** env `HALO_OTLP_GATEWAY_TOKEN` (the collector refuses to start without it); stamps `halo.source=gateway` |
| `--cli-token-file F` | off | Require a per-device bearer token on the CLI receiver. One token per line in this file, **as seen by the collector** (mount it); re-read when it changes |
| `--prometheus-endpoint` | `0.0.0.0:8889` | Scrape address. `halo.gateway.*` is not exposed here |
| `--eval-receiver` / `--eval-endpoint` | off / `0.0.0.0:4320` | Add a third, online-eval OTLP/HTTP receiver (`halo.eval.*` only, stamped `halo.source=eval`); bearer token from the collector's env `HALO_OTLP_EVAL_TOKEN` |
| `-o`, `--out` | `-` (stdout) | Output file |

`halo-proxy` side: `--telemetry-otlp-endpoint http://collector:4319 --telemetry-token-file F` with the same token ([below](#halo-proxy)).

### `halo controller run`

Evaluates every running experiment from ClickHouse evidence on a timer (or once) and acts. `rollback` trips the kill switch in `<data-dir>/killswitch.jsonl`, opens a PR pausing the experiment and notifies. `promote` and `expired` open a PR concluding it and notify. Each action happens once per experiment run, recorded in `<data-dir>/controller-state.jsonl`. PRs are opened from the git checkout containing `--policy-dir` with `gh`, or as GitLab merge requests / through the GitHub API with `--forge` ([GitLab and GitHub Enterprise Server](/halos/guides/gitlab-and-ghes/)). **Run a single controller per data dir.** Concepts: [experiments](/halos/concepts/experiments/#the-controller-loop).

| Flag | Default | Purpose |
|---|---|---|
| `--clickhouse URL` | (required) | ClickHouse HTTP URL, for example `http://localhost:8123` |
| `--data-dir DIR` | (required) | Directory for `controller-state.jsonl` and `killswitch.jsonl`. Kills reach gateways only when this is `halo-server`'s `--data-dir` |
| `--database`, `--user` | | ClickHouse database and user; password from `HALO_CLICKHOUSE_PASSWORD` |
| `--policy-dir` | `.` | Policy repo directory |
| `--killswitch-served` | off | Acknowledge that `halo-server` (started with `--killswitch-key-file`) serves this `--data-dir` to gateways. Without it, rollback messages say the kill was only **recorded**, not enforced |
| `--interval` | `5m` | Tick interval without `--once`; minimum `1m` |
| `--once` | off | One tick, then exit (CI, cron); non-zero exit if any experiment failed |
| `--no-pr` | off | Do not open PRs (verdicts, kills and notifications only) |
| `--base` | | PR base branch |
| `--verdicts-file F` | | Upsert each verdict into this JSON array file read by `halo-server`. The old name `--verdicts` is deprecated |
| `--notify-slack-url-file F` | | File holding a Slack incoming-webhook URL |
| `--notify-teams-url-file F` | | File holding a Microsoft Teams Workflows (Power Automate) webhook URL; posts an Adaptive Card. The retired Office 365 connector URLs are refused |
| `--notify-webhook-url-file F` | | File holding a generic webhook URL (receives the JSON event) |
| `--notify-webhook-secret-file F` | | File holding the HMAC-SHA256 secret; adds `X-Halo-Timestamp: <unix s>` and `X-Halo-Signature: sha256=<hex HMAC(secret, timestamp + "." + body)>`; receivers must verify and reject timestamps more than 5 minutes off ([snippets](#verifying-the-webhook-signature)) |
| `--notify-pagerduty-routing-key-file F` | | File holding a PagerDuty Events API v2 routing (integration) key |
| `--notify-pagerduty-url URL` | `https://events.pagerduty.com/v2/enqueue` | Events API URL; EU service region: `https://events.eu.pagerduty.com/v2/enqueue` |
| `--notify-{slack,teams,webhook,pagerduty}-events LIST` | per sink | Comma-separated event kinds that sink delivers; `all` = every kind; `resolved` (webhook, PagerDuty) opts into all-clears. Kinds and defaults: [notifications guide](/halos/guides/notifications/#events-and-routing) |

`--interval` replaces the deprecated `--controller-interval`. Behavior that matters:

- **Kills are audited.** Each kill is appended to `<data-dir>/audit.jsonl` (the hash chain `halo-server` uses, fsynced). If the audit append fails, the kill stays applied and the command reports the error. Because `audit.jsonl` has a single writer, **do not run this against a data dir a live `halo-server` is appending to**; use the server's in-process controller there.
- **Only gateway-sourced evidence kills.** A rollback decided on CLI telemetry or on eval (`halo eval online` judge) evidence opens the pause PR and notifies with `killOutcome: not_gateway_evidence`.
- **Killed experiments are held.** A running experiment that is already killed is not evaluated; notifications say to unkill before resuming.
- **Notifications retry per channel** on later ticks; a channel that succeeded is not re-posted. Within one delivery a sink retries 429 and 5xx up to 3 times, honouring `Retry-After`. Setup for Slack, Teams, PagerDuty and the webhook: [notifications guide](/halos/guides/notifications/).

#### Verifying the webhook signature

The generic webhook is `POST` JSON with `X-Halo-Timestamp` and `X-Halo-Signature`. Verify the HMAC over the **raw body** and reject a stale timestamp (5 minutes), or a captured request can be replayed. Go:

```go
const tolerance = 5 * time.Minute

func verify(secret []byte, r *http.Request, body []byte, now time.Time) error {
	ts, err := strconv.ParseInt(r.Header.Get("X-Halo-Timestamp"), 10, 64)
	if err != nil {
		return errors.New("bad X-Halo-Timestamp")
	}
	if d := now.Sub(time.Unix(ts, 0)); d > tolerance || d < -tolerance {
		return errors.New("timestamp outside tolerance (replay?)")
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(strconv.FormatInt(ts, 10) + "."))
	m.Write(body)
	want := "sha256=" + hex.EncodeToString(m.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Halo-Signature"))) {
		return errors.New("signature mismatch")
	}
	return nil
}
```

Python:

```python
import hashlib, hmac, time

TOLERANCE = 300  # seconds

def verify(secret: bytes, headers: dict, body: bytes) -> bool:
    try:
        ts = int(headers["X-Halo-Timestamp"])
    except (KeyError, ValueError):
        return False
    if abs(time.time() - ts) > TOLERANCE:
        return False
    want = "sha256=" + hmac.new(secret, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, headers.get("X-Halo-Signature", ""))
```

Read the body bytes before parsing JSON; re-serialized JSON will not match. The event has `experiment`, `axis`, `verdict` (`promote`, `rollback`, `expired`, or `killed` for a held experiment), `reason`, `killed`, `killOutcome` (`enforced`, `recorded_only`, `not_configured`, `not_gateway_evidence`, `failed`), `killError`, `prURL`, `prError`, `report` and `at`.

### `halo export`

Shared flags: `--registry` (required), `--pubkey` (required; ed25519 or ECDSA P-256 public key PEM, verifies the release and is embedded inline), `--out` (default `halo-export`), `--plain-http`, `--download-url` (https `halod` URL; `{os}` and `{arch}` are substituted), `--halod-sha256 <os>/<arch>=<hex>` (repeatable or comma-separated), `--ring`, `--org`.

**`--org` is required with `--ring`.** The export pulls the ring's signed pointer, verifies it with `--pubkey` and requires the pointer to carry that org, so a pointer for another org (or an unsigned/expired one) is refused before anything is written.

| Subcommand | Output | Notes |
|---|---|---|
| `jamf` | `.mobileconfig` plus a `halod` postinstall | Needs `--ring`, `--download-url` and `--halod-sha256` for `darwin/amd64` and `darwin/arm64`. Kandji takes the same file |
| `intune` | PowerShell script writing `HKLM\SOFTWARE\Policies\ClaudeCode` and a SYSTEM startup task | Needs `--ring`, `--download-url` and `--halod-sha256` for `windows/amd64` and `windows/arm64`. **UNVERIFIED:** CI runs `install.ps1`, `enroll.ps1` and `halod` as a SYSTEM task on a Windows runner, but not this exported script, and no real Intune tenant |
| `devcontainer` | Dev Container Feature source with org defaults baked in | Needs Linux amd64 and arm64 sha256s. `--org` when no release is pulled; with `--ring` it is required as above |

Only the Claude Code harness has an MDM channel.

### Exit codes

`halo validate` exits 0 when valid and 2 on validation errors. `halo onboard verify` exits 0 when at least one CLI round trip passed and none failed, 1 when one failed, and 3 when nothing was verified (every CLI skipped, e.g. no credentials). Other commands exit non-zero with `error: ...` on stderr.

## `halod`

`halod run|once|status [--config f] [--state f] [--root dir] [--install=true] [--log-level info]`; `halod help` lists commands and `halod <command> -h` its flags.

| Command | Purpose |
|---|---|
| `halod run` | Loop: pull, verify, apply, report, sleep `interval` (default 15m) |
| `halod once` | One cycle, then exit |
| `halod status` | Print the last status (`ring`, `digest`, per-harness `want`/`installed`, `drift`, `lastError`, `errorCode`, and `experiment`/`variant` when a client-axis variant is applied; `killed` when that experiment is on the kill list) from the state file |

Flags: `--config` and `--state` default to the per-OS paths in [delivery](/halos/concepts/delivery/); `--install=false` skips CLI installs; `--root` prefixes every path (testing). `halod` refuses to start if the config, public key, device-token file or state file, or any ancestor, is not root-owned and non-group/other-writable.

### `halod.yaml`

| Key | Required | Meaning |
|---|---|---|
| `registry` | yes | OCI repository, for example `ghcr.io/acme/halos` |
| `org` | yes | Must equal the org in the signed pointer and release |
| `pubkey` / `pubkeys` | one of | Path to the public key PEM (ed25519 or ECDSA P-256), and/or a list of additional PEM paths. A release signed by any listed key verifies, so old and new keys overlap during rotation. `halod` never applies an unsigned release |
| `revokedKeys` | no | Fingerprints (`sha256:<hex>` of the raw 32-byte ed25519 public key, or of the PKIX DER for an ECDSA key; printed by `halod` at startup) that are never trusted, even if listed in `pubkey`/`pubkeys` |
| `ring` or `ringEndpoint` | one of | Fixed ring name, or an https endpoint answering `GET ?user=&host=` with `{"ring":"name"}`; it may add `"subject"` (halo-server does) |
| `subject` | no | User id that client-axis experiments are assigned by, used when the ring endpoint does not return one (MDM: template the user id in). Falls back to the last saved subject. With none, `halod` stays on the ring release and reports `no_subject_for_experiment`. 1 to 256 characters, no control characters or surrounding space |
| `killSwitch` | no | `pubkey` (kill-switch public key PEM, ed25519 or ECDSA P-256; setting it enables polling), `url` (default `<ringEndpoint origin>/api/v1/fleet/killswitch`, https), `interval` (default `60s`, minimum `1s`). Needs a device token. A killed client-axis experiment reverts the device to the ring release within one interval; `status` shows `killed: true`. [Experiments](/halos/concepts/experiments/#limits-the-client-axis) |
| `interval` | no | Go duration, default `15m`, minimum `1s` |
| `os` | no | Defaults to the host OS |
| `reportURL` | no | https URL that receives the status after every cycle |
| `deviceToken` / `deviceTokenFile` | no | Bearer token for ring and report calls. Prefer the file (mode 0600, root-owned) |
| `plainHTTP` | no | Registry over HTTP (development only) |
| `allowShellInstall` | no | **Insecure.** Permits the legacy `installCommand` when no verified artifact exists. Default `false` |
| `maxBundleBytes` | no | Cap on the release download, default 256 MiB |
| `verifyMCPTools` | no | Default `false`. List each pinned remote MCP server's tools without credentials (at most every 6 hours per release) and report differences from the release's lock as `mcpToolDrift`. Never starts a stdio server ([ADR-0044](/halos/adr/0044-mcp-tool-pinning/)) |
| `immutable` | no | Set the system-immutable flag on managed files after each write (`chflags schg` on macOS, `chattr +i` on Linux) and clear it before a rewrite or removal. Default `false`; ignored on Windows; a missing tool or permission is logged once per run and ignored ([delivery](/halos/concepts/delivery/#immutable-managed-files)) |

`ringEndpoint` and `reportURL` must be https (plain http only to loopback).

## `halo-proxy`

Flags (env `HALO_PROXY_<FLAG>`, YAML `--config`): `--listen :8088` (proxied model traffic only), `--admin-listen 127.0.0.1:9090` (unauthenticated `/healthz`, `/readyz` and `/metrics`; empty disables; YAML `adminListen`), `--policy`, `--next-hop`, `--default-upstream`, `--forward-auth`, `--identity-mode jwt|trusted_header|none`, `--issuer`, `--audience`, `--identity-header`, `--groups-header`, `--trusted-proxy-cidrs`, `--allow-anonymous`, `--halo-shadow-url`, `--halo-shadow-token`, `--max-body-bytes 33554432`, `--read-timeout 5m`, `--upstream-header-timeout 10m`, `--shutdown-timeout 30s`. Details: [stack-agnostic](/halos/concepts/stack-agnostic/).

| Flag | YAML | Purpose |
|---|---|---|
| `--killswitch-url` | `killSwitch.url` | halo-server `/api/v1/gateway/killswitch`; empty disables |
| `--killswitch-token-file` | `killSwitch.tokenFile` | File holding the gateway token |
| `--killswitch-pubkey-file` | `killSwitch.pubkeyFile` | ed25519 or ECDSA P-256 PEM public key verifying the kill list |
| `--killswitch-interval` | `killSwitch.interval` | Poll interval, default `10s` |
| `--posture-url` | `posture.url` | halo-server `/api/v1/gateway/posture`; empty disables the [posture gate](/halos/concepts/delivery/#gateway-gates) |
| `--posture-token-file` | `posture.tokenFile` | File holding the gateway token (same as the kill switch's) |
| | `posture.cacheTTL`, `posture.grace` | YAML only. Per-user verdict cache, default `1m`; how long the last verdict serves while halo-server is unreachable, default `15m` (after it the posture is unknown and requests pass) |
| | `posture.allowInsecureInCluster` | YAML only, default `false`; as `killSwitch.allowInsecureInCluster` |
| `--directory-url` | `directory.url` | halo-server `/api/v1/gateway/directory`. When set, the [SCIM directory](/halos/guides/scim-provisioning/) is authoritative: a verified caller's groups are the directory's, and a caller it does not list as active gets default routing. Empty disables |
| `--directory-token-file` | `directory.tokenFile` | File holding the gateway token |
| | `directory.cacheTTL`, `directory.grace`, `directory.allowInsecureInCluster` | YAML only. Per-user entry cache, default `1m`; how long the last entry serves while halo-server is unreachable, default `5m` (after it callers are unknown); plain `http://` as `killSwitch.allowInsecureInCluster` |
| `--budget-url` | `budgets.url` | halo-server `/api/v1/gateway/budget`; empty means policy [budgets](/halos/guides/cost-budgets/) are neither metered nor enforced |
| `--budget-token-file` | `budgets.tokenFile` | File holding the gateway token (same as the kill switch's) |
| `--budget-fail-mode` | `budgets.failMode` | `open` (default): an unknown verdict passes; `closed`: callers under an enforce budget get 503 |
| `--dlp-url` | `dlp.url` | halo-server `/api/v1/gateway/dlp`: policy [DLP](/halos/guides/dlp/) findings go to its audit log; empty means they are counted and logged only |
| `--dlp-token-file` | `dlp.tokenFile` | File holding the gateway token for the DLP URL (`--gateway-dlp-token-file` on halo-server, else the shared one) |
| | `budgets.cacheTTL`, `budgets.grace`, `budgets.flushInterval`, `budgets.allowInsecureInCluster` | YAML only. Per-caller verdict cache, default `30s`; last verdict kept while halo-server is unreachable, default `15m`; usage report interval, default `5s`; as `killSwitch.allowInsecureInCluster` |
| `--telemetry-otlp-endpoint` | `telemetry.otlpEndpoint` | OTLP/HTTP collector base URL for `halo.gateway.*` per-request metrics; use the collector's gateway receiver (`:4319`). Empty disables |
| `--telemetry-token-file` | `telemetry.tokenFile` | File holding the bearer token for that receiver (the collector's `HALO_OTLP_GATEWAY_TOKEN`), read once at startup. Without it the collector answers 401 and the controller sees no gateway evidence, so it cannot auto-kill |
| `--telemetry-unit-salt-file` | `telemetry.unitSalt` (inline) | File holding the `halo.unit` hash salt. Use the same salt on every replica so one user stays one unit; empty means a random per-process salt. The flag takes a file because flags leak through `ps` |
| `--telemetry-protocol`, `--telemetry-interval` | `telemetry.protocol`, `telemetry.interval` | `http/protobuf` (default) or `http/json`; export interval, default `10s`, minimum `1s` |
| | `killSwitch.allowInsecureInCluster` | YAML only, default `false`. Plain `http://` to a non-loopback kill-switch URL is refused (the gateway token would travel in the clear) unless this is `true`; for a trusted in-cluster Service URL |
| | `signHosts` | YAML only, list of exact hostnames. Extra hosts a `kind: bedrock` upstream may be SigV4-signed for, besides `*.amazonaws.com`, `*.amazonaws.com.cn` and `*.api.aws` (for example a private VPC endpoint DNS name) |

The kill-switch URL, token file and public key must be set together. `/metrics` counts gate outcomes as `halo_proxy_gate_total{gate,ring,outcome}` (`outcome` is `warn`, `enforce` or `unknown`), and budget metering as `halo_proxy_budget_*` ([cost budgets](/halos/guides/cost-budgets/#metrics-and-alerts)). `kind: bedrock` upstreams are SigV4-signed by `halo-proxy` with its own AWS credentials, configured in policy plus `signHosts`. It signs only for AWS endpoint hosts or `signHosts`; any other host with a region gets a 502, and every client `x-amz*` / `x-amzn*` header is stripped first ([direct Bedrock](/halos/concepts/stack-agnostic/#direct-bedrock-sigv4-in-halo-proxy)).

## `halo-server`

Flags (Go style, single or double dash):

| Flag | Default | Purpose |
|---|---|---|
| `-policy-dir` | (required) | Policy repo served by the API. SIGHUP reloads |
| `-token-file` | (required) | Fleet bearer token for `POST /api/v1/fleet/report` |
| `-listen` | `127.0.0.1:8080` | API and console address |
| `-data-dir` | in-memory | Directory for the JSONL logs: fleet, requests, devices, session revocations, `audit.jsonl`, `killswitch.jsonl`, `controller-state.jsonl`. Empty means in-memory only. Exclusive with `-database-url-file` |
| `-database-url-file` | | File holding a Postgres URL: shared state for several replicas, replacing the `-data-dir` state ([ADR-0021](/halos/adr/0021-ha-control-plane-on-postgres/)). With `-database-insecure-tls`, `-database-max-conns`, `-auto-migrate` (else the schema must already be current) and `-leader-lease-ttl` (default `15s`: controller and audit-export lease); `halo-server migrate` and `halo-server import --from-data-dir` move state |
| `-portal-config` | | Portal and self-service JSON config |
| `-verdicts-file` (deprecated alias `-verdicts`) | | Verdicts JSON file shown in the console; written by `halo exp analyze --verdicts-file` or the controller |
| `-trusted-proxy-cidrs` | | Reverse proxies whose `X-Forwarded-For` is trusted for rate limiting |
| `-api-rate-limit` | `20` | Console/API requests per second per signed-in user or service token, after authentication; over budget returns 429 with `Retry-After`. Per replica. `0` = unlimited. Fleet, gateway and SCIM endpoints are not charged |
| `-api-rate-burst` | `100` | Burst allowance for `-api-rate-limit` |
| `-device-ttl` | `2160h` (90 days) | Device token lifetime after enrollment; expired devices must re-enroll |
| `-dev-insecure-user`, `-dev-insecure-groups`, `-dev-insecure-roles`, `-dev-insecure-admin` | | Demo only: disable login and act as this user, with these roles (`viewer`, `operator`, `approver`, `auditor`, `admin`; `-dev-insecure-admin` adds `admin`) |
| `-killswitch-key-file` | | ed25519 or ECDSA P-256 PKCS#8 PEM private key signing the kill list (`halo keys generate --name killswitch`). Use a dedicated key. Requires `-data-dir`. Without it the kill and unkill endpoints return 501, no kill list is served, `GET /api/v1/capabilities` reports `killSwitch: false`, and the in-process controller reports rollbacks as **not enforced** ("merge urgently": only the pause PR stops traffic). Startup fails if `-killswitch-key-file` is set without `-data-dir` or without `-gateway-token-file` or `-gateway-killswitch-token-file` |
| `-killswitch-key-uri` | | The kill-list key by URI instead of `-killswitch-key-file`: `file://PATH`, `awskms://KEY?region=R` (AWS KMS `ECC_NIST_P256` or `ECC_NIST_EDWARDS25519`) or `exec:///SIGNER` ([key management](/halos/guides/key-management/)). Same requirements as `-killswitch-key-file`; the two are exclusive. A remotely signed list is reused for up to 30 seconds while unchanged |
| `-gateway-token-file` | | Shared bearer token (at least 32 characters and 128 bits of estimated entropy; `openssl rand -hex 32`) gateways present to `GET /api/v1/gateway/killswitch`, `GET /api/v1/gateway/posture`, `POST /api/v1/gateway/budget/{check,usage}` and `GET /api/v1/gateway/directory`. Alone, it serves posture and budgets; budget counters persist in `-data-dir` (`budgets.json`), in memory without one |
| `-gateway-killswitch-token-file`, `-gateway-posture-token-file`, `-gateway-budget-token-file`, `-gateway-directory-token-file`, `-gateway-dlp-token-file` | | Recommended: a dedicated token (same strength rule, not the shared one) that becomes the only token that endpoint accepts and opens nothing else; each also enables its endpoint without `-gateway-token-file`. See [split the gateway token](/halos/guides/operations/#split-the-gateway-token-per-capability-recommended) |
| `-gateway-dlp-tokens-dir` | | Recommended for DLP events: one file per gateway, named for it (`[a-z0-9-]{1,64}`), holding that gateway's own DLP token (same strength rule, unique). Its events are attributed to it and a body naming another gateway is refused; events sent with `-gateway-dlp-token-file` or the shared token are recorded as `gateway:unverified`. Enables the endpoint alone |
| `-posture-max-age` | `45m` | A device whose last `halod` report is older is non-compliant for the [posture gate](/halos/concepts/delivery/#gateway-gates); minimum `1m` |
| `-controller` | off | Run the automated experiment loop. Requires `-clickhouse-url` and `-data-dir` |
| `-interval` (deprecated alias `-controller-interval`) | `5m` | Controller tick interval; minimum `1m` |
| `-clickhouse-url`, `-clickhouse-database`, `-clickhouse-user`, `-clickhouse-password-file` | | Evidence source |
| `-policy-repo-dir` | | **Dedicated** clone the controller opens PRs from (hard-reset to `origin/<base>` before each PR). Must not be or overlap `-policy-dir`. May be the portal's `policyRepoDir` (then console and controller share that clone and its lock; subdir/base must match the portal's). Without it, no PRs are opened |
| `-policy-repo-subdir`, `-policy-repo-base` | (root), `main` | Policy root inside that clone; PR base branch |
| `-forge`, `-forge-base-url` | autodetect | Where PRs/MRs are opened: `gh`, `github` (REST, `GITHUB_TOKEN`/`GH_TOKEN`) or `gitlab` (REST v4, `GITLAB_TOKEN`); default `gitlab` if the clone's origin host names it, else `gh`. `-forge-base-url` sets the GitHub Enterprise Server or self-managed GitLab API root. Also the default for the portal writer (portal `policyForge` / `policyForgeBaseURL` override). [Guide](/halos/guides/gitlab-and-ghes/) |
| `-notify-slack-url-file`, `-notify-webhook-url-file`, `-notify-webhook-secret-file` | | Controller notifications; the secret signs generic webhook bodies (`X-Halo-Timestamp` plus `X-Halo-Signature`, [verification](#verifying-the-webhook-signature)) |
| `-metrics-listen` | off | Address serving `/metrics` (audit export; the controller with `-controller`; the leader lease and database with `-database-url-file`). **Unauthenticated**: keep it internal |
| `-session-ttl`, `-session-idle-timeout` | `12h`, `1h` | Console session absolute lifetime (5m to 168h) and sliding idle timeout (at least 1m, at most `-session-ttl`; `0` disables) |
| `-service-token-max-ttl` | `2160h` (90 days) | Longest lifetime, and the default, of a service-account token (1h to 8760h) |
| `-breakglass-enabled`, `-breakglass-user`, `-breakglass-allowed-cidrs`, `-breakglass-hash-file` | off | Break-glass local admin at `POST /auth/breakglass`. Enabling needs the hash file (from `halo-server breakglass-hash`) and the allowed CIDRs |
| `-workload-key-file` | | ed25519 PKCS#8 PEM private key signing CI and cloud workload credentials from `POST /api/v1/token/exchange` (`halo keys generate --name workload`); empty disables the endpoint |
| `-audit-config` | | Audit log rotation and SIEM export JSON config; needs `-data-dir` or `-database-url-file` |
| `-cloud-webhook-secret-file`, `-cloud-github-token-file`, `-cloud-cursor-token-file`, `-cloud-cursor-user`, `-cloud-github-base-url`, `-cloud-cursor-base-url` | | Cloud agent governance ([ADR-0034](/halos/adr/0034-cloud-agent-governance/)); `-cloud-webhook-secret-file` enables `POST /api/v1/cloud-agents/webhooks/github` |
| `-saml-*` | | SAML 2.0 console login ([ADR-0039](/halos/adr/0039-saml-login/), [guide](/halos/guides/sso-saml/)). Since v0.6.1 |
| `-scim-token-sha256-file` | | Enables [SCIM 2.0 provisioning](/halos/guides/scim-provisioning/) at `/scim/v2`. File with the hex SHA-256 of each accepted SCIM bearer token, one per line (two while rotating; `#` comments allowed). Requires `-data-dir` |
| `-scim-authoritative` | off | The SCIM directory decides who is active and their groups for the console and device endpoints; users it does not list as active are refused. Requires `-scim-token-sha256-file` |
| `-retention-fleet-reports` | `0` (keep forever) | Delete fleet reporters, with their report history, not seen for this long ([ADR-0040](/halos/adr/0040-data-retention-and-erasure/)). Recommended `2160h`. Zero or at least `1h` |
| `-retention-requests` | `0` (keep forever) | Delete access requests this long after they were decided; pending ones are never deleted. Recommended `8760h` |
| `-retention-devices` | `0` (keep forever) | Delete revoked devices this long after their last use and expired ones this long after expiry; active devices are never deleted. Recommended `2160h` |
| `-retention-audit` | `0` (keep forever) | Delete audit entries older than this, never before every SIEM sink delivered them, recording each cut as a chained `audit.retention` entry so `halo audit verify` still passes. With `-data-dir` it deletes whole rotated segments only (set `rotation` in `-audit-config`). Zero or at least `720h`; recommended `9528h` (13 months) |
| `-retention-interval` | `1h` | How often the retention sweep runs; on one replica at a time with `-database-url-file` (lease `maintenance`). Every sweep that removes something is audited as `retention.sweep` |
| `-audit-signing-key-uri` | | **Recommended.** Signs audit checkpoints ([ADR-0041](/halos/adr/0041-signed-audit-chain-heads/)): `file://PATH`, `awskms://KEY?region=R` or `exec:///SIGNER`, as `-killswitch-key-uri`. A checkpoint is a chained `audit.checkpoint` entry with the signed `{seq, head}` of the entry before it, so it reaches every SIEM sink; verify with `halo audit verify --public-key` and `--anchor`. Needs `-data-dir` or `-database-url-file`. Use a dedicated key |
| `-audit-checkpoint-interval` | `5m` | With `-audit-signing-key-uri`: how often a checkpoint is appended when entries arrived since the last one (also at every segment rotation); minimum `1m` |
| `-audit-previous-public-key-files` | | Comma-separated PEM public keys of audit keys `-audit-signing-key-uri` replaced (rotation): checkpoints and vouches they signed keep verifying on the server. Pass the same files as extra `--public-key` to `halo audit verify` |
| `-audit-signing-enable` | `0` (off) | The audit log's current head seq, for **one** start: allow writing the signed `audit.signing.enabled` marker over a log that already holds entries (first-ever enable), or recreating a missing signing record over a signed log after checking it against the SIEM copy. Refused when it is not the head seq at that moment; consumed by its first use; an error is logged on every start while it is set over a signed log. In Helm, pass it once: `--set server.auditSigning.enableAtHead=N` ([ADR-0041](/halos/adr/0041-signed-audit-chain-heads/)) |

`POST /api/v1/users/erase` (admin, a person, never their own data) erases a person's data; see [ADR-0040](/halos/adr/0040-data-retention-and-erasure/) and the [data flow page](/halos/compliance/data-flow-and-pii/#erasure).

`POST /api/v1/experiments/{name}/kill` needs a `reason` (HTTP 422 without one). Kill, unkill, enrollment, session and device revocation and experiment-status PRs fail with HTTP 500 if the audit append fails ([security model](/halos/concepts/security-model/#audit-log)).

Details: [self-service portal](/halos/concepts/self-service-portal/), [API reference](/halos/reference/api/), [experiments](/halos/concepts/experiments/#the-controller-loop).

## `halo-shadow`

Flags: `-policy`, `-listen 127.0.0.1:8090`, `-out pairs.jsonl`, `-pair-key-file`, `-database-url-file` (Postgres pairs and a shared budget instead of `-out`, so several replicas can run; with `-auto-migrate`, `-database-insecure-tls`, `-budget-scope`), `-upstream-headers`, `-budget-usd 50`, `-price-in 3`, `-price-out 15`, `-queue 64`, `-workers 4`, `-retention 720h`, `-metrics-listen` (env `HALO_SHADOW_METRICS_LISTEN`; extra address serving only `GET /metrics` without the token, for Prometheus; empty disables). Environment: `HALO_SHADOW_TOKEN` (required); `HALO_SHADOW_AUTH_HEADER` is refused (use `-upstream-headers`).

`halo-shadow decrypt-pairs [-pair-key-file FILE]... PAIRS.jsonl` is an ops command that decrypts a pair file written with `-pair-key-file` and writes plaintext JSONL to stdout; repeat the flag to supply current and retired keys. With a key given, an unsealed (plaintext) row is refused, because a row anyone with write access could have injected must not pass as sealed; `-allow-plaintext-pairs` reads rows written before sealing was turned on (migration only). `halo-shadow export-pairs -database-url-file FILE` writes every stored pair row (sealed rows as stored) as JSONL for `decrypt-pairs`. **Output of `decrypt-pairs` is plaintext prompts and responses**: handle it accordingly. Details: [shadow traffic](/halos/concepts/shadow-traffic/).
