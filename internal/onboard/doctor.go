package onboard

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dshakes/halos/internal/harness"
	"github.com/dshakes/halos/internal/policy"
	"github.com/dshakes/halos/internal/promote"
)

// Check statuses.
const (
	StatusOK   = "ok"
	StatusSkip = "skip" // optional and absent: informational, never a warning or failure
	StatusWarn = "warn"
	StatusFail = "fail"
)

// Check is one doctor finding. Fix is the exact command or step that resolves
// a warn or fail; it never contains a secret value.
type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Report is the doctor result. OK is false when any check failed.
type Report struct {
	OK          bool         `json:"ok"`
	PolicyDir   string       `json:"policyDir"`
	Checks      []Check      `json:"checks"`
	Harnesses   []Harness    `json:"harnesses"`
	Credentials []Credential `json:"credentials"`
	// Posture is each installed harness's effective sandbox and egress
	// posture on this machine (ADR-0032).
	Posture []harness.Posture `json:"posture,omitempty"`
}

// tools are the non-harness programs the onboarding paths use.
var tools = []struct{ bin, why, fix string }{
	{"git", "policy repo and PRs", "install git: https://git-scm.com/downloads"},
	{"gh", "opening the policy PR (company path)", "install the GitHub CLI: https://cli.github.com, then gh auth login (or --forge github with GITHUB_TOKEN)"},
	{"docker", "halo quickstart and halo eval run", "install Docker Desktop or Docker Engine with Compose v2: https://docs.docker.com/get-docker/"},
	{"npm", "installing codex, gemini-cli, copilot-cli and opencode", "install Node.js 22+: https://nodejs.org"},
	{"halo-proxy", "a local gateway (halo onboard proxy)", "go install github.com/dshakes/halos/cmd/halo-proxy@latest, or the halo-proxy archive from https://github.com/dshakes/halos/releases"},
}

// Doctor checks the machine and the policy repo in dir ("" = skip policy).
func Doctor(ctx context.Context, e Env, dir string) Report {
	r := Report{PolicyDir: dir, Harnesses: Detect(ctx, e), Credentials: Credentials(e)}
	add := func(c Check) { r.Checks = append(r.Checks, c) }

	var org *policy.Org
	pins := map[string]string{}
	if dir != "" {
		org = checkPolicy(dir, add)
		if org != nil {
			for _, p := range org.Profiles {
				for h, s := range p.Harnesses {
					if s.Version != "" {
						pins[h] = s.Version
					}
				}
			}
		}
	}

	installed := 0
	for _, h := range r.Harnesses {
		id := "harness/" + h.Name
		switch {
		case !h.Installed && pins[h.Name] != "":
			add(Check{id, StatusWarn, fmt.Sprintf("%s is pinned to %s by the policy but `%s` is not on PATH", h.Name, pins[h.Name], h.Binary), installFix(h.Name, pins[h.Name], e.GOOS)})
		case !h.Installed:
			add(Check{id, StatusSkip, fmt.Sprintf("%s not installed (optional; `%s` not on PATH)", h.Name, h.Binary), ""})
		case h.Version == "":
			installed++
			add(Check{id, StatusWarn, fmt.Sprintf("%s at %s: %s", h.Name, h.Path, h.Error), installFix(h.Name, pins[h.Name], e.GOOS)})
		case pins[h.Name] != "" && pins[h.Name] != h.Version:
			installed++
			add(Check{id, StatusWarn, fmt.Sprintf("%s %s installed, policy pins %s", h.Name, h.Version, pins[h.Name]), installFix(h.Name, pins[h.Name], e.GOOS)})
		default:
			installed++
			add(Check{id, StatusOK, fmt.Sprintf("%s %s at %s", h.Name, h.Version, h.Path), ""})
		}
	}
	if installed == 0 {
		add(Check{"harnesses", StatusWarn, "no AI coding CLI found on PATH (claude, codex, gemini, copilot, cursor-agent, opencode, grok)",
			installFix("claude-code", "", e.GOOS) + "   # or: " + installFix("codex", "", e.GOOS)})
	}

	checkPosture(e, &r, add)

	forge := policyForge(ctx, e, dir)
	for _, t := range tools {
		if t.bin == "gh" && forge == promote.ForgeGitLab {
			// The policy repo lives on GitLab: merge requests go through the REST
			// API, so the gh CLI is irrelevant and the token is what matters.
			if e.Getenv != nil && e.Getenv("GITLAB_TOKEN") != "" {
				add(Check{"forge/gitlab", StatusOK, "origin is a GitLab host; GITLAB_TOKEN is set (merge requests via the GitLab API)", ""})
			} else {
				add(Check{"forge/gitlab", StatusWarn, "origin is a GitLab host; GITLAB_TOKEN is not set (needed for opening the policy merge request, company path)",
					"export GITLAB_TOKEN=<token with the api scope> and pass --forge gitlab (GitLab API; self-managed: also --forge-base-url https://HOST/api/v4)"})
			}
			continue
		}
		if p, err := e.LookPath(t.bin); err == nil {
			add(Check{"tool/" + t.bin, StatusOK, t.bin + " at " + p, ""})
		} else {
			add(Check{"tool/" + t.bin, StatusWarn, t.bin + " not on PATH (needed for " + t.why + ")", t.fix})
		}
	}

	if org != nil {
		checkCredentials(e, org, add)
		checkGateway(ctx, e, dir, org, add)
	}

	r.OK = true
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			r.OK = false
		}
	}
	return r
}

// policyForge reports which forge the policy repo in dir uses, from its origin
// remote. Anything unreadable or not GitLab is the gh default.
func policyForge(ctx context.Context, e Env, dir string) string {
	if dir == "" || e.Run == nil {
		return promote.ForgeGH
	}
	out, err := e.Run(ctx, "git", "-C", dir, "remote", "get-url", "origin")
	if err != nil {
		return promote.ForgeGH
	}
	rem, err := promote.ParseRemote(string(out))
	if err != nil {
		return promote.ForgeGH
	}
	return promote.DetectForge(rem.Hostname)
}

// envWeakens are environment variables, read by the harness at start, that
// override its managed sandbox or permission settings (FACTS.md).
var envWeakens = []struct {
	harness, env string
	bad          func(string) bool
	why, fix     string
}{
	{"gemini-cli", "GEMINI_SANDBOX", func(v string) bool { return v == "false" || v == "0" }, "turns the Gemini CLI sandbox off (it takes precedence over the system settings file)", "unset GEMINI_SANDBOX in your shell profile"},
	{"gemini-cli", "SANDBOX", func(v string) bool { return v != "" }, "makes Gemini CLI skip its sandbox (it reads SANDBOX as already sandboxed)", "unset SANDBOX in your shell profile"},
	{"opencode", "OPENCODE_PERMISSION", func(v string) bool { return v != "" }, "replaces the managed permission block, including the webfetch and protected-path rules", "unset OPENCODE_PERMISSION in your shell profile"},
	{"codex", "CODEX_HOME", func(v string) bool { return v != "" }, "moves Codex's user config, so the per-user posture check reads the wrong file", "unset CODEX_HOME, or check $CODEX_HOME/config.toml by hand"},
}

// checkPosture reports, per installed harness, the effective sandbox and
// egress posture (managed file + per-user settings + environment).
func checkPosture(e Env, r *Report, add func(Check)) {
	if e.ReadFile == nil {
		return
	}
	for _, h := range r.Harnesses {
		if !h.Installed {
			continue
		}
		p := harness.ReadPosture(h.Name, harness.OS(e.GOOS), e.Home, e.ReadFile)
		for _, w := range envWeakens {
			if w.harness == h.Name && e.Getenv != nil && w.bad(e.Getenv(w.env)) {
				p.Findings = append(p.Findings, harness.Finding{Problem: w.env + " is set: it " + w.why, Fix: w.fix})
			}
		}
		r.Posture = append(r.Posture, p)
		id := "posture/" + h.Name
		add(Check{id, StatusOK, "sandbox: " + p.Sandbox + "; egress: " + p.Egress, ""})
		for _, f := range p.Findings {
			add(Check{id, StatusWarn, f.Problem, f.Fix})
		}
	}
}

func checkPolicy(dir string, add func(Check)) *policy.Org {
	if _, err := os.Stat(filepath.Join(dir, policy.RootFile)); err != nil {
		add(Check{"policy", StatusWarn, fmt.Sprintf("no %s in %s", policy.RootFile, dir),
			"halo onboard local --policy-dir " + dir + " --apply   (or: halo init --policy-dir " + dir + ")"})
		return nil
	}
	org, err := policy.Load(dir)
	if err != nil {
		add(Check{"policy", StatusFail, firstLine(err.Error()), "fix the YAML, then: halo validate --policy-dir " + dir})
		return nil
	}
	var errs []string
	for _, i := range org.Validate() {
		if i.Severity == policy.SeverityError {
			errs = append(errs, i.String())
		}
	}
	if len(errs) > 0 {
		add(Check{"policy", StatusFail, plural(len(errs), "validation error") + ": " + errs[0], "halo validate --policy-dir " + dir})
		return nil
	}
	add(Check{"policy", StatusOK, fmt.Sprintf("org %s: valid, %s", org.Name, plural(len(org.Rings), "ring")), ""})
	return org
}

// checkCredentials reports, per upstream the gateway routes to, whether the
// variable a local halo-proxy would read is set.
func checkCredentials(e Env, org *policy.Org, add func(Check)) {
	if org.Gateway == nil {
		return
	}
	kinds := map[string]bool{}
	for _, u := range org.Gateway.Upstreams {
		kinds[u.Kind] = true
	}
	var ks []string
	for k := range kinds {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		envs := providerEnvs[k]
		if len(envs) == 0 {
			continue
		}
		if anySet(e, envs) {
			add(Check{"credentials/" + k, StatusOK, "one of " + strings.Join(envs, ", ") + " is set (value not shown)", ""})
			continue
		}
		add(Check{"credentials/" + k, StatusWarn, "none of " + strings.Join(envs, ", ") + " is set; a local halo-proxy cannot reach " + k + " and verify will be skipped",
			"export " + envs[0] + "=<your key>   # in your shell; halo never stores or prints it"})
	}
}

func checkGateway(ctx context.Context, e Env, dir string, org *policy.Org, add func(Check)) {
	if org.Gateway == nil || org.Gateway.BaseURL == "" || e.HTTP == nil {
		return
	}
	base := org.Gateway.BaseURL
	code, err := Reachable(ctx, e.HTTP, base)
	if err == nil {
		add(Check{"gateway", StatusOK, fmt.Sprintf("%s answers (HTTP %d)", base, code), ""})
		return
	}
	fix := "point gateway: in halos.yaml at a reachable halo-proxy or Kong, or run one locally: halo onboard proxy --policy-dir " + dir + " --apply"
	if IsLoopback(base) {
		fix = "start the local proxy: halo onboard proxy --policy-dir " + dir + " --apply, then the halo-proxy command it prints"
	}
	add(Check{"gateway", StatusWarn, fmt.Sprintf("%s is not reachable (%s); installing managed config now would point the CLIs at it", base, firstLine(err.Error())), fix})
}

// Reachable reports the HTTP status base answers with; any status counts
// (a gateway answers 401/404 without a token).
func Reachable(ctx context.Context, c *http.Client, base string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// IsLoopback reports whether u's host is localhost or a loopback IP.
func IsLoopback(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	h := p.Hostname()
	return h == "localhost" || h == "::1" || strings.HasPrefix(h, "127.")
}
