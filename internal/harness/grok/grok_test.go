package grok

import (
	"strings"
	"testing"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/dshakes/halos/internal/harness"
	"github.com/dshakes/halos/internal/harness/hutil/hutiltest"
	"github.com/dshakes/halos/internal/policy"
)

func render(mut func(*policy.Profile, *policy.Gateway), os harness.OS) ([]harness.File, []string, error) {
	p, g := hutiltest.Fixture()
	if mut != nil {
		mut(p, g)
	}
	return Adapter{}.Render(p, harness.Context{Gateway: g, Ring: "canary", Release: "sha256:abc", OS: os})
}

// bare renders an empty profile with no gateway.
func bare(mut func(*policy.Profile), os harness.OS) ([]harness.File, []string, error) {
	p := &policy.Profile{Meta: policy.Meta{APIVersion: policy.APIVersion, Kind: policy.KindProfile, Name: "bare"}}
	if mut != nil {
		mut(p)
	}
	return Adapter{}.Render(p, harness.Context{OS: os})
}

func parse(t *testing.T, files []harness.File, path string) map[string]any {
	t.Helper()
	for _, f := range files {
		if f.Path == path {
			var m map[string]any
			if err := toml.Unmarshal(f.Data, &m); err != nil {
				t.Fatalf("%s not toml: %v", path, err)
			}
			return m
		}
	}
	t.Fatalf("no %s in %d files", path, len(files))
	return nil
}

func table(t *testing.T, m map[string]any, keys ...string) map[string]any {
	t.Helper()
	for _, k := range keys {
		next, ok := m[k].(map[string]any)
		if !ok {
			t.Fatalf("no table %q in %v", k, m)
		}
		m = next
	}
	return m
}

func TestGoldenAndSemantics(t *testing.T) {
	files, warns, err := render(nil, harness.Linux)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 || files[0].Path != managedConfigPath || files[1].Path != requirementsPath || files[2].Path != instructionsPath {
		t.Fatalf("files = %v", files)
	}
	for _, f := range files {
		hutiltest.Golden(t, f.Path[strings.LastIndex(f.Path, "/")+1:], f.Data)
	}
	// The same release on macOS: /etc/grok is read there too, so the bytes are identical.
	mac, _, err := render(nil, harness.Darwin)
	if err != nil || len(mac) != len(files) {
		t.Fatalf("darwin: %v %v", mac, err)
	}
	for i := range mac {
		if mac[i].Path != files[i].Path || string(mac[i].Data) != string(files[i].Data) {
			t.Errorf("darwin %s differs from linux", mac[i].Path)
		}
	}

	all := strings.Join(warns, "\n")
	for _, want := range []string{
		`"mcp.tools.allow"`, `"mcp.auth"`, `"telemetry.attributes"`, `"egress.allowedDomains"`, `"env"`,
		`"extensions.blockedMarketplaces"`, `"extensions.plugins.enabled"`, `"extensions.outputStyle"`, `"extensions.skills.pluginOnly"`,
		`permissions.mode "acceptEdits" has no ui.permission_mode value`, `"off" mapped to the workspace profile`,
		`marketplace source "hostPattern"`, `marketplace ref "v1"`, "login api", "no halo.ring or halo.release attributes",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing warning %q in\n%s", want, all)
		}
	}

	req := parse(t, files, requirementsPath)
	ui := table(t, req, "ui")
	if ui["disable_bypass_permissions_mode"] != true || ui["yolo"] != false {
		t.Errorf("always-approve lock: ui = %v", ui)
	}
	if _, ok := ui["permission_mode"]; ok {
		t.Errorf("acceptEdits has no ui.permission_mode value, yet ui = %v", ui)
	}
	if sb := table(t, req, "sandbox"); sb["profile"] != "workspace" || sb["auto_allow_bash"] != false {
		t.Errorf("sandbox = %v", sb)
	}
	models := table(t, req, "models")
	if models["default"] != "halo-sonnet" || len(models["allowed_models"].([]any)) != 2 {
		t.Errorf("models = %v", models)
	}
	m := table(t, req, "model", "halo-sonnet")
	if m["base_url"] != "https://gw.example.com/v1" || m["api_backend"] != "responses" || m["env_key"] != "HALO_GATEWAY_TOKEN" {
		t.Errorf("model.halo-sonnet = %v", m)
	}
	if h := table(t, m, "extra_headers"); h["x-halo-ring"] != "canary" || h["x-halo-release"] != "sha256:abc" {
		t.Errorf("extra_headers = %v", h)
	}
	if tel := table(t, req, "telemetry"); tel["otel_protocol"] != "grpc" || tel["otel_log_user_prompts"] != true ||
		tel["otel_log_assistant_responses"] != false || tel["otel_log_tool_content"] != false || tel["otel_endpoint"] != "https://otel.example.com:4317" {
		t.Errorf("telemetry = %v", tel)
	}
	if req["allow_managed_hooks_only"] != true || req["allow_managed_mcp_servers_only"] != true {
		t.Errorf("managed-only pins: %v", req)
	}
	if a := req["allowed_mcp_servers"].([]any); len(a) != 3 {
		t.Errorf("allowed_mcp_servers = %v", a)
	}
	if string(files[2].Data) != "Be careful.\n" || table(t, req, "paths")["extra_rule_dirs"].([]any)[0] != rulesDir {
		t.Errorf("instructions: %q %v", files[2].Data, req["paths"])
	}
	if _, ok := table(t, parse(t, files, managedConfigPath), "mcp_servers", "lint")["args"]; !ok {
		t.Error("stdio server args not rendered")
	}
}

// Invariant 1: the always-approve lock is rendered whatever the profile says,
// and no value that turns always-approve or the unsandboxed profile on is.
func TestLockAlwaysRendered(t *testing.T) {
	for name, mut := range map[string]func(*policy.Profile){
		"empty":                   nil,
		"disableBypass false":     func(p *policy.Profile) { p.Permissions.DisableBypass = false },
		"mode auto":               func(p *policy.Profile) { p.Permissions.Mode = "auto" },
		"sandbox off":             func(p *policy.Profile) { p.Permissions.Sandbox = "off" },
		"sandbox workspace-write": func(p *policy.Profile) { p.Permissions.Sandbox = "workspace-write" },
		"sandbox read-only":       func(p *policy.Profile) { p.Permissions.Sandbox = "read-only" },
		"version pin":             func(p *policy.Profile) { p.Harnesses = map[string]policy.HarnessSpec{name: {Version: "2.0.21"}} },
	} {
		for _, os := range []harness.OS{harness.Linux, harness.Darwin} {
			files, _, err := bare(mut, os)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			req := parse(t, files, requirementsPath)
			ui := table(t, req, "ui")
			if ui["disable_bypass_permissions_mode"] != true || ui["yolo"] != false {
				t.Errorf("%s/%s: ui = %v", name, os, ui)
			}
			for _, f := range files {
				for _, bad := range []string{"always-approve", "bypassPermissions", "yolo = true", `profile = "off"`, "devbox"} {
					if strings.Contains(string(f.Data), bad) {
						t.Errorf("%s/%s %s contains %q", name, os, f.Path, bad)
					}
				}
			}
		}
	}
}

// Invariant 2: a profile field Grok Build cannot express yields a warning that
// names it, and nothing is rendered for it.
func TestUnsupportedFieldsWarn(t *testing.T) {
	tests := []struct {
		field string
		mut   func(*policy.Profile)
		key   string // a key that must NOT appear in any rendered file
	}{
		{"mcp.tools.allow", func(p *policy.Profile) {
			p.MCP.Servers = []policy.MCPServer{{Name: "a", URL: "https://a.example", Tools: policy.MCPTools{Allow: []string{"x"}}}}
		}, "enabled_tools"},
		{"mcp.auth", func(p *policy.Profile) {
			p.MCP.Servers = []policy.MCPServer{{Name: "a", URL: "https://a.example", Auth: policy.MCPAuth{Mode: policy.MCPAuthHalos}}}
		}, "bearer_token"},
		{"telemetry.attributes", func(p *policy.Profile) { p.Telemetry.Attributes = map[string]string{"team": "x"} }, "team"},
		{"egress.allowedDomains", func(p *policy.Profile) { p.Egress.AllowedDomains = []string{"example.com"} }, "example.com"},
		{"egress.default", func(p *policy.Profile) { p.Egress.Default = policy.EgressDeny }, "deny"},
		{"egress.deniedDomains", func(p *policy.Profile) { p.Egress.DeniedDomains = []string{"evil.example"} }, "evil.example"},
		{"egress.presets", func(p *policy.Profile) { p.Egress.Presets = []string{"vcs"} }, "github"},
		{"sandbox.writableRoots", func(p *policy.Profile) { p.Sandbox.WritableRoots = []string{"/opt/cache"} }, "/opt/cache"},
		{"sandbox.protectedPaths", func(p *policy.Profile) { p.Sandbox.ProtectedPaths = []string{"~/.ssh"} }, ".ssh"},
		{"env", func(p *policy.Profile) { p.Env = map[string]string{"FOO": "bar-value"} }, "bar-value"},
		{"extensions.blockedMarketplaces", func(p *policy.Profile) {
			p.Extensions.BlockedMarketplaces = []policy.Marketplace{{Source: policy.MarketplaceGitHub, Repo: "evil/plugins"}}
		}, "evil/plugins"},
		{"extensions.plugins.enabled", func(p *policy.Profile) { p.Extensions.Plugins.Enabled = []string{"fmt@acme"} }, "fmt@acme"},
		{"extensions.plugins.blocked", func(p *policy.Profile) { p.Extensions.Plugins.Blocked = []string{"bad@acme"} }, "bad@acme"},
		{"extensions.skills.pluginOnly", func(p *policy.Profile) { p.Extensions.Skills.PluginOnly = true }, "plugin_only"},
		{"extensions.subagents.pluginOnly", func(p *policy.Profile) { p.Extensions.Subagents.PluginOnly = true }, "plugin_only"},
		{"extensions.outputStyle", func(p *policy.Profile) { p.Extensions.OutputStyle = "Explanatory" }, "Explanatory"},
		{"extensions.artifacts", func(p *policy.Profile) { p.Extensions.Artifacts = []string{"a-skill"} }, "a-skill"},
	}
	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			files, warns, err := bare(tt.mut, harness.Linux)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(warns, "\n"), `profile field "`+tt.field+`" is not supported`) {
				t.Errorf("no warning for %s in %v", tt.field, warns)
			}
			for _, f := range files {
				if strings.Contains(string(f.Data), tt.key) {
					t.Errorf("%s rendered %q for the unsupported field:\n%s", f.Path, tt.key, f.Data)
				}
			}
		})
	}
}

func TestPartialSupportWarns(t *testing.T) {
	tests := []struct {
		name string
		mut  func(*policy.Profile)
		want string
	}{
		{"plan mode", func(p *policy.Profile) { p.Permissions.Mode = "plan" }, `permissions.mode "plan" has no ui.permission_mode value`},
		{"acceptEdits mode", func(p *policy.Profile) { p.Permissions.Mode = "acceptEdits" }, `permissions.mode "acceptEdits" has no ui.permission_mode value`},
		{"default mode is only a default", func(p *policy.Profile) { p.Permissions.Mode = "default" }, "only always-approve is locked"},
		{"sandbox off", func(p *policy.Profile) { p.Permissions.Sandbox = "off" }, `mapped to the workspace profile`},
		{"sandbox required", func(p *policy.Profile) { p.Permissions.SandboxRequired = true }, "sandboxRequired cannot be enforced"},
		{"allowed without enforce", func(p *policy.Profile) { p.Models.Allowed = []string{"m1"} }, "has no hide-only mode"},
		{"no gateway", nil, "no gateway configured"},
		{"statusline", func(p *policy.Profile) { p.Extensions.StatusLine = policy.StatusLine{Command: "/opt/s.sh"} }, ""},
		{"git marketplace ref", func(p *policy.Profile) {
			p.Extensions.Marketplaces = []policy.Marketplace{{Source: policy.MarketplaceGit, URL: "https://git.example/x.git", Ref: "main"}}
		}, `marketplace ref "main"`},
		{"only inexpressible marketplaces", func(p *policy.Profile) {
			p.Extensions.Marketplaces = []policy.Marketplace{{Source: policy.MarketplaceURL, URL: "https://x/marketplace.json"}}
		}, "marketplace restriction not rendered"},
		{"login api", func(p *policy.Profile) { p.Login = policy.LoginAPI }, "refuses grok login"},
		{"telemetry", func(p *policy.Profile) { p.Telemetry.Enabled = true }, "no halo.ring or halo.release attributes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, warns, err := bare(tt.mut, harness.Linux)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(warns, "\n"), tt.want) {
				t.Errorf("want warning %q in %v", tt.want, warns)
			}
		})
	}
}

func TestWindowsRendersNothing(t *testing.T) {
	files, warns, err := render(nil, harness.Windows)
	if err != nil || len(files) != 0 {
		t.Fatalf("windows: files=%v err=%v", files, err)
	}
	if !strings.Contains(strings.Join(warns, "\n"), "Windows has no system-wide config directory") {
		t.Errorf("no Windows warning in %v", warns)
	}
}

func TestErrors(t *testing.T) {
	for name, mut := range map[string]func(*policy.Profile, *policy.Gateway){
		"protocol":       func(_ *policy.Profile, g *policy.Gateway) { g.Protocols[name] = "anthropic-messages" },
		"mode":           func(p *policy.Profile, _ *policy.Gateway) { p.Permissions.Mode = "bypassPermissions" },
		"unknown mode":   func(p *policy.Profile, _ *policy.Gateway) { p.Permissions.Mode = "bogus" },
		"sandbox":        func(p *policy.Profile, _ *policy.Gateway) { p.Permissions.Sandbox = "danger-full-access" },
		"mcp":            func(p *policy.Profile, _ *policy.Gateway) { p.MCP.Servers[1].Command = nil },
		"telemetry wire": func(p *policy.Profile, _ *policy.Gateway) { p.Telemetry.Protocol = "http/json" },
	} {
		if _, _, err := render(mut, harness.Linux); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestVersionPin(t *testing.T) {
	files, _, err := bare(func(p *policy.Profile) { p.Harnesses = map[string]policy.HarnessSpec{name: {Version: "2.0.21"}} }, harness.Linux)
	if err != nil {
		t.Fatal(err)
	}
	cli := table(t, parse(t, files, requirementsPath), "cli")
	if cli["required_minimum_version"] != "2.0.21" || cli["required_maximum_version"] != "2.0.21" || cli["auto_update"] != false {
		t.Errorf("cli = %v", cli)
	}
	files, _, _ = bare(nil, harness.Linux)
	if _, ok := parse(t, files, requirementsPath)["cli"]; ok {
		t.Error("cli table rendered without a version pin")
	}
}

// The allowlist matches identity (URL or whole argv), not the server name, and
// is rendered only when the profile makes MCP managed-only.
func TestMCPAllowlist(t *testing.T) {
	servers := []policy.MCPServer{
		{Name: "docs", URL: "https://mcp.example.com/docs"},
		{Name: "lint", Command: []string{"npx", "-y", "lint-mcp"}, Tools: policy.MCPTools{Deny: []string{"rm"}}},
	}
	files, _, err := bare(func(p *policy.Profile) { p.MCP.Servers = servers; p.MCP.Denied = []string{"filesystem"} }, harness.Linux)
	if err != nil {
		t.Fatal(err)
	}
	req := parse(t, files, requirementsPath)
	for _, k := range []string{"allowed_mcp_servers", "allow_managed_mcp_servers_only"} {
		if _, ok := req[k]; ok {
			t.Errorf("%s rendered without mcp.managedOnly", k)
		}
	}
	if d := req["denied_mcp_servers"].([]any); len(d) != 1 || d[0].(map[string]any)["server_name"] != "filesystem" {
		t.Errorf("denied_mcp_servers = %v", d)
	}
	if tools := table(t, req, "disabled_mcp_tools"); tools["lint"].([]any)[0] != "rm" {
		t.Errorf("disabled_mcp_tools = %v", tools)
	}
	files, _, err = bare(func(p *policy.Profile) { p.MCP.Servers = servers; p.MCP.ManagedOnly = true }, harness.Linux)
	if err != nil {
		t.Fatal(err)
	}
	req = parse(t, files, requirementsPath)
	allow := req["allowed_mcp_servers"].([]any)
	if len(allow) != 2 || allow[0].(map[string]any)["server_url"] != "https://mcp.example.com/docs" ||
		len(allow[1].(map[string]any)["server_command"].([]any)) != 3 || req["allow_managed_mcp_servers_only"] != true {
		t.Errorf("allowlist = %v", req)
	}
	// managedOnly with no server of ours: lockdown without an (empty) allow list.
	files, _, err = bare(func(p *policy.Profile) { p.MCP.ManagedOnly = true }, harness.Linux)
	if err != nil {
		t.Fatal(err)
	}
	req = parse(t, files, requirementsPath)
	if _, ok := req["allowed_mcp_servers"]; ok || req["allow_managed_mcp_servers_only"] != true {
		t.Errorf("managedOnly without servers: %v", req)
	}
}

func TestExtensionsAndLogin(t *testing.T) {
	files, _, err := bare(func(p *policy.Profile) {
		p.Extensions.Marketplaces = []policy.Marketplace{
			{Source: policy.MarketplaceGitHub, Repo: "acme/plugins"}, {Source: policy.MarketplaceGit, URL: "https://git.example/x.git"}}
		p.Extensions.Skills.Deny = []string{"deploy"}
		p.Extensions.Subagents.Deny = []string{"Explore"}
		p.Extensions.StatusLine = policy.StatusLine{Command: "/opt/s.sh", Padding: 2}
		p.Hooks.Hooks = []policy.Hook{{Event: "PreToolUse", Matcher: "Bash", Command: "/opt/a.sh"}, {Event: "PreToolUse", Command: "/opt/b.sh"}}
		p.Login = policy.LoginSubscription
	}, harness.Linux)
	if err != nil {
		t.Fatal(err)
	}
	req := parse(t, files, requirementsPath)
	if m := req["strict_known_marketplaces"].([]any); len(m) != 2 || m[0].(map[string]any)["repo"] != "acme/plugins" || m[1].(map[string]any)["source"] != "git" {
		t.Errorf("strict_known_marketplaces = %v", m)
	}
	if table(t, req, "skills")["disabled"].([]any)[0] != "deploy" || table(t, req, "subagents", "toggle")["Explore"] != false {
		t.Errorf("skills/subagents = %v %v", req["skills"], req["subagents"])
	}
	if sl := table(t, req, "ui", "status_line"); sl["type"] != "command" || sl["command"] != "/opt/s.sh" || sl["padding"] != int64(2) {
		t.Errorf("status_line = %v", sl)
	}
	if h := req["hooks"].(map[string]any)["PreToolUse"].([]any); len(h) != 2 || h[0].(map[string]any)["matcher"] != "Bash" {
		t.Errorf("hooks = %v", req["hooks"])
	}
	if table(t, req, "grok_com_config")["disable_api_key_auth"] != true {
		t.Errorf("grok_com_config = %v", req["grok_com_config"])
	}
}

// With an external gateway the client sends the route's provider model id.
func TestExternalGatewayModelID(t *testing.T) {
	files, _, err := render(func(p *policy.Profile, g *policy.Gateway) {
		g.Engine = policy.EngineExternal
		g.Models = map[string]policy.ModelRoute{"halo-sonnet": {Upstream: "u", Model: "claude-sonnet-5-5"}, "halo-haiku": {Upstream: "u", Model: "claude-haiku-4-5"}}
	}, harness.Linux)
	if err != nil {
		t.Fatal(err)
	}
	req := parse(t, files, requirementsPath)
	if table(t, req, "models")["default"] != "claude-sonnet-5-5" {
		t.Errorf("models = %v", req["models"])
	}
	table(t, req, "model", "claude-haiku-4-5")
}

func TestInstall(t *testing.T) {
	if got := (Adapter{}).InstallCommand("2.0.21", harness.Linux); got != "curl -fsSL https://x.ai/cli/install.sh | bash -s 2.0.21" {
		t.Error(got)
	}
	if got := (Adapter{}).InstallCommand("2.0.21", harness.Windows); got != `$env:GROK_VERSION="2.0.21"; irm https://x.ai/cli/install.ps1 | iex` {
		t.Error(got)
	}
}

// ui.permission_mode and auto_mode.enabled come from permissions.mode and from
// nothing else. Auto is the classifier-gated review mode (user guide
// 22-permissions-and-safety.md, "Auto-review mode"), not always-approve; both
// keys are `yes` (not `pin`) in the config reference, and the warning must say
// a developer can still change them.
func TestPermissionModeKeys(t *testing.T) {
	tests := []struct {
		mode     string
		wantMode any
		wantAuto bool
		wantWarn string
	}{
		{"", nil, false, ""},
		{"default", "default", false, "not pins"},
		{"auto", "auto", true, "Auto is classifier-gated review, not approval of every call"},
		{"acceptEdits", nil, false, "not rendered"},
		{"plan", nil, false, "not rendered"},
	}
	for _, tt := range tests {
		t.Run("mode="+tt.mode, func(t *testing.T) {
			// Fixture sets every other field, so nothing else may emit the keys.
			files, warns, err := render(func(p *policy.Profile, _ *policy.Gateway) { p.Permissions.Mode = tt.mode }, harness.Linux)
			if err != nil {
				t.Fatal(err)
			}
			req := parse(t, files, requirementsPath)
			if got := table(t, req, "ui")["permission_mode"]; got != tt.wantMode {
				t.Errorf("ui.permission_mode = %v, want %v", got, tt.wantMode)
			}
			am, has := req["auto_mode"].(map[string]any)
			if has != tt.wantAuto || (has && am["enabled"] != true) {
				t.Errorf("auto_mode = %v, want present=%v", req["auto_mode"], tt.wantAuto)
			}
			for _, f := range files {
				if f.Path != requirementsPath && strings.Contains(string(f.Data), "auto_mode") {
					t.Errorf("%s carries auto_mode", f.Path)
				}
			}
			all := strings.Join(warns, "\n")
			if tt.wantWarn != "" && !strings.Contains(all, tt.wantWarn) {
				t.Errorf("missing %q in\n%s", tt.wantWarn, all)
			}
			if tt.wantMode == nil && strings.Contains(all, "is rendered as ui.permission_mode") {
				t.Errorf("warns about a rendered mode that is not rendered:\n%s", all)
			}
		})
	}
	if _, _, err := render(func(p *policy.Profile, _ *policy.Gateway) { p.Permissions.Mode = "always-approve" }, harness.Linux); err == nil {
		t.Error("always-approve was accepted")
	}
}
