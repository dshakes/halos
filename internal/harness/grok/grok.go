// Package grok renders xAI Grok Build admin configuration.
package grok

import (
	"fmt"
	"slices"
	"strings"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/dshakes/halos/internal/harness"
	"github.com/dshakes/halos/internal/harness/hutil"
	"github.com/dshakes/halos/internal/policy"
)

const name = "grok-build"

func init() { harness.Register(Adapter{}) }

// Adapter implements harness.Adapter for Grok Build (binary grok).
type Adapter struct{}

func (Adapter) Name() string { return name }

// Meta implements harness.Describer. xAI publishes no checksum, so the
// installer hashes the versioned binary at release build (release.grok).
// No User-Agent prefix is documented.
func (Adapter) Meta() harness.Meta {
	return harness.Meta{Binary: "grok", Installer: harness.InstallerGrokDownload,
		ManagedDirs: map[harness.OS][]string{harness.Darwin: {configDir}, harness.Linux: {configDir}}}
}

func (Adapter) Capabilities() []harness.Capability {
	return []harness.Capability{
		harness.CapVersionPin, // cli.required_minimum_version / required_maximum_version
		harness.CapModelLock,  // models.default and models.allowed_models pins
		harness.CapGateway, harness.CapHeaders,
		harness.CapTelemetry,
		harness.CapMCPAllowlist,
		harness.CapHooksLock,
		harness.CapPermissions,
		harness.CapInstructions, // paths.extra_rule_dirs
		harness.CapExtensions,   // partial: marketplace allowlist, skill and subagent deny, status line
		harness.CapSandbox,      // sandbox.profile pin; no writable roots or protected paths
	}
}

// InstallCommand is the documented exact-version install
// (https://github.com/xai-org/grok-build, user guide 01-getting-started.md).
func (Adapter) InstallCommand(version string, os harness.OS) string {
	if os == harness.Windows {
		return `$env:GROK_VERSION="` + version + `"; irm https://x.ai/cli/install.ps1 | iex`
	}
	return "curl -fsSL https://x.ai/cli/install.sh | bash -s " + version
}

// Paths verified in internal/harness/FACTS.md. Grok Build reads a system-wide
// directory on Unix only (paths.rs system_config_dir: /etc/grok, None on
// Windows), so nothing is rendered for Windows.
const (
	configDir         = "/etc/grok"
	managedConfigPath = configDir + "/managed_config.toml"
	requirementsPath  = configDir + "/requirements.toml"
	rulesDir          = configDir + "/rules"
	instructionsPath  = rulesDir + "/halos-instructions.md"
)

func (Adapter) Render(p *policy.Profile, c harness.Context) ([]harness.File, []string, error) {
	warns := hutil.WarnUnsupported(name, p,
		"models.default", "models.allowed", "models.enforce", "permissions.mode", "permissions.allow", "permissions.deny", "permissions.ask",
		"permissions.disableBypass", "permissions.sandbox", "mcp.managedOnly", "mcp.servers", "mcp.denied", "mcp.tools.deny",
		"hooks.managedOnly", "hooks.items", "telemetry.enabled", "telemetry.logPrompts", "instructions",
		"extensions.marketplaces", "extensions.skills.deny", "extensions.subagents.deny", "extensions.statusLine", "login")
	win := c.OS == harness.Windows
	if win {
		warns = append(warns, name+": Windows has no system-wide config directory (Grok Build reads /etc/grok on Unix only); nothing is rendered, so no part of this profile, including the always-approve lock, applies there")
	}
	if p.Permissions.SandboxRequired {
		warns = append(warns, name+": permissions.sandboxRequired cannot be enforced: Grok Build logs a warning and runs unsandboxed when a built-in sandbox profile cannot be applied")
	}

	// cfg is managed_config.toml: defaults a developer's own config.toml can
	// change. req is requirements.toml: admin keys that clamp every config file.
	cfg := map[string]any{}
	req := map[string]any{}
	// Always-approve is locked off wherever the vendor provides a lock: the
	// current key, plus the legacy [ui] yolo = false pin that older builds read.
	ui := map[string]any{"disable_bypass_permissions_mode": true, "yolo": false}
	req["ui"] = ui

	// Version: Grok Build refuses to start outside its required bounds.
	if v := p.Harnesses[name].Version; v != "" {
		req["cli"] = map[string]any{"required_minimum_version": v, "required_maximum_version": v, "auto_update": false}
	}

	// Models and gateway. A pinned model must exist in the catalog, so with a
	// gateway each selected model is defined as a [model.<id>] entry that points
	// at it; the entry lives in requirements.toml so a user's own [model.<id>]
	// cannot redirect it.
	def := hutil.ClientModel(c, hutil.Model(p, name))
	var allowed []string
	for _, a := range p.Models.Allowed {
		allowed = append(allowed, hutil.ClientModel(c, a))
	}
	if models := map[string]any{}; def != "" || len(allowed) > 0 {
		if def != "" {
			models["default"] = def
		}
		if len(allowed) > 0 {
			models["allowed_models"] = allowed
			if !p.Models.Enforce {
				warns = append(warns, name+": models.allowed is rendered as models.allowed_models, which Grok Build enforces (the picker, the default and -m); it has no hide-only mode")
			}
		}
		req["models"] = models
	}
	if g := c.Gateway; g != nil {
		if proto := hutil.Protocol(g, name, "openai-responses"); proto != "openai-responses" {
			return nil, nil, fmt.Errorf("grok-build: unsupported gateway protocol %q", proto)
		}
		hdr := map[string]any{}
		if c.Ring != "" {
			hdr["x-halo-ring"] = c.Ring
		}
		if c.Release != "" {
			hdr["x-halo-release"] = c.Release
		}
		entries := map[string]any{}
		for _, id := range append([]string{def}, allowed...) {
			if id == "" {
				continue
			}
			e := map[string]any{
				"model":       id,
				"base_url":    strings.TrimRight(g.BaseURL, "/") + "/v1",
				"api_backend": "responses",
				"env_key":     "HALO_GATEWAY_TOKEN",
			}
			if len(hdr) > 0 {
				e["extra_headers"] = hdr
			}
			entries[id] = e
		}
		if len(entries) > 0 {
			req["model"] = entries
		} else {
			warns = append(warns, name+": a gateway is configured but the profile selects no model (models.default, models.allowed); no model is routed through Halos")
		}
	} else {
		warns = append(warns, name+": no gateway configured; traffic is not routed through Halos")
	}

	// Permissions. ui.permission_mode is a default (Grok documents it as
	// switchable); the lock above is what holds always-approve off.
	switch m := p.Permissions.Mode; m {
	case "":
	case "default", "auto":
		ui["permission_mode"] = m
		if m == "auto" {
			req["auto_mode"] = map[string]any{"enabled": true}
		}
		warns = append(warns, fmt.Sprintf("grok-build: permissions.mode %q is rendered as ui.permission_mode (and auto_mode.enabled for auto); both are requirements keys that are not pins, so a developer can switch modes in a session or with --permission-mode; only always-approve is locked. Auto is classifier-gated review, not approval of every call", m))
	case "acceptEdits", "plan":
		warns = append(warns, fmt.Sprintf("grok-build: permissions.mode %q has no ui.permission_mode value (default | ask | auto | always-approve); not rendered", m))
	default:
		return nil, nil, fmt.Errorf("grok-build: unknown permissions.mode %q", m)
	}
	if perm := map[string]any{}; len(p.Permissions.Allow)+len(p.Permissions.Deny)+len(p.Permissions.Ask) > 0 {
		for k, v := range map[string][]string{"allow": p.Permissions.Allow, "deny": p.Permissions.Deny, "ask": p.Permissions.Ask} {
			if len(v) > 0 {
				perm[k] = v
			}
		}
		req["permission"] = perm
	}
	sandbox := ""
	switch s := p.Permissions.Sandbox; s {
	case "":
	case "read-only":
		sandbox = "read-only"
	case "workspace-write":
		sandbox = "workspace"
	case "off":
		sandbox = "workspace" // never emit sandbox profile off
		warns = append(warns, `grok-build: permissions.sandbox "off" mapped to the workspace profile; an unsandboxed profile is never emitted`)
	default:
		return nil, nil, fmt.Errorf("grok-build: unknown permissions.sandbox %q", s)
	}
	if sandbox != "" {
		// auto_allow_bash would skip bash prompts under any sandbox profile.
		req["sandbox"] = map[string]any{"profile": sandbox, "auto_allow_bash": false}
	}

	// MCP: definitions are defaults in managed_config.toml. The allowlist matches
	// identity (URL, or the whole argv) rather than name, so a user's own server
	// of the same name does not pass.
	if len(p.MCP.Servers) > 0 {
		servers := map[string]any{}
		for _, sv := range p.MCP.Servers {
			e := map[string]any{}
			switch {
			case sv.URL != "":
				e["url"] = sv.URL
				if len(sv.Headers) > 0 {
					e["headers"] = sv.Headers
				}
			case len(sv.Command) > 0:
				e["command"] = sv.Command[0]
				if len(sv.Command) > 1 {
					e["args"] = sv.Command[1:]
				}
			default:
				return nil, nil, fmt.Errorf("grok-build: mcp server %q has neither url nor command", sv.Name)
			}
			servers[sv.Name] = e
		}
		cfg["mcp_servers"] = servers
	}
	if p.MCP.ManagedOnly {
		var allow []map[string]any
		for _, sv := range p.MCP.Servers {
			if sv.URL != "" {
				allow = append(allow, map[string]any{"server_url": sv.URL})
			} else {
				allow = append(allow, map[string]any{"server_command": sv.Command})
			}
		}
		if len(allow) > 0 {
			req["allowed_mcp_servers"] = allow
		}
		req["allow_managed_mcp_servers_only"] = true
	}
	if len(p.MCP.Denied) > 0 {
		var deny []map[string]any
		for _, n := range p.MCP.Denied {
			deny = append(deny, map[string]any{"server_name": n})
		}
		req["denied_mcp_servers"] = deny
	}
	if tools := map[string][]string{}; slices.ContainsFunc(p.MCP.Servers, func(s policy.MCPServer) bool { return len(s.Tools.Deny) > 0 }) {
		for _, sv := range p.MCP.Servers {
			if len(sv.Tools.Deny) > 0 {
				tools[sv.Name] = sv.Tools.Deny
			}
		}
		req["disabled_mcp_tools"] = tools
	}

	// Hooks in /etc/grok files are enforced (cannot be disabled by the user).
	if len(p.Hooks.Hooks) > 0 {
		byEvent := map[string][]map[string]any{}
		for _, h := range p.Hooks.Hooks {
			grp := map[string]any{"hooks": []map[string]any{{"type": "command", "command": h.Command}}}
			if h.Matcher != "" {
				grp["matcher"] = h.Matcher
			}
			byEvent[h.Event] = append(byEvent[h.Event], grp)
		}
		req["hooks"] = byEvent
	}
	if p.Hooks.ManagedOnly {
		req["allow_managed_hooks_only"] = true
	}

	// Telemetry: every present [telemetry] otel_* key in requirements.toml is a
	// pin. Omitted content gates default off once any is pinned; the two
	// siblings are pinned off explicitly so that does not rest on that rule.
	if t := p.Telemetry; t.Enabled {
		tel := map[string]any{
			"otel_enabled":                 true,
			"otel_metrics_exporter":        "otlp",
			"otel_logs_exporter":           "otlp",
			"otel_log_user_prompts":        t.LogPrompts,
			"otel_log_assistant_responses": false,
			"otel_log_tool_content":        false,
		}
		if t.OTLPEndpoint != "" {
			tel["otel_endpoint"] = t.OTLPEndpoint
		}
		switch t.Protocol {
		case "":
		case "grpc", "http/protobuf":
			tel["otel_protocol"] = t.Protocol
		default:
			return nil, nil, fmt.Errorf("grok-build: unsupported telemetry protocol %q (grpc, http/protobuf)", t.Protocol)
		}
		req["telemetry"] = tel
		// Grok Build ignores OTEL_RESOURCE_ATTRIBUTES (its resource is a fixed set).
		warns = append(warns, name+": telemetry carries no halo.ring or halo.release attributes: Grok Build has no resource-attribute setting and ignores OTEL_RESOURCE_ATTRIBUTES")
	}

	// Extensions.
	if len(p.Extensions.Marketplaces) > 0 {
		var allow []map[string]any
		for _, m := range p.Extensions.Marketplaces {
			switch m.Source {
			case policy.MarketplaceGitHub:
				allow = append(allow, map[string]any{"source": "github", "repo": m.Repo})
			case policy.MarketplaceGit:
				allow = append(allow, map[string]any{"source": "git", "url": m.URL})
			default:
				warns = append(warns, fmt.Sprintf("grok-build: marketplace source %q has no strict_known_marketplaces equivalent (git and github only); not rendered", m.Source))
				continue
			}
			if m.Ref != "" {
				warns = append(warns, fmt.Sprintf("grok-build: marketplace ref %q is not part of Grok Build's allowlist identity; the whole repository is allowed", m.Ref))
			}
		}
		// A present but empty list refuses every marketplace; render it only with an entry.
		if len(allow) > 0 {
			req["strict_known_marketplaces"] = allow
		} else {
			warns = append(warns, name+": no extensions.marketplaces entry is expressible in strict_known_marketplaces; marketplace restriction not rendered")
		}
	}
	if d := p.Extensions.Skills.Deny; len(d) > 0 {
		req["skills"] = map[string]any{"disabled": d}
	}
	if d := p.Extensions.Subagents.Deny; len(d) > 0 {
		toggle := map[string]any{}
		for _, n := range d {
			toggle[n] = false
		}
		req["subagents"] = map[string]any{"toggle": toggle}
	}
	if s := p.Extensions.StatusLine; s.Command != "" {
		sl := map[string]any{"type": "command", "command": s.Command}
		if s.Padding > 0 {
			sl["padding"] = s.Padding
		}
		ui["status_line"] = sl
	}

	// Instructions: an absolute rules directory, loaded in every project.
	if p.Instructions != "" {
		req["paths"] = map[string]any{"extra_rule_dirs": []string{rulesDir}}
	}

	// Login: disable_api_key_auth forces interactive login; BYOK endpoints (the
	// gateway) keep working. Grok documents no key that refuses interactive login.
	switch p.Login {
	case policy.LoginSubscription:
		req["grok_com_config"] = map[string]any{"disable_api_key_auth": true}
	case policy.LoginAPI:
		req["grok_com_config"] = map[string]any{"preferred_method": "api_key"}
		warns = append(warns, name+": login api is rendered as preferred_method = api_key, which picks the method for automatic sign-in; Grok Build documents no setting that refuses grok login")
	}

	hutil.DeepMerge(cfg, p.Harnesses[name].Overrides)
	cd, err := toml.Marshal(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("grok-build: encode managed_config.toml: %w", err)
	}
	rd, err := toml.Marshal(req)
	if err != nil {
		return nil, nil, fmt.Errorf("grok-build: encode requirements.toml: %w", err)
	}
	var files []harness.File
	if len(cfg) > 0 {
		files = append(files, harness.File{Path: managedConfigPath, Mode: 0o644, Data: cd})
	}
	files = append(files, harness.File{Path: requirementsPath, Mode: 0o644, Data: rd})
	if p.Instructions != "" {
		files = append(files, harness.File{Path: instructionsPath, Mode: 0o644, Data: []byte(p.Instructions)})
	}
	if win {
		files = nil
	}
	return files, warns, nil
}
