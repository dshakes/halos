package policy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Severity of a validation Issue.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Issue is one validation finding. Path is like "rings[ring1].membership.percent".
type Issue struct {
	Severity Severity
	Path     string
	Message  string
}

func (i Issue) String() string { return fmt.Sprintf("%s: %s: %s", i.Severity, i.Path, i.Message) }

// ValidVersion reports whether v is an exact semver, the only form a
// harness version pin may take (no ranges, no latest, no date-style versions).
func ValidVersion(v string) bool { return semverRe.MatchString(v) }

// HasErrors reports whether any issue is an error.
func HasErrors(issues []Issue) bool {
	return slices.ContainsFunc(issues, func(i Issue) bool { return i.Severity == SeverityError })
}

var (
	// Exact semver only: no ranges, no "latest", no leading "v".
	semverRe  = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	awsRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
	gcpRegion = regexp.MustCompile(`^([a-z]+-[a-z]+[0-9]+|global)$`)

	knownHarnesses   = []string{"claude-code", "codex", "gemini-cli", "copilot-cli", "cursor-agent", "opencode", "grok-build"}
	permissionModes  = []string{"default", "acceptEdits", "plan", "auto"}
	sandboxModes     = []string{"off", "workspace-write", "read-only"}
	gateModes        = []string{GateOff, GateWarn, GateEnforce}
	protocolNames    = []string{"anthropic-messages", "bedrock-invoke", "openai-responses", "gemini"}
	upstreamKinds    = []string{"orchestrator", "anthropic", "bedrock", "vertex", "openai", "azure-openai", "gemini"}
	hookEvents       = []string{"PreToolUse", "PostToolUse", "SessionStart", "Stop", "UserPromptSubmit"}
	otlpProtocols    = []string{"grpc", "http/protobuf"}
	experimentStatus = []string{"draft", "running", "paused", "concluded"}
	directions       = []string{"increase", "decrease"}
	stoppingMethods  = []string{"msprt", "fixed"}
)

// Validate runs semantic checks over the whole Org, then the built-in
// guardrails and any ExtraGuardrails. It never returns nil-vs-empty
// ambiguity: no issues = empty slice.
func (o *Org) Validate() []Issue {
	v := &validator{org: o, issues: append([]Issue{}, o.Deprecations...)}
	v.gateway()
	v.profiles()
	v.rings()
	v.experiments()
	v.rollouts()
	v.units()
	v.workloads()
	v.agents()
	v.vendorAdmin()
	v.cloudAgents()
	v.governance()
	v.supplyChain()
	v.mcpRegistry()
	v.identity()
	for _, g := range builtinGuardrails {
		v.issues = append(v.issues, g(o)...)
	}
	if len(ExtraGuardrails) > 0 {
		// Extras see a copy: the caller builds the release from o, so an extra
		// must not be able to weaken it after the built-ins passed (ADR-0007).
		cp, err := o.clone()
		if err != nil {
			return append(v.issues, Issue{SeverityError, "org", "copy policy for extra guardrails: " + err.Error()})
		}
		for _, g := range ExtraGuardrails {
			v.issues = append(v.issues, g(cp)...)
		}
	}
	return v.issues
}

// securityPaths prefix the issue paths of fields that grant identity or
// widen what runs on members' machines: workload federation (tenant pinning,
// subjects, TTLs), unit overlays and delegation (loosenings, forbidden env
// keys, hooks, MCP servers), and agents (delegation depth and lifetime caps,
// unpinned or plain-http remote AgentCards; ADR-0024), governance (freeze
// windows and approval quorums: a broken rule must not silently stop
// gating changes; ADR-0030), and the MCP registry (unpinned packages, auth
// modes; ADR-0029), and the console login's identity hardening (groups
// overage handling, required acr/amr; ADR-0036).
var securityPaths = []string{"workloads", "units[", "delegation", "agents", "governance", "mcp", "identity"}

// SecurityIssues returns o's error-severity Validate issues on security fields
// (securityPaths). halo-server and the gateways run it on every policy load
// and refuse to activate a policy that has any, keeping the last good one:
// `halo validate` and `halo release build` are not the only gate.
func SecurityIssues(o *Org) []Issue {
	var out []Issue
	for _, i := range o.Validate() {
		if i.Severity == SeverityError && slices.ContainsFunc(securityPaths, func(p string) bool { return strings.HasPrefix(i.Path, p) }) {
			out = append(out, i)
		}
	}
	return out
}

// clone deep-copies o through its JSON form, the same form gateway snapshots use.
func (o *Org) clone() (*Org, error) {
	b, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	cp := &Org{}
	return cp, json.Unmarshal(b, cp)
}

type validator struct {
	org    *Org
	issues []Issue
	once   map[string]bool // onceErr keys already reported
}

func (v *validator) errf(path, format string, a ...any) {
	v.issues = append(v.issues, Issue{SeverityError, path, fmt.Sprintf(format, a...)})
}

func (v *validator) warnf(path, format string, a ...any) {
	v.issues = append(v.issues, Issue{SeverityWarning, path, fmt.Sprintf(format, a...)})
}

func (v *validator) oneOf(path, field, val string, set []string) {
	if !slices.Contains(set, val) {
		v.errf(path, "%s %q invalid, want one of %v", field, val, set)
	}
}

func (v *validator) gateway() {
	g := v.org.Gateway
	if g == nil {
		v.errf("gateway", "no Gateway document defined")
		return
	}
	switch g.Engine {
	case "", "halo-proxy", "kong":
	case EngineExternal:
		v.warnf("gateway.engine", "external: Halos does not see this traffic, so clients get each alias's provider model id, and the gateway-side posture and version gates, kill switch and model-axis experiment metrics do not apply")
	default:
		v.errf("gateway.engine", "%q must be halo-proxy, kong or external", g.Engine)
	}
	if u, err := url.Parse(g.BaseURL); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		v.errf("gateway.baseURL", "%q must be an absolute http(s) URL", g.BaseURL)
	}
	for h, p := range g.Protocols {
		v.oneOf("gateway.protocols."+h, "protocol", p, protocolNames)
		if !slices.Contains(knownHarnesses, h) {
			v.errf("gateway.protocols."+h, "unknown harness %q", h)
		}
	}
	for _, name := range sortedKeys(g.Upstreams) {
		up := g.Upstreams[name]
		p := "gateway.upstreams." + name
		if u, err := url.Parse(up.Endpoint()); err != nil || u.Host == "" {
			v.errf(p+".url", "%q must be an absolute URL", up.Endpoint())
		}
		v.oneOf(p+".kind", "kind", up.Kind, upstreamKinds)
		switch {
		case up.Region == "":
		case up.Kind == "vertex":
			if !gcpRegion.MatchString(up.Region) {
				v.errf(p+".region", "%q must look like us-east5 or global", up.Region)
			}
		case up.Kind != "bedrock" || !awsRegion.MatchString(up.Region):
			v.errf(p+".region", "%q: region is only valid on kinds bedrock (like us-east-1) and vertex", up.Region)
		}
		v.upstreamKind(p, up)
		for i, w := range up.Serves {
			v.oneOf(fmt.Sprintf("%s.serves[%d]", p, i), "wire", w, protocolNames)
		}
		if len(up.Serves) > 0 && up.Kind != "orchestrator" {
			v.errf(p+".serves", "serves is only for kind orchestrator; kind %s answers a known wire", up.Kind)
		}
	}
	for _, alias := range sortedKeys(g.Models) {
		v.route("gateway.models."+alias, g.Models[alias])
	}
	v.budgets(g)
	v.dlp(g)
}

// upstreamKind checks the per-kind fields: where a provider's credential lives
// and which settings only make sense for one kind.
func (v *validator) upstreamKind(p string, up Upstream) {
	if up.Kind == "vertex" {
		if up.Project == "" {
			v.errf(p+".project", "project is required on kind vertex")
		}
		if up.Region == "" {
			v.errf(p+".region", "region is required on kind vertex (e.g. us-east5 or global)")
		}
	} else if up.Project != "" {
		v.errf(p+".project", "project is only valid on kind vertex")
	}
	if up.APIVersion != "" && up.Kind != "azure-openai" {
		v.errf(p+".apiVersion", "apiVersion is only valid on kind azure-openai")
	}
	c := up.Credential
	if c == nil {
		if up.Kind == "azure-openai" {
			v.errf(p+".credential", "kind azure-openai needs credential.env or credential.file")
		}
		return
	}
	if up.Kind != "azure-openai" && up.Kind != "openai" && up.Kind != "gemini" {
		v.errf(p+".credential", "credential is only valid on kinds openai, azure-openai and gemini")
	}
	if (c.Env == "") == (c.File == "") {
		v.errf(p+".credential", "set exactly one of env or file")
	}
	if c.Scheme != "" && c.Scheme != "api-key" && c.Scheme != "bearer" {
		v.errf(p+".credential.scheme", "%q must be api-key or bearer", c.Scheme)
	}
}

func (v *validator) route(path string, r ModelRoute) {
	g := v.org.Gateway
	if len(r.Targets) == 0 {
		if r.Model == "" {
			v.errf(path+".model", "model is required")
		}
	} else if r.Upstream != "" || r.Model != "" {
		v.errf(path, "set either upstream+model or targets, not both")
	}
	if g == nil {
		return
	}
	targets := r.Candidates()
	if len(targets) > 1 && g.Engine == "kong" {
		v.warnf(path, "multi-target routes (weights, failover) run only in halo-proxy; halo-kong routes to the first target")
	}
	if len(targets) > 1 && g.Engine == EngineExternal {
		v.warnf(path, "multi-target routes run only in halo-proxy; with engine external clients are sent the first target's model")
	}
	for i, t := range targets {
		tp := path
		if len(r.Targets) > 0 {
			tp = fmt.Sprintf("%s.targets[%d]", path, i)
		}
		if t.Model == "" && len(r.Targets) > 0 {
			v.errf(tp+".model", "model is required")
		}
		if t.Weight < 0 || t.Priority < 0 || t.TimeoutSeconds < 0 {
			v.errf(tp, "weight, priority and timeoutSeconds must be >= 0")
		}
		if t.Upstream == "" && g.Engine == EngineExternal {
			continue // the external gateway picks the backend; only the model id is rendered
		}
		up, ok := g.Upstreams[t.Upstream]
		if !ok {
			v.errf(tp+".upstream", "upstream %q not defined in gateway.upstreams", t.Upstream)
			continue
		}
		if len(g.Protocols) > 0 && !slices.ContainsFunc(sortedKeys(g.Protocols), func(h string) bool { return KindServes(up.Kind, g.Protocols[h]) }) {
			v.warnf(tp, "upstream %q (kind %s) cannot serve any configured harness protocol; this target would never be used", t.Upstream, up.Kind)
		}
	}
}

func (v *validator) profiles() {
	for _, name := range sortedKeys(v.org.Profiles) {
		path := "profiles[" + name + "]"
		if v.org.Profiles[name].Name != name {
			v.errf(path, "name mismatch")
		}
		p, err := v.org.ResolveProfile(name)
		if err != nil {
			v.errf(path+".extends", "%v", err)
			continue
		}
		v.profileSpec(path, p)
	}
}

// profileSpec checks one resolved profile (a declared profile, or a unit's
// effective profile), reporting under path.
func (v *validator) profileSpec(path string, p *Profile) {
	for _, h := range sortedKeys(p.Harnesses) {
		if !slices.Contains(knownHarnesses, h) {
			v.errf(path+".harnesses."+h, "unknown harness %q, want one of %v", h, knownHarnesses)
		}
	}
	if p.Models.Enforce && !slices.Contains(p.Models.Allowed, p.Models.Default) {
		v.errf(path+".models.default", "default %q must be in models.allowed when enforce is set", p.Models.Default)
	}
	for _, h := range sortedKeys(p.Harnesses) {
		m := p.Harnesses[h].Model
		if m == "" {
			continue
		}
		if p.Models.Enforce && !slices.Contains(p.Models.Allowed, m) {
			v.errf(path+".harnesses."+h+".model", "model %q must be in models.allowed when enforce is set", m)
		}
		if g := v.org.Gateway; g != nil {
			if _, ok := g.Models[m]; !ok {
				v.errf(path+".harnesses."+h+".model", "model %q is not a gateway.models alias", m)
			}
		}
	}
	if g := v.org.Gateway; g != nil {
		for _, m := range append([]string{p.Models.Default}, p.Models.Allowed...) {
			if _, ok := g.Models[m]; !ok && m != "" {
				v.errf(path+".models", "model %q is not a gateway.models alias", m)
			}
		}
	}
	// bypassPermissions is a valid harness mode but forbidden by the
	// no-bypass guardrail, which reports it with a clearer message.
	if m := p.Permissions.Mode; m != "" && m != "bypassPermissions" {
		v.oneOf(path+".permissions.mode", "mode", m, permissionModes)
	}
	if s := p.Permissions.Sandbox; s != "" {
		v.oneOf(path+".permissions.sandbox", "sandbox", s, sandboxModes)
	}
	if p.Permissions.SandboxRequired && p.Permissions.Sandbox == "off" {
		v.errf(path+".permissions.sandboxRequired", `sandboxRequired contradicts permissions.sandbox "off"`)
	}
	for i, h := range p.Hooks.Hooks {
		v.oneOf(fmt.Sprintf("%s.hooks.items[%d].event", path, i), "event", h.Event, hookEvents)
		if h.Command == "" {
			v.errf(fmt.Sprintf("%s.hooks.items[%d].command", path, i), "command is required")
		}
	}
	if pr := p.Telemetry.Protocol; pr != "" {
		v.oneOf(path+".telemetry.protocol", "protocol", pr, otlpProtocols)
	}
	if l := p.Login; l != "" {
		v.oneOf(path+".login", "login", l, loginModes)
	}
	v.extensions(path+".extensions", p.Extensions)
	v.egress(path+".egress", p.Egress)
	v.sandbox(path, p)
}

var (
	loginModes        = []string{LoginSubscription, LoginAPI}
	marketplaceRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	pluginKeyRe       = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)
)

func (v *validator) extensions(path string, e Extensions) {
	for _, g := range []struct {
		field string
		list  []Marketplace
	}{{"marketplaces", e.Marketplaces}, {"blockedMarketplaces", e.BlockedMarketplaces}} {
		for i, m := range g.list {
			v.marketplace(fmt.Sprintf("%s.%s[%d]", path, g.field, i), m)
		}
	}
	for _, g := range []struct {
		field string
		list  []string
	}{{"enabled", e.Plugins.Enabled}, {"blocked", e.Plugins.Blocked}} {
		for i, k := range g.list {
			if !pluginKeyRe.MatchString(k) {
				v.errf(fmt.Sprintf("%s.plugins.%s[%d]", path, g.field, i), "%q must be PLUGIN@MARKETPLACE", k)
			}
			if g.field == "enabled" && slices.Contains(e.Plugins.Blocked, k) {
				v.errf(fmt.Sprintf("%s.plugins.enabled[%d]", path, i), "plugin %q is both enabled and blocked", k)
			}
		}
	}
	for _, g := range []struct {
		field string
		names []string
	}{{"skills.deny", e.Skills.Deny}, {"subagents.deny", e.Subagents.Deny}} {
		for i, n := range g.names {
			// Names are spliced into permission-rule syntax such as Agent(NAME).
			if n == "" || strings.ContainsAny(n, "()\r\n") {
				v.errf(fmt.Sprintf("%s.%s[%d]", path, g.field, i), "%q must be a non-empty name without parentheses or newlines", n)
			}
		}
	}
	if strings.ContainsAny(e.OutputStyle, "\r\n") {
		v.errf(path+".outputStyle", "must not contain a newline")
	}
	sl := e.StatusLine
	if sl.Padding < 0 {
		v.errf(path+".statusLine.padding", "%d must be >= 0", sl.Padding)
	}
	if sl.Command == "" && sl.Padding != 0 {
		v.errf(path+".statusLine.command", "command is required when padding is set")
	}
}

func (v *validator) marketplace(path string, m Marketplace) {
	only := func(fields map[string]string, allowed ...string) {
		for _, f := range sortedKeys(fields) {
			if fields[f] != "" && !slices.Contains(allowed, f) {
				v.errf(path+"."+f, "not valid for source %q", m.Source)
			}
		}
	}
	all := map[string]string{"repo": m.Repo, "url": m.URL, "ref": m.Ref, "hostPattern": m.HostPattern}
	switch m.Source {
	case MarketplaceGitHub:
		only(all, "repo", "ref")
		if !marketplaceRepoRe.MatchString(m.Repo) {
			v.errf(path+".repo", "%q must be OWNER/REPO", m.Repo)
		}
	case MarketplaceGit, MarketplaceURL:
		only(all, "url", "ref")
		if m.Source == MarketplaceURL && m.Ref != "" {
			v.errf(path+".ref", "not valid for source %q", m.Source)
		}
		if u, err := url.Parse(m.URL); err != nil || u.Host == "" {
			v.errf(path+".url", "%q must be an absolute URL", m.URL)
		}
	case MarketplaceHostPattern:
		only(all, "hostPattern")
		if _, err := regexp.Compile(m.HostPattern); err != nil || m.HostPattern == "" {
			v.errf(path+".hostPattern", "%q must be a non-empty regular expression", m.HostPattern)
		}
	default:
		v.oneOf(path+".source", "source", m.Source, []string{MarketplaceGitHub, MarketplaceGit, MarketplaceURL, MarketplaceHostPattern})
	}
}

func (v *validator) rings() {
	orders := map[int]string{}
	userRing := map[string]string{}
	names := map[string]bool{}
	var defaults []string
	var total float64
	for _, r := range v.org.Rings {
		path := "rings[" + r.Name + "]"
		if names[r.Name] {
			v.errf(path, "duplicate ring name")
		}
		names[r.Name] = true
		if prev, dup := orders[r.Order]; dup {
			v.errf(path+".order", "order %d already used by ring %q", r.Order, prev)
		}
		orders[r.Order] = r.Name
		m := r.Membership
		for _, u := range m.Users {
			if prev, dup := userRing[u]; dup {
				v.errf(path+".membership.users", "user %q already listed in ring %q", u, prev)
			}
			userRing[u] = r.Name
		}
		if m.Percent < 0 || m.Percent > 100 {
			v.errf(path+".membership.percent", "%v out of range [0,100]", m.Percent)
		}
		if m.Default {
			defaults = append(defaults, r.Name)
			if m.Percent != 0 {
				v.errf(path+".membership.percent", "default ring takes the remainder; percent must be unset")
			}
		}
		total += m.Percent
		if r.Posture != "" {
			v.oneOf(path+".posture", "posture", r.Posture, gateModes)
		}
		if r.VersionGate != "" {
			v.oneOf(path+".versionGate", "versionGate", r.VersionGate, gateModes)
		}
		p, err := v.org.ResolveProfile(r.Profile)
		if err != nil {
			v.errf(path+".profile", "%v", err)
			continue
		}
		if len(p.Harnesses) == 0 {
			v.errf(path+".profile", "profile %q enables no harnesses", r.Profile)
		}
		for _, h := range sortedKeys(p.Harnesses) {
			if ver := p.Harnesses[h].Version; !semverRe.MatchString(ver) {
				v.errf(path+".profile.harnesses."+h+".version", "%q must be an exact semver (no ranges, no latest)", ver)
			}
		}
	}
	if total > 100 {
		v.errf("rings", "cumulative percent %v exceeds 100", total)
	}
	if len(defaults) != 1 {
		v.errf("rings", "exactly one ring must be membership.default, found %d %v", len(defaults), defaults)
	}
}

func (v *validator) experiments() {
	names := map[string]bool{}
	rings := map[string]bool{}
	for _, r := range v.org.Rings {
		rings[r.Name] = true
	}
	for _, e := range v.org.Experiments {
		path := "experiments[" + e.Name + "]"
		if names[e.Name] {
			v.errf(path, "duplicate experiment name")
		}
		names[e.Name] = true
		v.oneOf(path+".type", "type", string(e.Type), []string{"ab", "canary", "shadow"})
		v.oneOf(path+".axis", "axis", string(e.Axis), []string{"client", "traffic"})
		if e.Status != "" {
			v.oneOf(path+".status", "status", e.Status, experimentStatus)
		}
		if len(e.Rings) == 0 {
			v.errf(path+".rings", "at least one ring required")
		}
		for _, r := range e.Rings {
			if !rings[r] {
				v.errf(path+".rings", "ring %q not defined", r)
			}
		}
		if e.Type == ExperimentShadow {
			if e.Axis != AxisTraffic {
				v.errf(path+".axis", "shadow experiments must use the traffic axis")
			}
			if e.SampleRate <= 0 || e.SampleRate > 1 {
				v.errf(path+".sampleRate", "%v must be in (0,1]", e.SampleRate)
			}
			if e.Turns != "" {
				v.oneOf(path+".turns", "turns", e.Turns, []string{ShadowTurnsFirst, ShadowTurnsAll})
			}
		} else if e.Turns != "" {
			v.errf(path+".turns", "only shadow experiments mirror turns")
		}
		v.variants(path, e)
		v.metric(path+".metrics.primary", e.Metrics.Primary)
		for i, g := range e.Metrics.Guardrails {
			v.metric(fmt.Sprintf("%s.metrics.guardrails[%d]", path, i), g)
			if g.MaxRegression < 0 {
				v.errf(fmt.Sprintf("%s.metrics.guardrails[%d].maxRegression", path, i), "must be >= 0")
			}
		}
		v.onlineMetrics(path, e)
		v.oneOf(path+".stopping.method", "method", e.Stopping.Method, stoppingMethods)
		if a := e.Stopping.Alpha; a != 0 && (a <= 0 || a >= 1) {
			v.errf(path+".stopping.alpha", "%v must be in (0,1)", a)
		}
	}
}

func (v *validator) variants(path string, e *Experiment) {
	if len(e.Variants) < 2 && e.Type != ExperimentShadow {
		v.errf(path+".variants", "need at least 2 variants, found %d", len(e.Variants))
	}
	if len(e.Variants) == 0 {
		v.errf(path+".variants", "at least one variant required")
	}
	seen := map[string]bool{}
	controls, withRoutes := 0, 0
	for i, va := range e.Variants {
		vp := fmt.Sprintf("%s.variants[%d]", path, i)
		if va.Name == "" || seen[va.Name] {
			v.errf(vp+".name", "variant name %q empty or duplicate", va.Name)
		}
		seen[va.Name] = true
		if va.Weight <= 0 {
			v.errf(vp+".weight", "%v must be > 0", va.Weight)
		}
		if va.Control {
			controls++
		}
		switch e.Axis {
		case AxisTraffic:
			if len(va.Routes) > 0 {
				withRoutes++
			}
			if va.Profile != "" {
				v.errf(vp+".profile", "traffic-axis variants route models, not profiles")
			}
			for _, alias := range sortedKeys(va.Routes) {
				rp := vp + ".routes." + alias
				if v.org.Gateway != nil {
					if _, ok := v.org.Gateway.Models[alias]; !ok {
						v.errf(rp, "alias %q not defined in gateway.models", alias)
					}
				}
				v.route(rp, va.Routes[alias])
			}
		case AxisClient:
			if len(va.Routes) > 0 {
				v.errf(vp+".routes", "client-axis variants apply profiles, not routes")
			}
			if _, ok := v.org.Profiles[va.Profile]; !ok {
				v.errf(vp+".profile", "profile %q not defined", va.Profile)
			}
		}
	}
	if e.Axis == AxisTraffic && withRoutes == 0 {
		v.errf(path+".variants", "traffic-axis experiment needs at least one variant with routes")
	}
	if (e.Type == ExperimentAB || e.Type == ExperimentCanary) && controls != 1 {
		v.errf(path+".variants", "%s experiments need exactly one control variant, found %d", e.Type, controls)
	}
}

func (v *validator) metric(path string, m MetricGoal) {
	if !KnownMetric(m.Metric) {
		v.errf(path+".metric", "unknown metric %q (see MetricRegistry)", m.Metric)
	}
	v.oneOf(path+".direction", "direction", m.Direction, directions)
	if def, ok := LookupMetric(m.Metric); ok && def.Better != "" && m.Direction != "" && m.Direction != def.Better {
		v.errf(path+".direction", "%s improves in direction %q; %q would treat a regression as a win", m.Metric, def.Better, m.Direction)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}
