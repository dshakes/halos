// Package agentrun runs any supported coding agent headlessly with one option
// set and one event stream (ADR-0043). A Driver builds the vendor command line
// and translates the vendor's stdout into halo.run/v1 Events; Run starts the
// process and guarantees exactly one final result event.
package agentrun

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ErrUsage marks a request that cannot be run as given (bad option, refused
// allow rule that grants every shell command, unsupported option under Strict). Nothing was started.
var ErrUsage = errors.New("usage")

// Permission modes. Ask is the agent's own default; in a headless run an
// action that needs approval is denied.
const (
	PermPlan = "plan" // read only
	PermAsk  = "ask"
	PermEdit = "edit" // file edits in the workspace without asking, nothing broader
)

// Option keys, as named in the YAML file and in Unmapped.Option.
const (
	OptModel              = "model"
	OptCwd                = "cwd"
	OptPermission         = "permission"
	OptAllowTools         = "allowTools"
	OptDenyTools          = "denyTools"
	OptAppendSystemPrompt = "appendSystemPrompt"
	OptMaxTurns           = "maxTurns"
	OptMaxBudgetUSD       = "maxBudgetUSD"
	OptEffort             = "effort"
	OptResume             = "resume"
)

// optionKeys lists every option a driver may map, in documentation order.
var optionKeys = []string{OptModel, OptCwd, OptPermission, OptAllowTools, OptDenyTools,
	OptAppendSystemPrompt, OptMaxTurns, OptMaxBudgetUSD, OptEffort, OptResume}

// Options is the vendor-neutral request. Zero values mean "not set".
type Options struct {
	Agent              string   `yaml:"agent,omitempty" json:"agent,omitempty"`
	Prompt             string   `yaml:"prompt,omitempty" json:"prompt,omitempty"`
	Model              string   `yaml:"model,omitempty" json:"model,omitempty"`
	Cwd                string   `yaml:"cwd,omitempty" json:"cwd,omitempty"`
	Permission         string   `yaml:"permission,omitempty" json:"permission,omitempty"` // plan|ask|edit, default ask
	AllowTools         []string `yaml:"allowTools,omitempty" json:"allowTools,omitempty"` // the agent's own rule syntax
	DenyTools          []string `yaml:"denyTools,omitempty" json:"denyTools,omitempty"`
	AppendSystemPrompt string   `yaml:"appendSystemPrompt,omitempty" json:"appendSystemPrompt,omitempty"`
	MaxTurns           int      `yaml:"maxTurns,omitempty" json:"maxTurns,omitempty"`
	MaxBudgetUSD       float64  `yaml:"maxBudgetUSD,omitempty" json:"maxBudgetUSD,omitempty"`
	Effort             string   `yaml:"effort,omitempty" json:"effort,omitempty"`
	Resume             string   `yaml:"resume,omitempty" json:"resume,omitempty"` // session id to continue
	// Timeout bounds the whole run; 0 means no limit.
	Timeout time.Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	// Strict refuses the run when the agent cannot honour an option.
	Strict bool `yaml:"strict,omitempty" json:"strict,omitempty"`
}

// perm returns the effective permission mode.
func (o Options) perm() string {
	if o.Permission == "" {
		return PermAsk
	}
	return o.Permission
}

// Validate checks the options that every agent shares.
func (o Options) Validate() error {
	if _, ok := Lookup(o.Agent); !ok {
		return fmt.Errorf("%w: unknown agent %q (have: %s)", ErrUsage, o.Agent, strings.Join(Names(), ", "))
	}
	switch o.perm() {
	case PermPlan, PermAsk, PermEdit:
	default:
		return fmt.Errorf("%w: permission must be plan, ask or edit, got %q", ErrUsage, o.Permission)
	}
	if strings.TrimSpace(o.Prompt) == "" {
		return fmt.Errorf("%w: prompt is empty", ErrUsage)
	}
	if o.MaxTurns < 0 || o.MaxBudgetUSD < 0 || o.Timeout < 0 {
		return fmt.Errorf("%w: maxTurns, maxBudgetUSD and timeout must not be negative", ErrUsage)
	}
	return checkAllowRules(o.Agent, o.AllowTools)
}

// set reports which mappable options o sets.
func (o Options) set() map[string]bool {
	return map[string]bool{
		OptModel: o.Model != "", OptCwd: o.Cwd != "",
		OptPermission: o.perm() != PermAsk,
		OptAllowTools: len(o.AllowTools) > 0, OptDenyTools: len(o.DenyTools) > 0,
		OptAppendSystemPrompt: o.AppendSystemPrompt != "",
		OptMaxTurns:           o.MaxTurns > 0, OptMaxBudgetUSD: o.MaxBudgetUSD > 0,
		OptEffort: o.Effort != "", OptResume: o.Resume != "",
	}
}

// Unmapped is an option the driver cannot honour.
type Unmapped struct{ Option, Reason string }

func (u Unmapped) String() string { return u.Option + ": " + u.Reason }

// unmapper collects Unmapped entries for options that are set.
type unmapper struct {
	set map[string]bool
	out []Unmapped
}

func newUnmapper(o Options) *unmapper { return &unmapper{set: o.set()} }

// no records that key cannot be mapped, if the request sets it.
func (u *unmapper) no(key, reason string) {
	if u.set[key] {
		u.out = append(u.out, Unmapped{key, reason})
	}
}

// Capabilities is what a driver maps, derived from its own Command so the
// table `halo run --list` prints cannot drift from the mapping.
type Capabilities struct {
	Options []string // mapped option keys; "permission" is listed when any mode maps
	Modes   []string // permission modes the driver can express
}

// Supported probes d with every option set.
func Supported(d Driver) Capabilities {
	probe := Options{Agent: d.Name(), Prompt: "p", Model: "m", Cwd: "/w", AllowTools: []string{"a"}, DenyTools: []string{"d"},
		AppendSystemPrompt: "s", MaxTurns: 1, MaxBudgetUSD: 1, Effort: "high", Resume: "id"}
	missing := map[string]bool{}
	var c Capabilities
	for _, mode := range []string{PermPlan, PermAsk, PermEdit} {
		probe.Permission = mode
		_, un, _ := d.Command(probe)
		modeOK := true
		for _, u := range un {
			if u.Option == OptPermission {
				modeOK = false
			} else {
				missing[u.Option] = true
			}
		}
		if modeOK {
			c.Modes = append(c.Modes, mode)
		}
	}
	for _, k := range optionKeys {
		if !missing[k] && (k != OptPermission || len(c.Modes) > 0) {
			c.Options = append(c.Options, k)
		}
	}
	sort.Strings(c.Modes)
	return c
}
