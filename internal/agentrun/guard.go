package agentrun

import (
	"fmt"
	"strings"
)

// Repo invariant 1: nothing rendered or launched by Halos selects a
// bypass-permissions or full-access mode. These tables are the one place the
// launcher enforces it, for driver output and for Options.Extra alike.

// forbiddenFlags are long flags that select such a mode in some agent. A flag
// is matched in `--flag` and `--flag=value` spellings.
var forbiddenFlags = map[string]string{
	"--dangerously-skip-permissions":             "bypasses every permission check",
	"--allow-dangerously-skip-permissions":       "makes bypass-permissions selectable",
	"--dangerously-bypass-approvals-and-sandbox": "skips approvals and the sandbox",
	"--dangerously-bypass-hook-trust":            "runs hooks without trust",
	"--yolo":                                     "auto-approves everything",
	"--not-so-yolo":                              "auto-approves approval requests",
	"--approve-for-me":                           "auto-approves approval requests",
	"--assisted-approval":                        "auto-approves approval requests",
	"--always-approve":                           "auto-approves everything",
	"--allow-all":                                "grants every permission",
	"--allow-all-tools":                          "allows every tool",
	"--allow-all-paths":                          "disables path checks",
	"--allow-all-urls":                           "allows every URL",
	"--trust-all-tools":                          "allows every tool",
	"--no-sandbox":                               "turns the sandbox off",
	"--force":                                    "force-allows commands",
	"--auto":                                     "auto-approves permissions",
}

// forbiddenShort are short flags that are bypass switches only in one agent
// (-f is --file in opencode, for example), so they are checked per agent.
var forbiddenShort = map[string]byte{"gemini": 'y', "cursor": 'f'}

// forbiddenValues select a bypass or full-access mode wherever they appear as
// a value: `--permission-mode bypassPermissions`, `--sandbox=danger-full-access`,
// `-c sandbox_mode="danger-full-access"`, `--approval-mode yolo`.
var forbiddenValues = map[string]bool{
	"bypasspermissions": true, "danger-full-access": true, "yolo": true, "always-approve": true,
}

// forbiddenEnv are environment variables that switch a bypass mode on.
var forbiddenEnv = map[string]bool{"COPILOT_ALLOW_ALL": true}

func unquote(s string) string { return strings.Trim(s, `"'`) }

// Guard refuses an argv element that selects a bypass or full-access mode for
// agent. It also refuses `approval_policy=never` (codex -c). It returns an
// error wrapping ErrUsage.
func Guard(agent string, args []string) error {
	for i, a := range args {
		if err := guardArg(agent, a); err != nil {
			return err
		}
		// `--sandbox disabled`: the value is its own element.
		if a == "--sandbox" && i+1 < len(args) && args[i+1] == "disabled" {
			return refused(a+" disabled", "turns the sandbox off")
		}
	}
	return nil
}

func guardArg(agent, a string) error {
	key, val, hasVal := strings.Cut(a, "=")
	if why, ok := forbiddenFlags[key]; ok {
		return refused(key, why)
	}
	if hasVal && key == "--sandbox" && unquote(val) == "disabled" {
		return refused(a, "turns the sandbox off")
	}
	if c, ok := forbiddenShort[agent]; ok && len(a) > 1 && a[0] == '-' && a[1] != '-' && isLetters(a[1:]) && strings.IndexByte(a[1:], c) >= 0 {
		return refused(a, "short flag -"+string(c)+" auto-approves everything")
	}
	// Every `=`-separated segment: covers `--permission-mode=bypassPermissions`
	// and `-c sandbox_mode="danger-full-access"`.
	segs := strings.Split(a, "=")
	for _, s := range segs {
		if forbiddenValues[strings.ToLower(unquote(s))] {
			return refused(a, "selects a bypass or full-access mode")
		}
	}
	if len(segs) == 2 && segs[0] == "approval_policy" && unquote(segs[1]) == "never" {
		return refused(a, "never asks for approval")
	}
	return nil
}

func isLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i] | 0x20; c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// GuardExtra is Guard plus a substring check, for arguments the caller wrote:
// `--settings '{"permissions":{"defaultMode":"bypassPermissions"}}'` hides the
// mode inside a JSON value.
func GuardExtra(agent string, extra []string) error {
	if err := Guard(agent, extra); err != nil {
		return err
	}
	for _, a := range extra {
		l := strings.ToLower(a)
		for v := range forbiddenValues {
			if strings.Contains(l, v) {
				return refused(a, "mentions "+v)
			}
		}
		if strings.Contains(l, "approval_policy") && strings.Contains(l, "never") {
			return refused(a, "never asks for approval")
		}
	}
	return nil
}

// GuardEnv refuses an environment addition that switches a bypass mode on.
func GuardEnv(env []string) error {
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		if forbiddenEnv[k] {
			return refused(k, "switches a bypass mode on")
		}
	}
	return nil
}

func refused(what, why string) error {
	return fmt.Errorf("%w: refusing %q: %s (Halos never launches an agent in a bypass-permissions or full-access mode)", ErrUsage, what, why)
}
