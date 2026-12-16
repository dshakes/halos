package agentrun

import (
	"fmt"
	"strings"
)

// shellTools names each agent's command-execution tool as its allow rules
// spell it (compared case-insensitively). An allow rule for one of these with
// no restriction auto-approves every command, which is a bypass in all but
// name. Agents missing here map no allow rules.
// Sources: internal/harness/FACTS.md, "Headless run (halo run)".
var shellTools = map[string][]string{
	"claude":  {"bash", "powershell", "monitor"},
	"gemini":  {"run_shell_command", "shelltool"},
	"grok":    {"bash", "run_terminal_cmd"},
	"copilot": {"shell"},
}

// checkAllowRules refuses an allow rule that grants agent's shell tool with no
// restriction (the name alone, or an empty, `*` or `:*` specifier) and a bare
// `*`. A scoped rule such as Bash(npm test:*) passes. One value may hold
// several rules (the agents take comma or space separated lists), so each is
// checked.
func checkAllowRules(agent string, rules []string) error {
	for _, r := range rules {
		for _, p := range splitRules(r) {
			name, spec, scoped := strings.Cut(p, "(")
			name = strings.ToLower(strings.TrimSpace(name))
			if p == "*" {
				return refusedRule(agent, p)
			}
			for _, t := range shellTools[agent] {
				if name == t && (!scoped || matchAll(strings.TrimSuffix(strings.TrimSpace(spec), ")"))) {
					return refusedRule(agent, p)
				}
			}
		}
	}
	return nil
}

// matchAll reports a specifier that matches every command.
func matchAll(spec string) bool {
	return strings.Trim(strings.TrimSpace(spec), "*:") == ""
}

// splitRules splits on commas and whitespace outside parentheses.
func splitRules(s string) []string {
	var out []string
	depth, start := 0, 0
	flush := func(end int) {
		if p := strings.TrimSpace(s[start:end]); p != "" {
			out = append(out, p)
		}
	}
	for i, c := range s {
		switch {
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case depth == 0 && (c == ',' || c == ' ' || c == '\t' || c == '\n'):
			flush(i)
			start = i + 1
		}
	}
	flush(len(s))
	return out
}

func refusedRule(agent, rule string) error {
	return fmt.Errorf("%w: refusing allow rule %q for %s: it approves every shell command without restriction; scope it, for example Bash(npm test:*)", ErrUsage, rule, agent)
}
