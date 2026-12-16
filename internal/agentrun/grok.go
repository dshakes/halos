package agentrun

import "strconv"

// grok runs Grok Build headless with --output-format streaming-messages-json,
// which mirrors Claude Code's stream-json (docs.grok.com headless mode), so the
// Claude parser reads it.
type grok struct{}

func (grok) Name() string   { return "grok" }
func (grok) Binary() string { return "grok" }
func (grok) Status() string { return StatusDocs }

func (grok) Command(o Options) (Command, []Unmapped, error) {
	u := newUnmapper(o)
	b := newArgv("grok", "--output-format=streaming-messages-json")
	switch o.perm() {
	case PermPlan:
		// `--permission-mode plan` is "accepted for compatibility"; there is no
		// documented headless read-only mode.
		u.out = append(u.out, Unmapped{OptPermission, "plan: Grok Build documents no headless read-only mode (--permission-mode plan is accepted for compatibility only)"})
	case PermEdit:
		b.add("--permission-mode=acceptEdits")
	}
	if o.Model != "" {
		b.add("--model=" + o.Model)
	}
	if o.Cwd != "" {
		b.add("--cwd=" + o.Cwd)
	}
	if o.Effort != "" {
		b.add("--effort=" + o.Effort)
	}
	if o.MaxTurns > 0 {
		b.add("--max-turns=" + strconv.Itoa(o.MaxTurns))
	}
	if o.AppendSystemPrompt != "" {
		b.text("--rules=", o.AppendSystemPrompt)
	}
	if o.Resume != "" {
		b.add("--resume=" + o.Resume)
	}
	for _, r := range o.AllowTools {
		b.add("--allow=" + r)
	}
	for _, r := range o.DenyTools {
		b.add("--deny=" + r)
	}
	u.no(OptMaxBudgetUSD, "Grok Build has no spend cap flag")
	b.add(o.Extra...)
	b.text("--single=", o.Prompt)
	return b.command("", ""), u.out, nil
}

func (grok) NewParser(Options) Parser { return &claudeParser{agent: "grok"} }
