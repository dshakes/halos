package agentrun

// The drivers below run the agent without the vendor's JSON mode and take its
// stdout as the final answer. Their JSON streams could not be confirmed on a
// primary source (internal/harness/FACTS.md), so no event schema is guessed:
// the stream is session.start, one message and result.

// copilot runs `copilot -p` (programmatic reference, github/docs).
type copilot struct{}

func (copilot) Name() string   { return "copilot" }
func (copilot) Binary() string { return "copilot" }
func (copilot) Status() string { return StatusUnverified }

func (copilot) Command(o Options) (Command, []Unmapped, error) {
	u := newUnmapper(o)
	b := newArgv("copilot", "-s")
	switch o.perm() {
	case PermPlan:
		b.add("--mode=plan") // plan mode is blocked from editing project files
	case PermEdit:
		b.add("--allow-tool=write") // the "write" tool kind is file creation and modification only
	}
	if o.Model != "" {
		b.add("--model=" + o.Model)
	}
	if o.Cwd != "" {
		b.add("-C", o.Cwd)
	}
	if o.Effort != "" {
		b.add("--effort=" + o.Effort)
	}
	if o.Resume != "" {
		b.add("--resume=" + o.Resume)
	}
	for _, r := range o.AllowTools {
		b.add("--allow-tool=" + r)
	}
	for _, r := range o.DenyTools {
		b.add("--deny-tool=" + r)
	}
	u.no(OptAppendSystemPrompt, "copilot reads instructions from files, it has no system-prompt flag")
	u.no(OptMaxTurns, "copilot has no turn limit flag")
	u.no(OptMaxBudgetUSD, "copilot's --max-ai-credits is AI credits per response, not USD")
	b.add(o.Extra...)
	b.text("--prompt=", o.Prompt)
	return b.command("", ""), u.out, nil
}

func (copilot) NewParser(o Options) Parser { return &plain{agent: "copilot", o: o} }

// cursor runs the Cursor CLI headless. Without --force it only proposes
// changes, and --force is a bypass flag, so edit is not expressible.
type cursor struct{}

func (cursor) Name() string   { return "cursor" }
func (cursor) Binary() string { return "cursor-agent" }
func (cursor) Status() string { return StatusUnverified }

func (cursor) Command(o Options) (Command, []Unmapped, error) {
	u := newUnmapper(o)
	b := newArgv("cursor-agent", "-p")
	switch o.perm() {
	case PermPlan:
		b.add("--mode=plan")
	case PermEdit:
		u.out = append(u.out, Unmapped{OptPermission, "edit: the only flag that applies changes headless is --force (alias --yolo), which force-allows commands"})
	}
	if o.Model != "" {
		b.add("--model=" + o.Model)
	}
	if o.Cwd != "" {
		b.add("--workspace=" + o.Cwd)
	}
	if o.Resume != "" {
		b.add("--resume=" + o.Resume)
	}
	u.no(OptAllowTools, "cursor sets tool permissions in cli-config.json, not by flag")
	u.no(OptDenyTools, "cursor sets tool permissions in cli-config.json, not by flag")
	u.no(OptAppendSystemPrompt, "cursor has no system-prompt flag")
	u.no(OptMaxTurns, "cursor has no turn limit flag")
	u.no(OptMaxBudgetUSD, "cursor has no spend cap")
	u.no(OptEffort, "cursor has no reasoning-effort flag")
	b.add(o.Extra...)
	b.positional(o.Prompt)
	return b.command("", ""), u.out, nil
}

func (cursor) NewParser(o Options) Parser { return &plain{agent: "cursor", o: o} }

// opencode runs `opencode run`. Its only non-interactive permission switch is
// --auto, which auto-approves everything not denied, so edit is not expressible.
type opencode struct{}

func (opencode) Name() string   { return "opencode" }
func (opencode) Binary() string { return "opencode" }
func (opencode) Status() string { return StatusUnverified }

func (opencode) Command(o Options) (Command, []Unmapped, error) {
	u := newUnmapper(o)
	b := newArgv("opencode", "run")
	switch o.perm() {
	case PermPlan:
		b.add("--agent=plan") // the built-in plan agent explores without editing project files
	case PermEdit:
		u.out = append(u.out, Unmapped{OptPermission, "edit: the only flag that approves permissions headless is --auto, which approves everything not denied"})
	}
	if o.Model != "" {
		b.add("--model=" + o.Model)
	}
	if o.Resume != "" {
		b.add("--session=" + o.Resume)
	}
	u.no(OptAllowTools, "opencode sets tool permissions in config, not by flag")
	u.no(OptDenyTools, "opencode sets tool permissions in config, not by flag")
	u.no(OptAppendSystemPrompt, "opencode reads instructions from AGENTS.md, it has no system-prompt flag")
	u.no(OptMaxTurns, "opencode has no turn limit flag")
	u.no(OptMaxBudgetUSD, "opencode has no spend cap")
	u.no(OptEffort, "opencode has no reasoning-effort flag (a model #variant is the nearest control)")
	b.add(o.Extra...)
	b.positional(o.Prompt)
	return b.command("", o.Cwd), u.out, nil
}

func (opencode) NewParser(o Options) Parser { return &plain{agent: "opencode", o: o} }
