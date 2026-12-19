package agentrun

import "strings"

// gemini runs `gemini --output-format=stream-json`. The prompt is passed as
// --prompt=TEXT so a prompt starting with "-" cannot be read as a flag.
type gemini struct{}

func (gemini) Name() string   { return "gemini" }
func (gemini) Binary() string { return "gemini" }
func (gemini) Status() string { return StatusDocs }

func (gemini) Command(o Options) (Command, []Unmapped, error) {
	u := newUnmapper(o)
	b := newArgv("gemini", "--output-format=stream-json")
	var files map[string]string
	switch o.perm() {
	case PermPlan:
		// Headless, Gemini CLI 0.74 approves its own exit_plan_mode and then
		// writes files (FACTS.md "Live runs", 2026-12-18), so plan alone is not
		// read-only. The policy file denies that tool. Gemini CLI 0.26 refuses
		// plan unless experimental.plan is set; the error event says why.
		b.add("--approval-mode=plan", "--policy="+TmpDir+"/"+geminiPlanPolicyFile)
		files = map[string]string{geminiPlanPolicyFile: geminiPlanPolicy}
	case PermEdit:
		b.add("--approval-mode=auto_edit") // auto-approves edit tools only; yolo approves all
	}
	if o.Model != "" {
		b.add("--model=" + o.Model)
	}
	if o.Resume != "" {
		b.add("--resume=" + o.Resume)
	}
	for _, r := range o.AllowTools {
		b.add("--allowed-tools=" + r)
	}
	u.no(OptDenyTools, "gemini has no deny flag; tool rules are policy-engine config")
	u.no(OptAppendSystemPrompt, "gemini can only replace the system prompt (GEMINI_SYSTEM_MD), not append to it")
	u.no(OptMaxTurns, "gemini sets its turn limit in settings (model.maxSessionTurns), not by flag")
	u.no(OptMaxBudgetUSD, "gemini has no spend cap")
	u.no(OptEffort, "gemini has no reasoning-effort flag")
	b.text("--prompt=", o.Prompt)
	c := b.command("", o.Cwd)
	c.Files = files
	return c, u.out, nil
}

const geminiPlanPolicyFile = "halo-plan.toml"

// geminiPlanPolicy removes exit_plan_mode in plan mode: a denied tool with no
// argsPattern is not offered to the model at all (Gemini CLI policy engine).
const geminiPlanPolicy = `[[rule]]
toolName = "exit_plan_mode"
decision = "deny"
priority = 999
modes = ["plan"]
denyMessage = "halo run --permission plan is read-only: leaving plan mode is not allowed."
`

func (gemini) NewParser(Options) Parser { return &geminiParser{} }

// geminiParser reads Gemini CLI's stream-json (packages/core/src/output/types.ts).
// Assistant text arrives in delta chunks; consecutive chunks are joined into one
// message, flushed at the next non-message event.
type geminiParser struct {
	session string
	buf     strings.Builder
	last    string // the last assistant message, which becomes the result text
	result  *Event
}

func (p *geminiParser) flush() []Event {
	if p.buf.Len() == 0 {
		return nil
	}
	p.last = p.buf.String()
	p.buf.Reset()
	return []Event{{Type: EvMessage, Role: "assistant", Text: p.last}}
}

func (p *geminiParser) Feed(line []byte) []Event {
	m := jsonObject(line)
	if m == nil {
		return nil
	}
	typ := str(m, "type")
	if typ == "message" {
		if str(m, "role") != "assistant" {
			return nil
		}
		p.buf.WriteString(str(m, "content"))
		if m["delta"] == true {
			return nil
		}
		return p.flush()
	}
	evs := p.flush()
	switch typ {
	case "init":
		p.session = str(m, "session_id")
		evs = append(evs, sessionStart("gemini", p.session, str(m, "model"), ""))
	case "tool_use":
		evs = append(evs, Event{Type: EvToolCall, ID: str(m, "tool_id"), Name: str(m, "tool_name"), Input: rawJSON(m["parameters"])})
	case "tool_result":
		out := str(m, "output")
		if e := obj(m, "error"); out == "" && e != nil {
			out = str(e, "message")
		}
		evs = append(evs, Event{Type: EvToolResult, ID: str(m, "tool_id"), OK: ptr(str(m, "status") == "success"), Output: out})
	case "error":
		if str(m, "severity") == "warning" {
			evs = append(evs, warning(str(m, "message")))
		} else {
			evs = append(evs, errorEvent(str(m, "message")))
		}
	case "result":
		ok := str(m, "status") == "success"
		r := &Event{Type: EvResult, OK: ptr(ok), Text: p.last, Session: p.session}
		if st := obj(m, "stats"); st != nil {
			r.Usage = &Usage{InputTokens: int64(num(st, "input_tokens")), OutputTokens: int64(num(st, "output_tokens")), CachedTokens: int64(num(st, "cached"))}
			if d := num(st, "duration_ms"); d > 0 {
				r.DurationMs = ptr(int64(d))
			}
		}
		p.result = r
		if !ok {
			msg := str(obj(m, "error"), "message")
			if msg == "" {
				msg = "error"
			}
			evs = append(evs, errorEvent(msg))
		}
	}
	return evs
}

func (p *geminiParser) Finish() ([]Event, *Event) {
	return p.flush(), p.result
}
