package agentrun

import "strconv"

// claude runs `claude -p` with stream-json output. The prompt goes on stdin
// (headless.md: piped stdin is the prompt), which also keeps the variadic
// --allowedTools from swallowing it.
type claude struct{}

func (claude) Name() string   { return "claude" }
func (claude) Binary() string { return "claude" }
func (claude) Status() string { return StatusDocs }

func (claude) Command(o Options) (Command, []Unmapped, error) {
	b := newArgv("claude", "-p", "--output-format=stream-json", "--verbose")
	switch o.perm() {
	case PermPlan:
		b.add("--permission-mode=plan")
	case PermEdit:
		b.add("--permission-mode=acceptEdits")
	}
	if o.Model != "" {
		b.add("--model=" + o.Model)
	}
	if o.Effort != "" {
		b.add("--effort=" + o.Effort)
	}
	if o.MaxTurns > 0 {
		b.add("--max-turns=" + strconv.Itoa(o.MaxTurns))
	}
	if o.MaxBudgetUSD > 0 {
		b.add("--max-budget-usd=" + strconv.FormatFloat(o.MaxBudgetUSD, 'f', -1, 64))
	}
	if o.AppendSystemPrompt != "" {
		b.text("--append-system-prompt=", o.AppendSystemPrompt)
	}
	if o.Resume != "" {
		b.add("--resume=" + o.Resume)
	}
	for _, r := range o.AllowTools {
		b.add("--allowedTools=" + r)
	}
	for _, r := range o.DenyTools {
		b.add("--disallowedTools=" + r)
	}
	b.add(o.Extra...)
	return b.command(o.Prompt, o.Cwd), nil, nil
}

func (claude) NewParser(Options) Parser { return &claudeParser{agent: "claude"} }

// claudeParser reads Claude Code's stream-json, which Grok Build's
// streaming-messages-json mirrors (so grok reuses it with its own agent name).
type claudeParser struct {
	agent  string
	result *Event
}

func (p *claudeParser) Feed(line []byte) []Event {
	m := jsonObject(line)
	if m == nil {
		return nil
	}
	switch str(m, "type") {
	case "system":
		if str(m, "subtype") == "init" {
			return []Event{{Type: EvSessionStart, Agent: p.agent, Session: str(m, "session_id"), Model: str(m, "model"), Cwd: str(m, "cwd")}}
		}
	case "assistant":
		var evs []Event
		for _, c := range list(obj(m, "message"), "content") {
			cm, _ := c.(map[string]any)
			switch str(cm, "type") {
			case "text":
				if t := str(cm, "text"); t != "" {
					evs = append(evs, Event{Type: EvMessage, Role: "assistant", Text: t})
				}
			case "tool_use":
				evs = append(evs, Event{Type: EvToolCall, ID: str(cm, "id"), Name: str(cm, "name"), Input: rawJSON(cm["input"])})
			}
		}
		return evs
	case "user":
		var evs []Event
		for _, c := range list(obj(m, "message"), "content") {
			if cm, _ := c.(map[string]any); str(cm, "type") == "tool_result" {
				evs = append(evs, Event{Type: EvToolResult, ID: str(cm, "tool_use_id"), OK: ptr(cm["is_error"] != true), Output: blockText(cm["content"])})
			}
		}
		return evs
	case "result":
		return p.finish(m)
	}
	return nil
}

// finish records the result message. A failed run also yields an error event
// naming the subtype (error_max_turns, error_during_execution, ...).
func (p *claudeParser) finish(m map[string]any) []Event {
	sub := str(m, "subtype")
	failed := m["is_error"] == true || (sub != "" && sub != "success")
	r := &Event{Type: EvResult, OK: ptr(!failed), Text: str(m, "result"), Session: str(m, "session_id")}
	if has(m, "num_turns") {
		r.Turns = ptr(int(num(m, "num_turns")))
	}
	if d := num(m, "duration_ms"); d > 0 { // 0 is a placeholder, not a measurement
		r.DurationMs = ptr(int64(d))
	}
	if has(m, "total_cost_usd") {
		r.CostUSD = ptr(num(m, "total_cost_usd"))
	}
	if us := obj(m, "usage"); us != nil {
		cached := int64(num(us, "cache_read_input_tokens"))
		r.Usage = &Usage{
			InputTokens:  int64(num(us, "input_tokens")+num(us, "cache_creation_input_tokens")) + cached,
			OutputTokens: int64(num(us, "output_tokens")),
			CachedTokens: cached,
		}
	}
	p.result = r
	if !failed {
		return nil
	}
	msg := sub
	if msg == "" || msg == "success" {
		if msg = r.Text; msg == "" {
			msg = "error"
		}
	}
	return []Event{errorEvent(msg)}
}

func (p *claudeParser) Finish() ([]Event, *Event) { return nil, p.result }
