package agentrun

import "encoding/json"

// codex runs `codex exec --json` with the prompt on stdin. `codex exec`
// defaults to a read-only sandbox, so ask maps to nothing. Options that
// belong before `resume` (-C, --sandbox) are all emitted before it.
type codex struct{}

func (codex) Name() string   { return "codex" }
func (codex) Binary() string { return "codex" }
func (codex) Status() string { return StatusDocs }

func (codex) Command(o Options) (Command, []Unmapped, error) {
	u := newUnmapper(o)
	b := newArgv("codex", "exec", "--json")
	switch o.perm() {
	case PermPlan:
		b.add("--sandbox=read-only")
	case PermEdit:
		b.add("--sandbox=workspace-write")
	}
	if o.Model != "" {
		b.add("--model=" + o.Model)
	}
	if o.Cwd != "" {
		b.add("--cd=" + o.Cwd)
	}
	if o.Effort != "" {
		b.add("--config=model_reasoning_effort=" + tomlString(o.Effort))
	}
	if o.AppendSystemPrompt != "" {
		b.text("--config=developer_instructions=", tomlString(o.AppendSystemPrompt))
	}
	u.no(OptAllowTools, "codex exec takes no tool rules; they are config.toml or requirements.toml only")
	u.no(OptDenyTools, "codex exec takes no tool rules; they are config.toml or requirements.toml only")
	u.no(OptMaxTurns, "codex exec has no turn limit")
	u.no(OptMaxBudgetUSD, "codex exec has no spend cap")
	b.add(o.Extra...)
	if o.Resume != "" {
		b.add("resume", o.Resume)
	}
	b.add("-")
	return b.command(o.Prompt, ""), u.out, nil
}

// tomlString quotes s as a TOML basic string; JSON's escapes are a subset.
func tomlString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (codex) NewParser(Options) Parser { return &codexParser{open: map[string]bool{}} }

// codexParser reads `codex exec --json` JSONL. Event shapes: codex-rs
// exec/src/exec_events.rs, and real 0.99.0 streams (internal/eval/testdata).
// Tool errors are a command that exited non-zero, a failed/declined item, or an
// item that started and never completed.
type codexParser struct {
	open      map[string]bool // started tool items, by id
	order     []string        // open ids in start order
	usage     *Usage
	lastText  string
	session   string
	completed bool // a turn.completed arrived
	failed    bool // a turn.failed arrived
	errored   bool // an error arrived since the last turn.completed
}

func codexTool(it map[string]any) (name string, input any, ok bool) {
	switch str(it, "type") {
	case "command_execution":
		return "command_execution", map[string]any{"command": it["command"]}, true
	case "file_change":
		return "file_change", map[string]any{"changes": it["changes"]}, true
	case "mcp_tool_call":
		return str(it, "server") + "/" + str(it, "tool"), it["arguments"], true
	case "web_search":
		return "web_search", map[string]any{"query": it["query"]}, true
	}
	return "", nil, false
}

func (p *codexParser) Feed(line []byte) []Event {
	m := jsonObject(line)
	if m == nil {
		return nil
	}
	switch str(m, "type") {
	case "thread.started":
		p.session = str(m, "thread_id")
		return []Event{{Type: EvSessionStart, Agent: "codex", Session: p.session}}
	case "turn.completed":
		p.completed, p.errored = true, false
		us := obj(m, "usage")
		if p.usage == nil {
			p.usage = &Usage{}
		}
		p.usage.InputTokens += int64(num(us, "input_tokens")) // includes cached_input_tokens
		p.usage.CachedTokens += int64(num(us, "cached_input_tokens"))
		p.usage.OutputTokens += int64(num(us, "output_tokens"))
	case "turn.failed", "error":
		msg := str(obj(m, "error"), "message")
		if msg == "" {
			msg = str(m, "message")
		}
		if str(m, "type") == "turn.failed" {
			p.failed = true
		} else {
			p.errored = true
		}
		return []Event{errorEvent(msg)}
	case "item.started":
		it := obj(m, "item")
		name, in, ok := codexTool(it)
		if id := str(it, "id"); ok && id != "" && !p.open[id] {
			p.open[id] = true
			p.order = append(p.order, id)
			return []Event{{Type: EvToolCall, ID: id, Name: name, Input: rawJSON(in)}}
		}
	case "item.completed":
		return p.completedItem(obj(m, "item"))
	}
	return nil
}

func (p *codexParser) completedItem(it map[string]any) []Event {
	id := str(it, "id")
	switch str(it, "type") {
	case "agent_message":
		p.lastText = str(it, "text")
		return []Event{{Type: EvMessage, Role: "assistant", Text: p.lastText}}
	case "error": // a config warning item, not a failed tool
		return []Event{warning(str(it, "message"))}
	}
	name, in, ok := codexTool(it)
	if !ok {
		return nil
	}
	var evs []Event
	if p.open[id] {
		delete(p.open, id)
	} else { // completed without a start event
		evs = append(evs, Event{Type: EvToolCall, ID: id, Name: name, Input: rawJSON(in)})
	}
	st := str(it, "status")
	good := st != "failed" && st != "declined"
	if str(it, "type") == "command_execution" && num(it, "exit_code") != 0 {
		good = false
	}
	out := str(it, "aggregated_output")
	if e := obj(it, "error"); e != nil && out == "" {
		out = str(e, "message")
	}
	return append(evs, Event{Type: EvToolResult, ID: id, OK: ptr(good), Output: out})
}

func (p *codexParser) Finish() ([]Event, *Event) {
	var evs []Event
	for _, id := range p.order { // started, never completed: cut off before codex could report it
		if p.open[id] {
			evs = append(evs, Event{Type: EvToolResult, ID: id, OK: ptr(false), Output: "no result: the run ended before the tool call completed"})
		}
	}
	if !p.completed && !p.failed {
		return evs, nil
	}
	return evs, &Event{Type: EvResult, OK: ptr(p.completed && !p.failed && !p.errored), Text: p.lastText, Session: p.session, Usage: p.usage}
}
