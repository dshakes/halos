package agentrun

import (
	"bytes"
	"encoding/json"
	"strings"
)

// jsonObject parses a stdout line as a JSON object; banners, progress and any
// other non-JSON line yield nil.
func jsonObject(line []byte) map[string]any {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(line, &m) != nil {
		return nil
	}
	return m
}

func num(m map[string]any, k string) float64 { f, _ := m[k].(float64); return f }
func str(m map[string]any, k string) string  { s, _ := m[k].(string); return s }
func obj(m map[string]any, k string) map[string]any {
	o, _ := m[k].(map[string]any)
	return o
}
func list(m map[string]any, k string) []any { l, _ := m[k].([]any); return l }
func has(m map[string]any, k string) bool   { _, ok := m[k]; return ok }

// rawJSON re-encodes v for an event's input field.
func rawJSON(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // keep > and & readable in tool input
	if enc.Encode(v) != nil {
		return nil
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

// blockText flattens tool output: a string, or a list of {type:"text",text}.
func blockText(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, b := range c {
			if bm, ok := b.(map[string]any); ok {
				if t := str(bm, "text"); t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

// plain reads an agent whose stdout is the final answer as text: nothing in it
// is parsed as events. Used where the vendor's JSON stream is unconfirmed.
type plain struct {
	agent string
	o     Options
	lines []string
}

func (p *plain) Feed(line []byte) []Event {
	p.lines = append(p.lines, string(line))
	return nil
}

func (p *plain) Finish() ([]Event, *Event) {
	text := strings.TrimSpace(strings.Join(p.lines, "\n"))
	evs := []Event{{Type: EvSessionStart, Agent: p.agent, Model: p.o.Model, Cwd: p.o.Cwd, Session: p.o.Resume}}
	if text != "" {
		evs = append(evs, Event{Type: EvMessage, Role: "assistant", Text: text})
	}
	return evs, &Event{Type: EvResult, OK: ptr(true), Text: text}
}
