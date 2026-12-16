package agentrun

import "encoding/json"

// Schema names the event stream `halo run --json` writes: one JSON object per
// line. It is carried on the session.start event.
const Schema = "halo.run/v1"

// Event types.
const (
	EvSessionStart = "session.start"
	EvMessage      = "message"
	EvToolCall     = "tool.call"
	EvToolResult   = "tool.result"
	EvWarning      = "warning"
	EvError        = "error"
	EvResult       = "result"
)

// Event is one halo.run/v1 line. Which fields are set depends on Type
// (ADR-0043). Facts the vendor did not report are absent from the JSON, not
// zero: OK, Turns, DurationMs, Usage and CostUSD are pointers for that reason.
type Event struct {
	Type string `json:"type"`
	// Schema is set on session.start only: the stream's version, halo.run/v1.
	Schema  string `json:"schema,omitempty"`
	Agent   string `json:"agent,omitempty"`
	Session string `json:"session,omitempty"`
	Model   string `json:"model,omitempty"`
	Cwd     string `json:"cwd,omitempty"`
	Role    string `json:"role,omitempty"`
	// Text is the message text or, on result, the agent's final answer.
	Text   string          `json:"text,omitempty"`
	ID     string          `json:"id,omitempty"`
	Name   string          `json:"name,omitempty"`
	Input  json.RawMessage `json:"input,omitempty"`
	OK     *bool           `json:"ok,omitempty"`
	Output string          `json:"output,omitempty"`
	// Message is the text of a warning or error.
	Message    string   `json:"message,omitempty"`
	Turns      *int     `json:"turns,omitempty"`
	DurationMs *int64   `json:"durationMs,omitempty"`
	Usage      *Usage   `json:"usage,omitempty"`
	CostUSD    *float64 `json:"costUSD,omitempty"`
}

// Usage is token usage as the vendor reported it. InputTokens includes
// CachedTokens (cache reads).
type Usage struct {
	InputTokens  int64 `json:"inputTokens"`
	OutputTokens int64 `json:"outputTokens"`
	CachedTokens int64 `json:"cachedTokens"`
}

func ptr[T any](v T) *T { return &v }

func warning(msg string) Event    { return Event{Type: EvWarning, Message: msg} }
func errorEvent(msg string) Event { return Event{Type: EvError, Message: msg} }

func sessionStart(agent, session, model, cwd string) Event {
	return Event{Type: EvSessionStart, Schema: Schema, Agent: agent, Session: session, Model: model, Cwd: cwd}
}
