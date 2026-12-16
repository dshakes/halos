package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/dshakes/halos/internal/agentrun"
)

// Command is an argv plus optional stdin, run inside the environment.
type Command struct {
	Args  []string
	Stdin string
}

// Usage is what a driver extracts from a headless run's output.
type Usage struct {
	CostUSD float64
	// Turns is model round trips in the agent loop (Claude num_turns, Gemini
	// API requests). 0 when the harness does not report it (Codex exec emits one
	// turn.completed per prompt, not per model call).
	Turns      int
	DurationMs int64
	Tokens     int64 // input + output (+ cache) tokens
	// InputTokens includes CachedTokens (cache reads); OutputTokens includes
	// reasoning tokens. Used for cache-hit rate and price-table cost estimates.
	InputTokens  int64
	OutputTokens int64
	CachedTokens int64
	ToolErrors   int
	ToolCalls    int
	Failed       bool   // harness reported the run as failed/errored
	Error        string // message when Failed
}

// Driver knows how to run one harness headlessly and read its output. Unknown
// output fields are always tolerated.
type Driver interface {
	Name() string
	Command(t *Task, v Variant) Command
	// SettingsPath is where the rendered managed settings must appear inside
	// the environment for the CLI to pick them up.
	SettingsPath() string
	Parse(stdout []byte) (Usage, error)
}

// Drivers returns the built-in drivers keyed by Variant.Harness.
func Drivers() map[string]Driver {
	return map[string]Driver{"claude": ClaudeDriver{}, "codex": CodexDriver{}, "gemini": GeminiDriver{}}
}

func num(m map[string]any, k string) float64 { f, _ := m[k].(float64); return f }
func obj(m map[string]any, k string) map[string]any {
	o, _ := m[k].(map[string]any)
	return o
}
func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

// ClaudeDriver runs `claude -p` with stream-json output.
type ClaudeDriver struct{}

func (ClaudeDriver) Name() string { return "claude" }

// SettingsPath is Claude Code's Linux managed-settings location.
func (ClaudeDriver) SettingsPath() string { return "/etc/claude-code/managed-settings.json" }

// Command: verified against claude 2.1.280 in test/uat (`halo eval run` with
// the DockerRunner): --restricted keeps Write/Edit, stream-json needs --verbose.
func (ClaudeDriver) Command(t *Task, v Variant) Command {
	turns := t.MaxTurns
	if turns == 0 {
		turns = 30
	}
	args := []string{"claude", "-p", t.Prompt, "--restricted", "--output-format", "stream-json", "--verbose",
		"--max-turns", strconv.Itoa(turns), "--permission-mode", "acceptEdits"}
	if t.BudgetUSD > 0 {
		args = append(args, "--max-budget-usd", strconv.FormatFloat(t.BudgetUSD, 'f', -1, 64))
	}
	if v.Model != "" {
		args = append(args, "--model", v.Model)
	}
	return Command{Args: args}
}

// Parse reads the stream with the agentrun Claude parser (`halo run` uses the
// same one) and folds its events into Usage.
func (ClaudeDriver) Parse(out []byte) (Usage, error) {
	events, complete, err := agentrun.Replay("claude", out)
	if err != nil {
		return Usage{}, err
	}
	u := usageFrom(events)
	if !complete {
		return u, fmt.Errorf("claude: no result message in stream output")
	}
	return u, nil
}

// CodexDriver runs `codex exec --json` with the prompt on stdin.
type CodexDriver struct{}

func (CodexDriver) Name() string { return "codex" }

// SettingsPath is the verified Unix managed_config.toml location (internal/harness/FACTS.md).
func (CodexDriver) SettingsPath() string { return "/etc/codex/managed_config.toml" }

// Command: --skip-git-repo-check is required because the trial's /work is
// not a trusted git repo (codex 0.58.0 exits 1 "Not inside a trusted
// directory" without it; seen in test/uat).
func (CodexDriver) Command(t *Task, v Variant) Command {
	args := []string{"codex", "exec", "--json", "--skip-git-repo-check", "--sandbox", "workspace-write"}
	if v.Model != "" {
		args = append(args, "-m", v.Model)
	}
	return Command{Args: append(args, "-"), Stdin: t.Prompt}
}

// Parse reads JSONL events. Codex reports no cost, so CostUSD stays 0.
// Event shapes verified against codex-rs/exec/src/exec_events.rs (FACTS.md).
//
// Tool errors: a command_execution item that completed with a non-zero
// exit_code or status failed/declined (codex 0.99 emits both, e.g. exit_code 1
// + status "failed"; test/uat/testdata), a failed MCP/other tool item, or a
// tool item that started but never completed (cut off by a timeout).
//
// Not countable here: a call whose sandbox cannot start at all. On a kernel
// without Landlock, codex 0.99 emits NOTHING for the exec_command (no
// item.started, no error item; it exits 0) and only the model sees
// "Sandbox(LandlockRestrict)". DockerRunner's sandbox preflight catches that
// case instead and marks the cell unavailable.
func (CodexDriver) Parse(out []byte) (Usage, error) {
	events, complete, err := agentrun.Replay("codex", out)
	if err != nil {
		return Usage{}, err
	}
	// Besides the synthesized result there is no event: nothing recognised.
	if !complete && len(events) <= 1 {
		return Usage{}, fmt.Errorf("codex: no recognised events in output")
	}
	return usageFrom(events), nil
}

// usageFrom folds a replayed agentrun stream into Usage. Tool calls and errors
// are counted from tool.call / tool.result events, a failure from any error
// event (Error is the last one's message).
func usageFrom(events []agentrun.Event) Usage {
	var u Usage
	for _, ev := range events {
		switch ev.Type {
		case agentrun.EvToolCall:
			u.ToolCalls++
		case agentrun.EvToolResult:
			if ev.OK != nil && !*ev.OK {
				u.ToolErrors++
			}
		case agentrun.EvError:
			u.Failed, u.Error = true, ev.Message
		case agentrun.EvResult:
			if ev.CostUSD != nil {
				u.CostUSD = *ev.CostUSD
			}
			if ev.Turns != nil {
				u.Turns = *ev.Turns
			}
			if ev.DurationMs != nil {
				u.DurationMs = *ev.DurationMs
			}
			if us := ev.Usage; us != nil {
				u.InputTokens, u.OutputTokens, u.CachedTokens = us.InputTokens, us.OutputTokens, us.CachedTokens
				u.Tokens = us.InputTokens + us.OutputTokens
			}
		}
	}
	return u
}

// GeminiDriver runs `gemini -p ... --output-format json`.
// Flags, settings path and the JSON stats shape are verified against the docs and
// source (internal/harness/FACTS.md); not run against a real CLI.
type GeminiDriver struct{}

func (GeminiDriver) Name() string { return "gemini" }

func (GeminiDriver) SettingsPath() string { return "/etc/gemini-cli/settings.json" }

func (GeminiDriver) Command(t *Task, v Variant) Command {
	args := []string{"gemini", "-p", t.Prompt, "--output-format", "json"}
	if v.Model != "" {
		args = append(args, "-m", v.Model)
	}
	return Command{Args: args}
}

func (GeminiDriver) Parse(out []byte) (Usage, error) {
	var u Usage
	var doc map[string]any
	// The output is one JSON document, possibly preceded by log noise.
	if i := bytes.IndexByte(out, '{'); i >= 0 {
		_ = json.Unmarshal(out[i:], &doc)
	}
	if doc == nil {
		return u, fmt.Errorf("gemini: no JSON document in output")
	}
	stats := obj(doc, "stats")
	for _, mv := range obj(stats, "models") {
		if mm, ok := mv.(map[string]any); ok {
			tk := obj(mm, "tokens")
			u.Tokens += int64(num(tk, "total"))
			u.InputTokens += int64(num(tk, "prompt")) // includes cached
			u.CachedTokens += int64(num(tk, "cached"))
			u.OutputTokens += int64(num(tk, "candidates") + num(tk, "thoughts"))
			u.Turns += int(num(obj(mm, "api"), "totalRequests"))
		}
	}
	tools := obj(stats, "tools")
	u.ToolErrors = int(num(tools, "totalFail"))
	u.ToolCalls = int(num(tools, "totalCalls"))
	if e := obj(doc, "error"); e != nil {
		u.Failed, u.Error = true, str(e, "message")
	}
	return u, nil
}
