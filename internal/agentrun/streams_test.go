package agentrun

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// encode writes events as `halo run --json` does: one object per line.
func encode(t *testing.T, evs []Event) []string {
	t.Helper()
	var out []string
	for _, ev := range evs {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.TrimSuffix(b.String(), "\n"))
	}
	return out
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Each vendor fixture must produce exactly this event sequence, ending in one
// result. claude-*.jsonl are shaped after the stream the eval driver reads
// (verified against claude 2.1.280 in test/uat); gemini-*.jsonl are built from
// the event types in gemini-cli packages/core/src/output/types.ts; grok-success
// holds the example lines in the Grok Build headless-mode doc; the codex files
// are real codex-cli 0.99.0 streams copied from internal/eval/testdata.
func TestStreams(t *testing.T) {
	for _, tc := range []struct {
		name, agent, file string
		complete          bool
		want              []string
	}{
		{"claude success", "claude", "claude-success.jsonl", true, []string{
			`{"type":"session.start","schema":"halo.run/v1","agent":"claude","session":"s1","model":"claude-sonnet","cwd":"/work"}`,
			`{"type":"message","role":"assistant","text":"Reading."}`,
			`{"type":"tool.call","id":"t1","name":"Read","input":{"file_path":"a.go"}}`,
			`{"type":"tool.result","id":"t1","ok":true,"output":"package a"}`,
			`{"type":"tool.result","id":"t2","ok":false,"output":"boom"}`,
			`{"type":"message","role":"assistant","text":"Done."}`,
			`{"type":"result","session":"s1","text":"Done.","ok":true,"turns":3,"durationMs":9000,"usage":{"inputTokens":130,"outputTokens":5,"cachedTokens":100},"costUSD":0.42}`,
		}},
		{"claude error_max_turns", "claude", "claude-max-turns.jsonl", true, []string{
			`{"type":"session.start","schema":"halo.run/v1","agent":"claude","session":"s2","model":"claude-sonnet","cwd":"/work"}`,
			`{"type":"error","message":"error_max_turns"}`,
			`{"type":"result","session":"s2","ok":false,"turns":30,"costUSD":1}`,
		}},
		{"claude is_error with success subtype", "claude", "claude-auth-error.jsonl", true, []string{
			`{"type":"error","message":"Invalid API key"}`,
			`{"type":"result","session":"s3","text":"Invalid API key","ok":false}`,
		}},
		{"claude stream without a result", "claude", "codex-tool-success.jsonl", false, []string{ // not a claude stream at all
			`{"type":"result","ok":false}`,
		}},
		{"codex tool success", "codex", "codex-tool-success.jsonl", true, []string{
			`{"type":"session.start","schema":"halo.run/v1","agent":"codex","session":"01a0f7ec-6768-79e0-8d75-d2f691bb0380"}`,
			`{"type":"tool.call","id":"item_0","name":"command_execution","input":{"command":"/bin/bash -lc 'echo 42 > answer.txt'"}}`,
			`{"type":"tool.result","id":"item_0","ok":true}`,
			`{"type":"message","role":"assistant","text":"UAT-MOCK-ANSWER tool step done"}`,
			`{"type":"result","session":"01a0f7ec-6768-79e0-8d75-d2f691bb0380","text":"UAT-MOCK-ANSWER tool step done","ok":true,"usage":{"inputTokens":24,"outputTokens":14,"cachedTokens":0}}`,
		}},
		{"codex command failed", "codex", "codex-command-failed.jsonl", true, []string{
			`{"type":"session.start","schema":"halo.run/v1","agent":"codex","session":"01a0f7ec-686f-7482-bbd1-f570dc0b0bcc"}`,
			`{"type":"tool.call","id":"item_0","name":"command_execution","input":{"command":"/bin/bash -lc 'echo 42 > answer.txt'"}}`,
			`{"type":"tool.result","id":"item_0","ok":false,"output":"/bin/bash: line 1: answer.txt: Is a directory\n"}`,
			`{"type":"message","role":"assistant","text":"UAT-MOCK-ANSWER tool step done"}`,
			`{"type":"result","session":"01a0f7ec-686f-7482-bbd1-f570dc0b0bcc","text":"UAT-MOCK-ANSWER tool step done","ok":true,"usage":{"inputTokens":24,"outputTokens":14,"cachedTokens":0}}`,
		}},
		{"gemini success", "gemini", "gemini-success.jsonl", true, []string{
			`{"type":"session.start","schema":"halo.run/v1","agent":"gemini","session":"g1","model":"gemini-2.5-pro"}`,
			`{"type":"message","role":"assistant","text":"Let me look."}`,
			`{"type":"tool.call","id":"c1","name":"read_file","input":{"path":"a.go"}}`,
			`{"type":"tool.result","id":"c1","ok":true,"output":"package a"}`,
			`{"type":"tool.call","id":"c2","name":"run_shell_command","input":{"command":"false"}}`,
			`{"type":"tool.result","id":"c2","ok":false,"output":"exit 1"}`,
			`{"type":"warning","message":"slow tool"}`,
			`{"type":"message","role":"assistant","text":"All fixed."}`,
			`{"type":"result","session":"g1","text":"All fixed.","ok":true,"durationMs":8000,"usage":{"inputTokens":40,"outputTokens":10,"cachedTokens":30}}`,
		}},
		{"gemini error", "gemini", "gemini-error.jsonl", true, []string{
			`{"type":"session.start","schema":"halo.run/v1","agent":"gemini","session":"g2","model":"m"}`,
			`{"type":"error","message":"quota exceeded"}`,
			`{"type":"result","session":"g2","ok":false}`,
		}},
		{"grok streaming-messages-json", "grok", "grok-success.jsonl", true, []string{
			`{"type":"session.start","schema":"halo.run/v1","agent":"grok","session":"abc123","model":"grok-4.6","cwd":"/repo"}`,
			`{"type":"message","role":"assistant","text":"Let me read the file."}`,
			`{"type":"tool.call","id":"call_1","name":"read_file","input":{"path":"src/main.rs"}}`,
			`{"type":"tool.result","id":"call_1","ok":true,"output":"fn main() {}"}`,
			// duration_ms 0 is a placeholder in Grok's result line, so it is absent here.
			`{"type":"result","session":"abc123","text":"Here's a summary...","ok":true,"turns":7,"usage":{"inputTokens":812,"outputTokens":210,"cachedTokens":0}}`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evs, complete, err := Replay(tc.agent, fixture(t, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if complete != tc.complete {
				t.Errorf("complete = %v, want %v", complete, tc.complete)
			}
			if got := encode(t, evs); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// Codex edge cases the eval tests pin: a tool item that started and never
// completed is closed as a failed result, a stream with only `error` is not a
// completed run, and an error after the last turn fails an otherwise complete one.
func TestCodexStreamEdges(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		complete  bool
		wantOK    bool
		wantTail  []string // the events before the result
	}{
		{"cut off mid tool call", `{"type":"thread.started","thread_id":"t"}
{"type":"item.started","item":{"id":"c1","type":"command_execution","command":"ls"}}`, false, false, []string{
			`{"type":"session.start","schema":"halo.run/v1","agent":"codex","session":"t"}`,
			`{"type":"tool.call","id":"c1","name":"command_execution","input":{"command":"ls"}}`,
			`{"type":"tool.result","id":"c1","ok":false,"output":"no result: the run ended before the tool call completed"}`,
		}},
		{"turn.failed", `{"type":"turn.failed","error":{"message":"boom"}}`, true, false, []string{`{"type":"error","message":"boom"}`}},
		{"error then recovery", `{"type":"error","message":"Reconnecting... 1/5"}
{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}`, true, true, []string{`{"type":"error","message":"Reconnecting... 1/5"}`}},
		{"error after the last turn", `{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}
{"type":"error","message":"late"}`, true, false, []string{`{"type":"error","message":"late"}`}},
		{"config warning item is not a tool", `{"type":"item.completed","item":{"id":"e1","type":"error","message":"bad config"}}
{"type":"turn.completed","usage":{}}`, true, true, []string{`{"type":"warning","message":"bad config"}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evs, complete, _ := Replay("codex", []byte(tc.out))
			last := evs[len(evs)-1]
			if complete != tc.complete || last.OK == nil || *last.OK != tc.wantOK {
				t.Fatalf("complete %v ok %v, want %v %v", complete, last.OK, tc.complete, tc.wantOK)
			}
			if got := encode(t, evs[:len(evs)-1]); !reflect.DeepEqual(got, tc.wantTail) {
				t.Errorf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.wantTail, "\n"))
			}
		})
	}
}

// Unknown fields, unknown event types and non-JSON lines are skipped, and an
// absent number stays absent: the vendor did not report cost.
func TestStreamTolerance(t *testing.T) {
	in := "not json\n{\"type\":\"future.event\",\"x\":1}\n{broken\n" +
		`{"type":"result","subtype":"success","result":"ok","new_field":{"a":1}}` + "\n"
	evs, complete, _ := Replay("claude", []byte(in))
	if !complete || len(evs) != 1 {
		t.Fatalf("complete %v events %v", complete, evs)
	}
	r := evs[0]
	if r.CostUSD != nil || r.Turns != nil || r.DurationMs != nil || r.Usage != nil {
		t.Errorf("absent facts present: %+v", r)
	}
	if got := encode(t, evs)[0]; got != `{"type":"result","text":"ok","ok":true}` {
		t.Errorf("got %s", got)
	}
	// A vendor-reported zero is not absent.
	evs, _, _ = Replay("claude", []byte(`{"type":"result","subtype":"success","total_cost_usd":0,"num_turns":0}`))
	if got := encode(t, evs)[0]; got != `{"type":"result","ok":true,"turns":0,"costUSD":0}` {
		t.Errorf("got %s", got)
	}
}

func TestReplayUnknownAgent(t *testing.T) {
	if _, _, err := Replay("nope", nil); err == nil {
		t.Fatal("want error")
	}
}
