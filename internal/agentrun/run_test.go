package agentrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The tests re-execute the test binary as the agent: a symlink named like the
// agent's binary points at it, and AGENTRUN_FAKE picks what it does.
func TestMain(m *testing.M) {
	if sc := os.Getenv("AGENTRUN_FAKE"); sc != "" {
		os.Exit(fakeAgent(sc))
	}
	os.Exit(m.Run())
}

func fakeAgent(scenario string) int {
	exit, _ := strconv.Atoi(os.Getenv("AGENTRUN_FAKE_EXIT"))
	switch scenario {
	case "stream": // print a fixture, as the vendor would
		b, err := os.ReadFile(os.Getenv("AGENTRUN_FAKE_FILE"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 99
		}
		os.Stdout.Write(b)
		fmt.Fprintln(os.Stderr, "child stderr line")
		return exit
	case "garbage": // nothing parseable, then a crash
		fmt.Println("Segmentation banner")
		fmt.Println("{not json")
		fmt.Fprintln(os.Stderr, "child stderr line")
		return 3
	case "silent":
		return exit
	case "hang": // announce the session, then never finish
		fmt.Println(`{"type":"system","subtype":"init","session_id":"h1","model":"m"}`)
		time.Sleep(time.Minute)
	case "echo": // a claude result whose text is what the agent saw
		in, _ := io.ReadAll(os.Stdin)
		wd, _ := os.Getwd()
		fmt.Printf("{\"type\":\"result\",\"subtype\":\"success\",\"result\":%q}\n", "stdin="+string(in)+" wd="+wd)
	case "envdump": // plain agents: which of these variables the child inherited
		for _, k := range []string{"COPILOT_ALLOW_ALL", "COPILOT_ASSISTED_APPROVAL", "OPENCODE_PERMISSION", "CLAUDE_CONFIG_DIR"} {
			v, ok := os.LookupEnv(k)
			fmt.Printf("%s set=%v value=%s\n", k, ok, v)
		}
	case "bigline": // a line over the cap with no newline, then a valid result
		os.Stdout.Write([]byte(`{"type":"assistant","message":{"content":[{"type":"text","text":"`))
		chunk := bytes.Repeat([]byte("x"), 1<<20)
		for i := 0; i < 9; i++ {
			os.Stdout.Write(chunk)
		}
		fmt.Println(`"}]}}`)
		fmt.Println(`{"type":"result","subtype":"success","result":"after the big line"}`)
	case "policy": // gemini: report the --policy file it was given, as a gemini result
		var path, body string
		for _, a := range os.Args[1:] {
			if p, ok := strings.CutPrefix(a, "--policy="); ok {
				path = p
				b, _ := os.ReadFile(p)
				body = string(b)
			}
		}
		fmt.Printf("{\"type\":\"message\",\"role\":\"assistant\",\"content\":%q}\n", path+"\n"+body)
		fmt.Println(`{"type":"result","status":"success"}`)
	case "args": // plain agents: stdout is the answer
		fmt.Println(strings.Join(os.Args[1:], "\n"))
	}
	return 0
}

// fakeAgent installs a fake binary called name and points PATH at it only.
func installFake(t *testing.T, name, scenario string, env map[string]string) {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		name += ".exe" // exec.LookPath wants an extension from PATHEXT
	}
	if err := os.Symlink(exe, filepath.Join(dir, name)); err != nil {
		t.Skipf("symlink: %v", err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("AGENTRUN_FAKE", scenario)
	for k, v := range env {
		t.Setenv(k, v)
	}
}

func streamFile(t *testing.T, file string, exit int) map[string]string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"AGENTRUN_FAKE_FILE": abs, "AGENTRUN_FAKE_EXIT": strconv.Itoa(exit)}
}

type collected struct{ evs []Event }

func (c *collected) sink(ev Event) { c.evs = append(c.evs, ev) }

func (c *collected) count(typ string) (n int) {
	for _, ev := range c.evs {
		if ev.Type == typ {
			n++
		}
	}
	return n
}

// finalResult asserts the one-result rule and returns that result.
func (c *collected) finalResult(t *testing.T) Event {
	t.Helper()
	if n := c.count(EvResult); n != 1 {
		t.Fatalf("%d result events, want exactly 1: %v", n, c.types())
	}
	last := c.evs[len(c.evs)-1]
	if last.Type != EvResult || last.OK == nil || last.DurationMs == nil {
		t.Fatalf("last event %+v is not a complete result", last)
	}
	return last
}

func (c *collected) types() []string {
	var ts []string
	for _, ev := range c.evs {
		ts = append(ts, ev.Type)
	}
	return ts
}

func (c *collected) errors() []string {
	var ms []string
	for _, ev := range c.evs {
		if ev.Type == EvError {
			ms = append(ms, ev.Message)
		}
	}
	return ms
}

func TestRunLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name     string
		agent    string
		scenario string
		env      map[string]string
		noBinary bool
		wantOK   bool
		wantErrs []string // substrings of the error events, in order
		check    func(t *testing.T, c *collected, res Event)
	}{
		{name: "clean success", agent: "claude", scenario: "stream", env: streamFile(t, "claude-success.jsonl", 0), wantOK: true,
			check: func(t *testing.T, c *collected, res Event) {
				if c.evs[0].Type != EvSessionStart || res.CostUSD == nil || *res.CostUSD != 0.42 || res.Text != "Done." {
					t.Errorf("events %v result %+v", c.types(), res)
				}
			}},
		{name: "vendor-reported failure", agent: "claude", scenario: "stream", env: streamFile(t, "claude-max-turns.jsonl", 1),
			wantErrs: []string{"error_max_turns"}}, // the vendor's own error; no duplicate for the exit status
		{name: "vendor success but non-zero exit", agent: "gemini", scenario: "stream", env: streamFile(t, "gemini-success.jsonl", 53),
			wantErrs: []string{"exited with status 53"}},
		{name: "non-zero exit with garbage output", agent: "claude", scenario: "garbage",
			wantErrs: []string{"exited with status 3"}},
		{name: "exit 0 without a result", agent: "codex", scenario: "silent",
			wantErrs: []string{"exited without reporting a result"}},
		{name: "codex cut off mid tool call", agent: "codex", scenario: "stream", env: map[string]string{
			"AGENTRUN_FAKE_FILE": mustAbs(t, "testdata/codex-cut-off.jsonl"), "AGENTRUN_FAKE_EXIT": "0"},
			wantErrs: []string{"exited without reporting a result"},
			check: func(t *testing.T, c *collected, res Event) {
				// The open tool call is closed before the result.
				types := strings.Join(c.types(), " ")
				if !strings.Contains(types, "tool.call tool.result error result") {
					t.Errorf("events: %s", types)
				}
			}},
		{name: "binary not found", agent: "claude", noBinary: true, wantErrs: []string{`binary "claude" not found`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.noBinary {
				t.Setenv("PATH", t.TempDir())
			} else {
				installFake(t, tc.agent, tc.scenario, tc.env)
			}
			var c collected
			var stderr bytes.Buffer
			res, err := Run(context.Background(), base(tc.agent, nil), c.sink, &stderr)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.finalResult(t); got.OK == nil || *got.OK != tc.wantOK || *res.OK != tc.wantOK {
				t.Errorf("ok = %v, want %v", got.OK, tc.wantOK)
			}
			gotErrs := c.errors()
			if len(gotErrs) != len(tc.wantErrs) {
				t.Fatalf("errors %q, want %q", gotErrs, tc.wantErrs)
			}
			for i, w := range tc.wantErrs {
				if !strings.Contains(gotErrs[i], w) {
					t.Errorf("error %d = %q, want it to contain %q", i, gotErrs[i], w)
				}
			}
			if tc.check != nil {
				tc.check(t, &c, res)
			}
			// The child's stderr is passed through and never enters the stream.
			if !tc.noBinary && tc.scenario != "silent" && !strings.Contains(stderr.String(), "child stderr line") {
				t.Errorf("stderr %q lacks the child's output", stderr.String())
			}
			for _, ev := range c.evs {
				if strings.Contains(ev.Text+ev.Message+ev.Output, "child stderr line") {
					t.Errorf("stderr leaked into the event stream: %+v", ev)
				}
			}
		})
	}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// Cancelling the context kills the agent, and the run still ends in one
// result. The cancel fires on the first streamed event, which also proves
// events are delivered while the process is still running.
func TestRunCancel(t *testing.T) {
	installFake(t, "claude", "hang", nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var c collected
	sink := func(ev Event) {
		c.sink(ev)
		if ev.Type == EvSessionStart {
			cancel()
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := Run(ctx, base("claude", nil), sink, &bytes.Buffer{}); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return after cancel: the agent was not killed")
	}
	res := c.finalResult(t)
	if *res.OK || len(c.errors()) != 1 || !strings.Contains(c.errors()[0], "cancelled") {
		t.Errorf("result %+v errors %q", res, c.errors())
	}
	if c.evs[0].Type != EvSessionStart {
		t.Errorf("first event %v", c.types())
	}
}

// A context cancelled before the start still yields one result.
func TestRunCancelledBeforeStart(t *testing.T) {
	installFake(t, "claude", "hang", nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var c collected
	if _, err := Run(ctx, base("claude", nil), c.sink, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if res := c.finalResult(t); *res.OK {
		t.Errorf("result %+v", res)
	}
}

// The prompt reaches claude on stdin and cwd becomes its working directory.
func TestRunStdinAndCwd(t *testing.T) {
	installFake(t, "claude", "echo", nil)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var c collected
	res, err := Run(context.Background(), base("claude", func(o *Options) { o.Cwd = dir; o.Prompt = "hello there" }), c.sink, &bytes.Buffer{})
	if err != nil || !*res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	if want := "stdin=hello there wd=" + dir; res.Text != want {
		t.Errorf("text %q, want %q", res.Text, want)
	}
}

// Gemini's plan mode gets a policy file that removes exit_plan_mode: it exists
// while the agent runs, holds the rule, and is gone afterwards.
func TestRunGeminiPlanPolicy(t *testing.T) {
	installFake(t, "gemini", "policy", nil)
	var c collected
	res, err := Run(context.Background(), base("gemini", func(o *Options) { o.Permission = PermPlan }), c.sink, &bytes.Buffer{})
	if err != nil || !*res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	path, body, _ := strings.Cut(res.Text, "\n")
	if path == "" || strings.Contains(path, TmpDir) || !strings.Contains(body, `toolName = "exit_plan_mode"`) || !strings.Contains(body, `decision = "deny"`) {
		t.Fatalf("policy path %q body %q", path, body)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("policy file %s still exists after the run: %v", path, err)
	}
}

// Plain agents (stream unconfirmed): session.start, one message, result, and the
// argv the driver built is what the process got.
func TestRunPlainAgent(t *testing.T) {
	installFake(t, "copilot", "args", nil)
	var c collected
	res, err := Run(context.Background(), base("copilot", func(o *Options) { o.Permission = "edit"; o.Model = "m1" }), c.sink, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.types(), " "); got != "session.start message result" {
		t.Errorf("events %s", got)
	}
	if want := "-s\n--allow-tool=write\n--model=m1\n--prompt=do it"; res.Text != want || !*res.OK {
		t.Errorf("result %+v, want text %q", res, want)
	}
}

// Unmapped options are warned about before the process starts; Strict refuses
// without starting anything.
func TestRunUnmappedOptions(t *testing.T) {
	installFake(t, "gemini", "stream", streamFile(t, "gemini-success.jsonl", 0))
	withTurns := func(o *Options) { o.MaxTurns = 5; o.Effort = "high" }

	var c collected
	if _, err := Run(context.Background(), base("gemini", withTurns), c.sink, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.types(), " "); !strings.HasPrefix(got, "warning warning session.start") {
		t.Errorf("events %s: want the two warnings first", got)
	}
	for i, opt := range []string{"maxTurns", "effort"} { // one warning each, in option order
		if m := c.evs[i].Message; !strings.Contains(m, "gemini") || !strings.Contains(m, opt) {
			t.Errorf("warning %d = %q", i, m)
		}
	}
	c.finalResult(t)

	var strict collected
	_, err := Run(context.Background(), base("gemini", func(o *Options) { withTurns(o); o.Strict = true }), strict.sink, &bytes.Buffer{})
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "maxTurns") {
		t.Errorf("strict: err = %v", err)
	}
	if len(strict.evs) != 0 {
		t.Errorf("strict run sent events: %v", strict.types())
	}
}

// Run refuses before starting anything: invalid options, a bypass flag in Extra.
func TestRunRefusals(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for name, o := range map[string]Options{
		"unknown agent": {Agent: "vim", Prompt: "p"},
		"shell allow":   {Agent: "claude", Prompt: "p", AllowTools: []string{"Bash"}},
		"no prompt":     {Agent: "claude"},
	} {
		var c collected
		if _, err := Run(context.Background(), o, c.sink, &bytes.Buffer{}); !errors.Is(err, ErrUsage) || len(c.evs) != 0 {
			t.Errorf("%s: err %v events %v", name, err, c.types())
		}
	}
}

// The child never inherits a variable that switches on auto-approval: the run
// drops it, says which (by name), and still passes other variables through.
func TestRunDropsForbiddenEnv(t *testing.T) {
	installFake(t, "copilot", "envdump", nil)
	t.Setenv("COPILOT_ALLOW_ALL", "secret-value-1")
	t.Setenv("COPILOT_ASSISTED_APPROVAL", "true")
	t.Setenv("OPENCODE_PERMISSION", `{"bash":"allow"}`)
	t.Setenv("CLAUDE_CONFIG_DIR", "/keep/me") // config location: not stripped
	var c collected
	res, err := Run(context.Background(), base("copilot", nil), c.sink, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"COPILOT_ALLOW_ALL", "COPILOT_ASSISTED_APPROVAL", "OPENCODE_PERMISSION"} {
		if !strings.Contains(res.Text, k+" set=false") {
			t.Errorf("%s reached the child:\n%s", k, res.Text)
		}
	}
	if !strings.Contains(res.Text, "CLAUDE_CONFIG_DIR set=true value=/keep/me") {
		t.Errorf("config variable was stripped:\n%s", res.Text)
	}
	var warned []string
	for _, ev := range c.evs {
		if ev.Type == EvWarning {
			warned = append(warned, ev.Message)
		}
	}
	if len(warned) != 3 {
		t.Fatalf("warnings %q, want one per dropped variable", warned)
	}
	for i, k := range []string{"COPILOT_ALLOW_ALL", "COPILOT_ASSISTED_APPROVAL", "OPENCODE_PERMISSION"} {
		if !strings.Contains(warned[i], k) {
			t.Errorf("warning %d = %q", i, warned[i])
		}
	}
	if strings.Contains(strings.Join(warned, ""), "secret-value-1") || strings.Contains(strings.Join(warned, ""), `"bash"`) {
		t.Errorf("a warning leaked a value: %q", warned)
	}
}

// A line over the cap is dropped whole with one warning; the next line is read.
func TestRunOverlongLine(t *testing.T) {
	installFake(t, "claude", "bigline", nil)
	var c collected
	res, err := Run(context.Background(), base("claude", nil), c.sink, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if !*res.OK || res.Text != "after the big line" {
		t.Errorf("result %+v", res)
	}
	var warns int
	for _, ev := range c.evs {
		if ev.Type == EvWarning && strings.Contains(ev.Message, "longer than") {
			warns++
		}
		if ev.Type == EvMessage {
			t.Errorf("a fragment of the long line was parsed: %.60s", ev.Text)
		}
	}
	if warns != 1 {
		t.Errorf("%d overflow warnings, want 1", warns)
	}
}

func TestLineWriterCap(t *testing.T) {
	var got []string
	over := 0
	w := &lineWriter{fn: func(l []byte) { got = append(got, string(l)) }, overflow: func() { over++ }}
	big := bytes.Repeat([]byte("y"), maxLine+1)
	w.Write([]byte("a\nb"))
	w.Write([]byte("c\n"))
	w.Write(big)           // no newline: dropped
	w.Write([]byte("zzz")) // still the same line
	w.Write([]byte("\nok\n"))
	w.Write(append(append([]byte(nil), big...), '\n')) // over the cap in one write, newline included
	w.Write([]byte("tail"))
	w.flush()
	if strings.Join(got, "|") != "a|bc|ok|tail" || over != 2 {
		t.Errorf("lines %q overflow %d", got, over)
	}
}

// --timeout ends the run with ok false and an error that says so, which is
// not what a cancel says.
func TestRunTimeout(t *testing.T) {
	installFake(t, "claude", "hang", nil)
	var c collected
	res, err := Run(context.Background(), base("claude", func(o *Options) { o.Timeout = 300 * time.Millisecond }), c.sink, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	c.finalResult(t)
	if *res.OK || len(c.errors()) != 1 || !strings.Contains(c.errors()[0], "timed out after 300ms") || strings.Contains(c.errors()[0], "cancelled") {
		t.Errorf("result %+v errors %q", res, c.errors())
	}
}
