package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// fakeAgentScript puts a shell script named name first on PATH (and only it).
// It reads the prompt and prints out, then exits with code.
func fakeAgentScript(t *testing.T, name, out string, code int) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script agent")
	}
	dir := t.TempDir()
	// PATH holds only this directory, so the script may use shell builtins only.
	body := "#!/bin/sh\nwhile IFS= read -r _; do :; done\nprintf '%s\\n' \"$FAKE_OUT\"\nexit " + strconv.Itoa(code) + "\n"
	t.Setenv("FAKE_OUT", out)
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil { //nolint:gosec // a test script must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

func TestRunPrintCommand(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want []string // lines that must appear in stdout
		not  []string
	}{
		{"gemini edit", []string{"run", "--agent", "gemini", "--permission", "edit", "--print-command", "fix"},
			[]string{"gemini --output-format=stream-json --approval-mode=auto_edit --prompt=fix"}, []string{"yolo", "warning"}},
		{"prompt with spaces is quoted", []string{"run", "--agent", "copilot", "--print-command", "fix the test"},
			[]string{"copilot -s '--prompt=fix the test'"}, nil},
		{"claude: stdin and dir", []string{"run", "--agent", "claude", "--cwd", "/w", "--print-command", "fix"},
			[]string{"claude -p --output-format=stream-json --verbose", "dir: /w", "stdin: the prompt (3 bytes)"}, nil},
		{"unmapped options are warnings", []string{"run", "--agent", "codex", "--max-turns", "3", "--allow-tool", "Edit", "--print-command", "fix"},
			[]string{"warning: codex: option allowTools not applied: ", "warning: codex: option maxTurns not applied: "}, nil},
		{"repeatable tool flags", []string{"run", "--agent", "claude", "--allow-tool", "Bash(git *)", "--allow-tool", "Edit", "--deny-tool", "Bash(rm *)", "--print-command", "fix"},
			[]string{"'--allowedTools=Bash(git *)' --allowedTools=Edit '--disallowedTools=Bash(rm *)'"}, nil},
		{"every mapped option", []string{"run", "--agent", "claude", "--model", "sonnet", "--permission", "plan", "--append-system-prompt", "brief", "--max-turns", "4", "--max-budget-usd", "1.5", "--effort", "high", "--resume", "s1", "--print-command", "fix"},
			[]string{"--permission-mode=plan --model=sonnet --effort=high --max-turns=4 --max-budget-usd=1.5 --append-system-prompt=brief --resume=s1"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errs := halo(t, tc.args...)
			if code != 0 {
				t.Fatalf("exit %d: %s %s", code, out, errs)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("stdout lacks %q:\n%s", w, out)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(out, n) {
					t.Errorf("stdout has %q:\n%s", n, out)
				}
			}
		})
	}

	t.Run("json", func(t *testing.T) {
		code, out, errs := halo(t, "run", "--agent", "grok", "--permission", "edit", "--max-budget-usd", "2", "--json", "--print-command", "fix")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errs)
		}
		var p printedCommand
		if err := json.Unmarshal([]byte(out), &p); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if p.Agent != "grok" || p.Argv[0] != "grok" || len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "maxBudgetUSD") {
			t.Errorf("%+v", p)
		}
	})
}

func TestRunStdinPrompt(t *testing.T) {
	var out, errb bytes.Buffer
	root := newRoot(&out, &errb)
	root.SetIn(strings.NewReader("from stdin\n"))
	root.SetArgs([]string{"run", "--agent", "claude", "--json", "--print-command", "-"})
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	var p printedCommand
	if err := json.Unmarshal(out.Bytes(), &p); err != nil || p.Stdin != "from stdin\n" {
		t.Errorf("%v %+v", err, p)
	}
}

func TestRunList(t *testing.T) {
	fakeAgentScript(t, "claude", "", 0)
	code, out, errs := halo(t, "run", "--list")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 8 || !strings.HasPrefix(lines[0], "AGENT") || !strings.Contains(lines[0], "ON PATH") || !strings.Contains(lines[0], "STATUS") {
		t.Fatalf("table:\n%s", out)
	}
	for i, want := range []struct{ agent, binary, onPath, status, opts string }{
		{"claude", "claude", "yes", "docs", "permission(ask,edit,plan)"},
		{"codex", "codex", "no", "docs", "model"},
		{"gemini", "gemini", "no", "docs", "resume"},
		{"grok", "grok", "no", "docs", "permission(ask,edit)"},
		{"copilot", "copilot", "no", "UNVERIFIED", "effort"},
		{"cursor", "cursor-agent", "no", "UNVERIFIED", "permission(ask,plan)"},
		{"opencode", "opencode", "no", "UNVERIFIED", "permission(ask,plan)"},
	} {
		f := strings.Fields(lines[i+1])
		if f[0] != want.agent || f[1] != want.binary || f[2] != want.onPath || f[len(f)-1] != want.status || !strings.Contains(lines[i+1], want.opts) {
			t.Errorf("row %d: %q, want %+v", i, lines[i+1], want)
		}
	}

	code, out, _ = halo(t, "run", "--list", "--output", "json")
	var rows []runListRow
	if code != 0 || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 7 || !rows[0].OnPath || rows[1].OnPath {
		t.Errorf("json list: exit %d %v\n%s", code, rows, out)
	}
}

// Exit 2 is a request that could not be run as given, before anything starts.
func TestRunUsageErrors(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // nothing may start
	dir := t.TempDir()
	badFile := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badFile, []byte("agent: claude\nmodle: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extraFile := filepath.Join(dir, "extra.yaml")
	if err := os.WriteFile(extraFile, []byte("agent: claude\nextra: [--yolo]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no agent", []string{"run", "fix"}, "--agent is required"},
		{"unknown agent", []string{"run", "--agent", "vim", "fix"}, "unknown agent"},
		{"no prompt", []string{"run", "--agent", "claude"}, "prompt is empty"},
		{"two prompts", []string{"run", "--agent", "claude", "fix", "it"}, "quote the prompt"},
		{"bad permission", []string{"run", "--agent", "claude", "--permission", "yolo", "fix"}, "permission must be"},
		{"unknown flag", []string{"run", "--agent", "claude", "--bogus", "fix"}, "unknown flag"},
		{"bad number", []string{"run", "--agent", "claude", "--max-turns", "many", "fix"}, "invalid argument"},
		{"strict with unmapped option", []string{"run", "--agent", "gemini", "--max-turns", "3", "--strict", "--print-command", "fix"}, "--strict: gemini cannot honour maxTurns"},
		{"plan the agent cannot enforce", []string{"run", "--agent", "grok", "--permission", "plan", "fix"}, "cannot enforce permission plan"},
		{"passthrough: bypass flag", []string{"run", "--agent", "claude", "fix", "--", "--dangerously-skip-permissions"}, "arguments after -- are not supported"},
		{"passthrough: config-carrying flag", []string{"run", "--agent", "claude", "fix", "--", "--settings", "/tmp/s.json"}, "arguments after -- are not supported"},
		{"passthrough: even a harmless one", []string{"run", "--agent", "claude", "--print-command", "fix", "--", "--add-dir=/x"}, "run the agent's own CLI"},
		{"unscoped shell allow rule", []string{"run", "--agent", "claude", "--allow-tool", "Bash", "fix"}, "refusing allow rule"},
		{"match-all shell allow rule", []string{"run", "--agent", "copilot", "--allow-tool", "shell(*)", "fix"}, "refusing allow rule"},
		{"negative timeout", []string{"run", "--agent", "claude", "--timeout=-1s", "fix"}, "must not be negative"},
		{"bad duration", []string{"run", "--agent", "claude", "--timeout", "soon", "fix"}, "invalid argument"},
		{"extra key in file", []string{"run", "--agent", "claude", "--file", extraFile, "fix"}, "extra"},
		{"unknown key in file", []string{"run", "--agent", "claude", "--file", badFile, "fix"}, "modle"},
		{"missing file", []string{"run", "--agent", "claude", "--file", filepath.Join(dir, "nope.yaml"), "fix"}, "read --file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errs := halo(t, tc.args...)
			if code != 2 || !strings.Contains(errs, tc.want) || out != "" {
				t.Fatalf("exit %d stdout %q stderr %q, want exit 2 mentioning %q", code, out, errs, tc.want)
			}
		})
	}
}

// --file supplies options; flags win; the positional prompt wins over the file's.
func TestRunFileMerge(t *testing.T) {
	file := filepath.Join(t.TempDir(), "run.yaml")
	yaml := "agent: codex\nprompt: from file\nmodel: file-model\npermission: plan\nmaxTurns: 4\neffort: low\ntimeout: 90s\n"
	if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	print := func(args ...string) printedCommand {
		t.Helper()
		code, out, errs := halo(t, append([]string{"run", "--file", file, "--json", "--print-command"}, args...)...)
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errs)
		}
		var p printedCommand
		if err := json.Unmarshal([]byte(out), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}

	p := print() // the file alone
	if got := strings.Join(p.Argv, " "); got != `codex exec --json --sandbox=read-only --model=file-model --config=model_reasoning_effort="low" -` || p.Stdin != "from file" {
		t.Errorf("file only: %q stdin %q", got, p.Stdin)
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "maxTurns") {
		t.Errorf("warnings %q: the file's maxTurns is unmapped for codex", p.Warnings)
	}

	p = print("--model", "flag-model", "--permission", "edit", "--effort", "high", "from flag")
	got := strings.Join(p.Argv, " ")
	if !strings.Contains(got, "--model=flag-model") || !strings.Contains(got, "--sandbox=workspace-write") ||
		!strings.Contains(got, `model_reasoning_effort="high"`) || strings.Contains(got, "file-model") ||
		p.Stdin != "from flag" {
		t.Errorf("flags over file: %q stdin %q", got, p.Stdin)
	}
}

func TestRunExecution(t *testing.T) {
	success := `{"type":"system","subtype":"init","session_id":"s1","model":"m","cwd":"/w"}` + "\n" +
		`{"type":"result","subtype":"success","result":"All done.","session_id":"s1","num_turns":2,"total_cost_usd":0.1}`
	failure := `{"type":"result","subtype":"error_max_turns","session_id":"s1"}`

	t.Run("success prints only the final text", func(t *testing.T) {
		fakeAgentScript(t, "claude", success, 0)
		code, out, errs := halo(t, "run", "--agent", "claude", "fix")
		if code != 0 || out != "All done.\n" || errs != "" {
			t.Errorf("exit %d stdout %q stderr %q", code, out, errs)
		}
	})
	t.Run("json prints events ending in one result", func(t *testing.T) {
		fakeAgentScript(t, "claude", success, 0)
		code, out, _ := halo(t, "run", "--agent", "claude", "--json", "fix")
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if code != 0 || len(lines) != 2 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if !strings.HasPrefix(lines[0], `{"type":"session.start","schema":"halo.run/v1","agent":"claude","session":"s1"`) ||
			lines[1] != `{"type":"result","session":"s1","text":"All done.","ok":true,"turns":2,"durationMs":`+durationOf(t, lines[1])+`,"costUSD":0.1}` {
			t.Errorf("lines:\n%s", out)
		}
	})
	t.Run("agent failure exits 1", func(t *testing.T) {
		fakeAgentScript(t, "claude", failure, 1)
		code, out, errs := halo(t, "run", "--agent", "claude", "--json", "fix")
		if code != 1 || !strings.Contains(errs, "error: error_max_turns") || strings.Count(out, `"type":"result"`) != 1 {
			t.Errorf("exit %d stdout %q stderr %q", code, out, errs)
		}
	})
	t.Run("missing binary exits 1 with one result", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		code, out, errs := halo(t, "run", "--agent", "claude", "--json", "fix")
		if code != 1 || !strings.Contains(errs, `binary "claude" not found`) || strings.Count(out, `"type":"result"`) != 1 || !strings.Contains(out, `"ok":false`) {
			t.Errorf("exit %d stdout %q stderr %q", code, out, errs)
		}
	})
	t.Run("warnings go to stderr and, with --json, the stream", func(t *testing.T) {
		fakeAgentScript(t, "claude", success, 0)
		// claude maps every option; use codex-style unmapped via cursor-agent instead.
		fakeAgentScript(t, "cursor-agent", "the answer", 0)
		code, out, errs := halo(t, "run", "--agent", "cursor", "--max-turns", "2", "fix")
		if code != 0 || out != "the answer\n" || !strings.Contains(errs, "warning: cursor: option maxTurns") {
			t.Errorf("exit %d stdout %q stderr %q", code, out, errs)
		}
		_, out, _ = halo(t, "run", "--agent", "cursor", "--max-turns", "2", "--json", "fix")
		if !strings.HasPrefix(out, `{"type":"warning","message":"cursor: option maxTurns`) {
			t.Errorf("stdout %q", out)
		}
	})
}

// durationOf pulls the measured durationMs out of a result line (the script
// reports none, so Run fills in the wall clock).
func durationOf(t *testing.T, line string) string {
	t.Helper()
	var ev struct {
		DurationMs *int64 `json:"durationMs"`
	}
	if err := json.Unmarshal([]byte(line), &ev); err != nil || ev.DurationMs == nil {
		t.Fatalf("result has no durationMs: %s", line)
	}
	return strings.TrimSpace(strings.Split(strings.Split(line, `"durationMs":`)[1], ",")[0])
}

func TestVisible(t *testing.T) {
	for in, want := range map[string]string{
		"plain text\nline two\ttab":        "plain text\nline two\ttab",
		"\x1b]0;pwned\x07":                 `\x1b]0;pwned\x07`,
		"a\x1b[2Jb":                        `a\x1b[2Jb`,
		"del\x7f nul\x00 cr\r":             `del\x7f nul\x00 cr\x0d`,
		"c1 \u009b31m \u0085":              `c1 \u009b31m \u0085`,
		"unicode \u00e9 \u4e16 \U0001f600": "unicode \u00e9 \u4e16 \U0001f600",
	} {
		if got := visible(in); got != want {
			t.Errorf("visible(%q) = %q, want %q", in, got, want)
		}
	}
}

// Agent text reaching a terminal is escaped in text mode; the JSON stream is
// left to the encoder.
func TestRunEscapesAgentText(t *testing.T) {
	fakeAgentScript(t, "claude", `{"type":"result","subtype":"success","result":"hi \u001b[31mred"}`, 0)
	code, out, _ := halo(t, "run", "--agent", "claude", "fix")
	if code != 0 || out != "hi \\x1b[31mred\n" {
		t.Errorf("exit %d stdout %q", code, out)
	}
}

func TestRunTimeoutFlag(t *testing.T) {
	code, out, _ := halo(t, "run", "--agent", "claude", "--timeout", "90s", "--json", "--print-command", "fix")
	if code != 0 || !strings.Contains(out, `"argv"`) {
		t.Errorf("exit %d %s", code, out)
	}
}
