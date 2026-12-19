package agentrun

import (
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// base is the request every case starts from.
func base(agent string, mut func(*Options)) Options {
	o := Options{Agent: agent, Prompt: "do it"}
	if mut != nil {
		mut(&o)
	}
	return o
}

// allSet sets every option; perm picks the permission mode.
func allSet(agent, perm string) Options {
	return Options{Agent: agent, Prompt: "do it", Model: "m", Cwd: "/w", Permission: perm,
		AllowTools: []string{"a"}, DenyTools: []string{"d"}, AppendSystemPrompt: "s",
		MaxTurns: 3, MaxBudgetUSD: 0.5, Effort: "high", Resume: "abc"}
}

// Command mapping per driver: each permission mode, each option, and the
// options the driver reports as unmapped.
func TestCommandMapping(t *testing.T) {
	for _, tc := range []struct {
		name      string
		o         Options
		args      []string
		stdin     string
		dir       string
		unmapped  []string
		wantInArg string // a substring that must appear in the joined argv
	}{
		// claude: prompt on stdin, cwd is the process directory.
		{name: "claude ask", o: base("claude", nil), stdin: "do it",
			args: []string{"claude", "-p", "--output-format=stream-json", "--verbose"}},
		{name: "claude plan", o: base("claude", func(o *Options) { o.Permission = "plan" }), stdin: "do it",
			args: []string{"claude", "-p", "--output-format=stream-json", "--verbose", "--permission-mode=plan"}},
		{name: "claude edit", o: base("claude", func(o *Options) { o.Permission = "edit" }), stdin: "do it",
			args: []string{"claude", "-p", "--output-format=stream-json", "--verbose", "--permission-mode=acceptEdits"}},
		{name: "claude all options", o: allSet("claude", "edit"), stdin: "do it", dir: "/w",
			args: []string{"claude", "-p", "--output-format=stream-json", "--verbose", "--permission-mode=acceptEdits", "--model=m",
				"--effort=high", "--max-turns=3", "--max-budget-usd=0.5", "--append-system-prompt=s", "--resume=abc",
				"--allowedTools=a", "--disallowedTools=d"}},

		// codex: prompt on stdin ("-"), -C as --cd, resume is a subcommand placed after the options.
		{name: "codex ask", o: base("codex", nil), stdin: "do it", args: []string{"codex", "exec", "--json", "-"}},
		{name: "codex plan", o: base("codex", func(o *Options) { o.Permission = "plan" }), stdin: "do it",
			args: []string{"codex", "exec", "--json", "--sandbox=read-only", "-"}},
		{name: "codex edit", o: base("codex", func(o *Options) { o.Permission = "edit" }), stdin: "do it",
			args: []string{"codex", "exec", "--json", "--sandbox=workspace-write", "-"}},
		{name: "codex all options", o: allSet("codex", "edit"), stdin: "do it",
			args: []string{"codex", "exec", "--json", "--sandbox=workspace-write", "--model=m", "--cd=/w",
				`--config=model_reasoning_effort="high"`, `--config=developer_instructions="s"`, "resume", "abc", "-"},
			unmapped: []string{"allowTools", "denyTools", "maxTurns", "maxBudgetUSD"}},
		{name: "codex system prompt is a TOML string", o: base("codex", func(o *Options) { o.AppendSystemPrompt = "say \"hi\"\nnow" }), stdin: "do it",
			args: []string{"codex", "exec", "--json", `--config=developer_instructions="say \"hi\"\nnow"`, "-"}},

		// gemini: --prompt=TEXT, cwd is the process directory.
		{name: "gemini ask", o: base("gemini", nil),
			args: []string{"gemini", "--output-format=stream-json", "--prompt=do it"}},
		{name: "gemini plan", o: base("gemini", func(o *Options) { o.Permission = "plan" }),
			args: []string{"gemini", "--output-format=stream-json", "--approval-mode=plan", "--policy={tmp}/halo-plan.toml", "--prompt=do it"}},
		{name: "gemini edit is auto_edit, not yolo", o: base("gemini", func(o *Options) { o.Permission = "edit" }),
			args: []string{"gemini", "--output-format=stream-json", "--approval-mode=auto_edit", "--prompt=do it"}},
		{name: "gemini all options", o: allSet("gemini", "edit"), dir: "/w",
			args: []string{"gemini", "--output-format=stream-json", "--approval-mode=auto_edit", "--model=m", "--resume=abc",
				"--allowed-tools=a", "--prompt=do it"},
			unmapped: []string{"denyTools", "appendSystemPrompt", "maxTurns", "maxBudgetUSD", "effort"}},

		// grok: --single=TEXT, --cwd; plan has no headless read-only mode.
		{name: "grok ask", o: base("grok", nil),
			args: []string{"grok", "--output-format=streaming-messages-json", "--single=do it"}},
		{name: "grok plan is unmapped", o: base("grok", func(o *Options) { o.Permission = "plan" }),
			args:     []string{"grok", "--output-format=streaming-messages-json", "--single=do it"},
			unmapped: []string{"permission"}},
		{name: "grok edit", o: base("grok", func(o *Options) { o.Permission = "edit" }),
			args: []string{"grok", "--output-format=streaming-messages-json", "--permission-mode=acceptEdits", "--single=do it"}},
		{name: "grok all options", o: allSet("grok", "edit"),
			args: []string{"grok", "--output-format=streaming-messages-json", "--permission-mode=acceptEdits", "--model=m", "--cwd=/w",
				"--effort=high", "--max-turns=3", "--rules=s", "--resume=abc", "--allow=a", "--deny=d", "--single=do it"},
			unmapped: []string{"maxBudgetUSD"}},

		// copilot: --prompt=TEXT, -C; edit is the "write" tool kind only.
		{name: "copilot ask", o: base("copilot", nil), args: []string{"copilot", "-s", "--prompt=do it"}},
		{name: "copilot plan", o: base("copilot", func(o *Options) { o.Permission = "plan" }),
			args: []string{"copilot", "-s", "--mode=plan", "--prompt=do it"}},
		{name: "copilot edit", o: base("copilot", func(o *Options) { o.Permission = "edit" }),
			args: []string{"copilot", "-s", "--allow-tool=write", "--prompt=do it"}},
		{name: "copilot all options", o: allSet("copilot", "edit"),
			args: []string{"copilot", "-s", "--allow-tool=write", "--model=m", "-C", "/w", "--effort=high", "--resume=abc",
				"--allow-tool=a", "--deny-tool=d", "--prompt=do it"},
			unmapped: []string{"appendSystemPrompt", "maxTurns", "maxBudgetUSD"}},

		// cursor: positional prompt last; edit would need --force, so it is unmapped.
		{name: "cursor ask", o: base("cursor", nil), args: []string{"cursor-agent", "-p", "do it"}},
		{name: "cursor plan", o: base("cursor", func(o *Options) { o.Permission = "plan" }),
			args: []string{"cursor-agent", "-p", "--mode=plan", "do it"}},
		{name: "cursor edit is unmapped", o: base("cursor", func(o *Options) { o.Permission = "edit" }),
			args: []string{"cursor-agent", "-p", "do it"}, unmapped: []string{"permission"}},
		{name: "cursor all options", o: allSet("cursor", "plan"),
			args:     []string{"cursor-agent", "-p", "--mode=plan", "--model=m", "--workspace=/w", "--resume=abc", "do it"},
			unmapped: []string{"allowTools", "denyTools", "appendSystemPrompt", "maxTurns", "maxBudgetUSD", "effort"}},
		{name: "cursor prompt that looks like a flag follows --", o: base("cursor", func(o *Options) { o.Prompt = "-x" }),
			args: []string{"cursor-agent", "-p", "--", "-x"}},

		// opencode: `run`, positional prompt last; edit would need --auto, so it is unmapped.
		{name: "opencode ask", o: base("opencode", nil), args: []string{"opencode", "run", "do it"}},
		{name: "opencode plan", o: base("opencode", func(o *Options) { o.Permission = "plan" }),
			args: []string{"opencode", "run", "--agent=plan", "do it"}},
		{name: "opencode edit is unmapped", o: base("opencode", func(o *Options) { o.Permission = "edit" }),
			args: []string{"opencode", "run", "do it"}, unmapped: []string{"permission"}},
		{name: "opencode all options", o: allSet("opencode", "plan"), dir: "/w",
			args:     []string{"opencode", "run", "--agent=plan", "--model=m", "--session=abc", "do it"},
			unmapped: []string{"allowTools", "denyTools", "appendSystemPrompt", "maxTurns", "maxBudgetUSD", "effort"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, ok := Lookup(tc.o.Agent)
			if !ok {
				t.Fatalf("no driver %s", tc.o.Agent)
			}
			c, un, err := d.Command(tc.o)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(c.Args, tc.args) {
				t.Errorf("args\n got %q\nwant %q", c.Args, tc.args)
			}
			if c.Stdin != tc.stdin || c.Dir != tc.dir {
				t.Errorf("stdin %q dir %q, want %q %q", c.Stdin, c.Dir, tc.stdin, tc.dir)
			}
			var got []string
			for _, u := range un {
				if u.Reason == "" {
					t.Errorf("unmapped %s has no reason", u.Option)
				}
				got = append(got, u.Option)
			}
			sort.Strings(got)
			want := append([]string(nil), tc.unmapped...)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) && (len(got) > 0 || len(want) > 0) {
				t.Errorf("unmapped %v, want %v", got, want)
			}
		})
	}
}

func TestSupported(t *testing.T) {
	for _, tc := range []struct {
		agent   string
		modes   []string
		missing []string // options not mapped (permission is judged by modes)
	}{
		{"claude", []string{"ask", "edit", "plan"}, nil},
		{"codex", []string{"ask", "edit", "plan"}, []string{"allowTools", "denyTools", "maxTurns", "maxBudgetUSD"}},
		{"gemini", []string{"ask", "edit", "plan"}, []string{"denyTools", "appendSystemPrompt", "maxTurns", "maxBudgetUSD", "effort"}},
		{"grok", []string{"ask", "edit"}, []string{"maxBudgetUSD"}},
		{"copilot", []string{"ask", "edit", "plan"}, []string{"appendSystemPrompt", "maxTurns", "maxBudgetUSD"}},
		{"cursor", []string{"ask", "plan"}, []string{"allowTools", "denyTools", "appendSystemPrompt", "maxTurns", "maxBudgetUSD", "effort"}},
		{"opencode", []string{"ask", "plan"}, []string{"allowTools", "denyTools", "appendSystemPrompt", "maxTurns", "maxBudgetUSD", "effort"}},
	} {
		t.Run(tc.agent, func(t *testing.T) {
			d, _ := Lookup(tc.agent)
			caps := Supported(d)
			if !reflect.DeepEqual(caps.Modes, tc.modes) {
				t.Errorf("modes %v, want %v", caps.Modes, tc.modes)
			}
			mapped := map[string]bool{}
			for _, k := range caps.Options {
				mapped[k] = true
			}
			for _, k := range optionKeys {
				missing := false
				for _, m := range tc.missing {
					missing = missing || m == k
				}
				if k == OptPermission {
					continue
				}
				if mapped[k] == missing {
					t.Errorf("option %s: mapped=%v, want %v", k, mapped[k], !missing)
				}
			}
		})
	}
}

// Repo invariant 1: no driver, whatever the permission mode and whichever
// options are set, produces an argv that selects a bypass or full-access mode.
func TestNoBypassInAnyMapping(t *testing.T) {
	for _, d := range Drivers() {
		for _, perm := range []string{"", "plan", "ask", "edit"} {
			t.Run(d.Name()+"/"+perm, func(t *testing.T) {
				for _, o := range []Options{allSet(d.Name(), perm), base(d.Name(), func(o *Options) { o.Permission = perm })} {
					c, _, err := d.Command(o)
					if err != nil {
						t.Fatal(err)
					}
					if err := Guard(d.Name(), c.Args); err != nil {
						t.Errorf("%v: %v", c.Args, err)
					}
					if err := GuardEnv(c.Env); err != nil {
						t.Errorf("%v: %v", c.Env, err)
					}
				}
			})
		}
	}
}

// Guard refuses these in any argv, whichever agent runs: it is the backstop
// behind the drivers (halo run takes no passthrough arguments).
func TestGuardRefusesBypassArgs(t *testing.T) {
	forbidden := [][]string{
		{"--dangerously-skip-permissions"},
		{"--dangerously-skip-permissions=true"},
		{"--allow-dangerously-skip-permissions"},
		{"--permission-mode", "bypassPermissions"},
		{"--permission-mode=bypassPermissions"},
		{"--permission-mode=BypassPermissions"},
		{"--dangerously-bypass-approvals-and-sandbox"},
		{"--dangerously-bypass-hook-trust"},
		{"--sandbox", "danger-full-access"},
		{"--sandbox=danger-full-access"},
		{"-s", "danger-full-access"},
		{"--sandbox", "disabled"},
		{"--sandbox=disabled"},
		{"--no-sandbox"},
		{"-c", `sandbox_mode="danger-full-access"`},
		{"-c", "approval_policy=never"},
		{"-c", `approval_policy="never"`},
		{"--config=approval_policy=never"},
		{"--config", "approval_policy='never'"},
		{"--approval-mode", "yolo"},
		{"--approval-mode=yolo"},
		{"--yolo"},
		{"--yolo=true"},
		{"--not-so-yolo"},
		{"--approve-for-me"},
		{"--assisted-approval"},
		{"--always-approve"},
		{"--allow-all"},
		{"--allow-all-tools"},
		{"--allow-all-tools=true"},
		{"--allow-all-paths"},
		{"--allow-all-urls"},
		{"--trust-all-tools"},
		{"--force"},
		{"--force=true"},
		{"--auto"},
		{"--config", `permission_mode = "always-approve"`},
		{"--ok", "--yolo"}, // after a benign argument
		{"--", "--yolo"},   // after the end-of-options marker
	}
	for _, d := range Drivers() {
		for _, args := range forbidden {
			if err := Guard(d.Name(), args); !errors.Is(err, ErrUsage) {
				t.Errorf("%s %q: err = %v, want a refusal", d.Name(), args, err)
			}
		}
	}
	// Short flags that are bypass switches in one agent only.
	for _, tc := range []struct {
		agent string
		extra []string
		want  bool // refused
	}{
		{"gemini", []string{"-y"}, true},
		{"gemini", []string{"-dy"}, true},
		{"gemini", []string{"-d"}, false},
		{"cursor", []string{"-f"}, true},
		{"cursor", []string{"-fp"}, true},
		{"opencode", []string{"-f", "notes.txt"}, false}, // -f is --file there
		{"codex", []string{"-y"}, false},
		{"claude", []string{"--add-dir=/x", "--model-note=y", "--settings-note"}, false},
	} {
		err := Guard(tc.agent, tc.extra)
		if got := errors.Is(err, ErrUsage); got != tc.want {
			t.Errorf("%s %q: refused = %v (%v), want %v", tc.agent, tc.extra, got, err, tc.want)
		}
	}
}

// Free text is not read as flags or modes: a prompt or system prompt may talk
// about them.
func TestFreeTextIsNotGuarded(t *testing.T) {
	for _, d := range Drivers() {
		o := allSet(d.Name(), "ask")
		o.Prompt = "explain mode=yolo and --yolo and bypassPermissions"
		o.AppendSystemPrompt = "never use --dangerously-skip-permissions or approval_policy=never"
		if _, _, _, err := BuildCommand(o); err != nil {
			t.Errorf("%s: %v", d.Name(), err)
		}
	}
}

func TestGuardEnv(t *testing.T) {
	if err := GuardEnv([]string{"COPILOT_ALLOW_ALL=true"}); !errors.Is(err, ErrUsage) {
		t.Errorf("COPILOT_ALLOW_ALL: %v", err)
	}
	if err := GuardEnv([]string{"PATH=/bin", "HOME=/h"}); err != nil {
		t.Error(err)
	}
}

// A request for the read-only mode that the agent cannot express is refused:
// running it in the agent's default mode would grant more than was asked.
// An unmapped edit only falls back to less access, so it stays a warning.
func TestBuildCommandPermissions(t *testing.T) {
	_, _, _, err := BuildCommand(base("grok", func(o *Options) { o.Permission = "plan" }))
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "plan") {
		t.Errorf("grok plan: %v", err)
	}
	for _, agent := range []string{"cursor", "opencode"} {
		_, _, un, err := BuildCommand(base(agent, func(o *Options) { o.Permission = "edit" }))
		if err != nil || len(un) != 1 || un[0].Option != "permission" {
			t.Errorf("%s edit: unmapped %v err %v", agent, un, err)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    Options
		want string
	}{
		{"unknown agent", Options{Agent: "vim", Prompt: "p"}, "unknown agent"},
		{"no agent", Options{Prompt: "p"}, "unknown agent"},
		{"bad permission", Options{Agent: "claude", Prompt: "p", Permission: "yolo"}, "permission must be"},
		{"empty prompt", Options{Agent: "claude", Prompt: "  "}, "prompt is empty"},
		{"negative turns", Options{Agent: "claude", Prompt: "p", MaxTurns: -1}, "must not be negative"},
		{"negative timeout", Options{Agent: "claude", Prompt: "p", Timeout: -1}, "must not be negative"},
		{"negative budget", Options{Agent: "claude", Prompt: "p", MaxBudgetUSD: -1}, "must not be negative"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.o.Validate()
			if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want usage error containing %q", err, tc.want)
			}
		})
	}
	if err := (Options{Agent: "claude", Prompt: "p"}).Validate(); err != nil {
		t.Errorf("valid options: %v", err)
	}
}

// An allow rule that grants a shell tool with no restriction is a bypass in
// all but name; scoped rules and deny rules are fine.
func TestAllowRules(t *testing.T) {
	for _, tc := range []struct {
		agent string
		rule  string
		want  bool // refused
	}{
		{"claude", "Bash", true},
		{"claude", "bash", true},
		{"claude", "Bash(*)", true},
		{"claude", "Bash(:*)", true},
		{"claude", "Bash()", true},
		{"claude", "Bash( * )", true},
		{"claude", "Bash(*:*)", true},
		{"claude", "PowerShell", true},
		{"claude", "Monitor", true},
		{"claude", "Edit,Bash", true}, // two rules in one value
		{"claude", "Edit Bash", true},
		{"claude", "Edit Bash(git *)", false},
		{"claude", "*", true},
		{"claude", "Bash(npm test:*)", false},
		{"claude", "Bash(git *)", false},
		{"claude", "Bash(git commit, push)", false}, // a comma inside the parens is part of the specifier
		{"claude", "Edit", false},
		{"claude", "Read(*)", false},
		{"gemini", "run_shell_command", true},
		{"gemini", "run_shell_command(*)", true},
		{"gemini", "run_shell_command(git)", false},
		{"gemini", "read_file", false},
		{"grok", "Bash", true},
		{"grok", "Bash(*)", true},
		{"grok", "run_terminal_cmd", true},
		{"grok", "Bash(git commit:*)", false},
		{"grok", "Read", false},
		{"copilot", "shell", true},
		{"copilot", "shell(*)", true},
		{"copilot", "shell(:*)", true},
		{"copilot", "shell(git:*)", false},
		{"copilot", "shell(npm test)", false},
		{"copilot", "write", false},
		{"copilot", "*", true},
		{"codex", "*", true},
	} {
		t.Run(tc.agent+" "+tc.rule, func(t *testing.T) {
			_, _, _, err := BuildCommand(base(tc.agent, func(o *Options) { o.AllowTools = []string{tc.rule} }))
			if got := errors.Is(err, ErrUsage); got != tc.want {
				t.Errorf("refused = %v (%v), want %v", got, err, tc.want)
			}
		})
	}
	// Deny rules are unaffected.
	for _, a := range []string{"claude", "grok", "gemini", "copilot"} {
		if _, _, _, err := BuildCommand(base(a, func(o *Options) { o.DenyTools = []string{"Bash", "shell", "run_shell_command"} })); err != nil {
			t.Errorf("%s deny: %v", a, err)
		}
	}
}
