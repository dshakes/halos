package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/dshakes/halos/internal/agentrun"
)

// exitUsage is the exit code for a request that could not be run as given
// (ADR-0043); it shares the value of exitValidation.
const exitUsage = 2

func usageErr(err error) error { return &exitErr{code: exitUsage, err: err} }

// cmdRun is `halo run`: one option set and one event stream for every agent.
func (a *app) cmdRun() *cobra.Command {
	var (
		file                                       string
		asJSON, printCmd, list                     bool
		allow, deny                                []string
		o                                          agentrun.Options
		maxTurns                                   int
		maxBudget                                  float64
		agent, model, cwd, perm, appendSys, effort string
		resume                                     string
		strict                                     bool
		timeout                                    time.Duration
	)
	c := &cobra.Command{
		Use:   "run [flags] <prompt|->",
		Short: "Run a coding agent headlessly with one option set and one event stream (ADR-0043)",
		Long: "Starts the agent's own binary, which still reads its managed configuration, and\n" +
			"translates its output into halo.run/v1 events. The prompt is the argument; - reads it from stdin.\n" +
			"Without --json, only the final result text is printed. --print-command shows the command line\n" +
			"and starts nothing. --file reads the same options from YAML; flags win. Arguments after -- are\n" +
			"refused: only mapped options reach the agent, and the agent starts without the environment\n" +
			"variables that switch on auto-approval (a warning names each one dropped).\n\n" +
			"Exit codes: 0 the agent reported success, 1 it did not (or could not start), 2 the request\n" +
			"could not be run as given (usage, an option the agent cannot honour under --strict, or an\n" +
			"argument that selects a bypass-permissions or full-access mode, which is never passed on).",
		Example: "  halo run --agent codex --model gpt-6.2-sol --permission edit \"fix the failing test\"\n" +
			"  halo run --agent claude --file run.yaml --json \"fix the failing test\"\n" +
			"  halo run --agent gemini --print-command \"fix the failing test\"",
		Args:                  cobra.ArbitraryArgs,
		DisableFlagsInUseLine: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if list {
				return a.runList()
			}
			if file != "" {
				b, err := os.ReadFile(file)
				if err != nil {
					return usageErr(fmt.Errorf("read --file: %w", err))
				}
				dec := yaml.NewDecoder(bytes.NewReader(b))
				dec.KnownFields(true)
				if err := dec.Decode(&o); err != nil && !errors.Is(err, io.EOF) {
					return usageErr(fmt.Errorf("parse --file %s: %w", file, err))
				}
			}
			// Flags win over the file.
			changed := func(n string) bool { return cmd.Flags().Changed(n) }
			for _, f := range []struct {
				name string
				dst  *string
				src  string
			}{{"agent", &o.Agent, agent}, {"model", &o.Model, model}, {"cwd", &o.Cwd, cwd}, {"permission", &o.Permission, perm},
				{"append-system-prompt", &o.AppendSystemPrompt, appendSys}, {"effort", &o.Effort, effort}, {"resume", &o.Resume, resume}} {
				if changed(f.name) {
					*f.dst = f.src
				}
			}
			if changed("allow-tool") {
				o.AllowTools = allow
			}
			if changed("deny-tool") {
				o.DenyTools = deny
			}
			if changed("max-turns") {
				o.MaxTurns = maxTurns
			}
			if changed("max-budget-usd") {
				o.MaxBudgetUSD = maxBudget
			}
			if changed("timeout") {
				o.Timeout = timeout
			}
			if changed("strict") {
				o.Strict = strict
			}
			if cmd.ArgsLenAtDash() >= 0 {
				return usageErr(errors.New("arguments after -- are not supported: halo run passes only the options it maps, because a denylist cannot bound every vendor flag that carries configuration; to use a vendor-specific flag, run the agent's own CLI"))
			}
			if len(args) > 1 {
				return usageErr(fmt.Errorf("expected one prompt argument, got %d (quote the prompt)", len(args)))
			}
			if len(args) == 1 {
				o.Prompt = args[0]
				if o.Prompt == "-" {
					b, err := io.ReadAll(cmd.InOrStdin())
					if err != nil {
						return fmt.Errorf("read prompt from stdin: %w", err)
					}
					o.Prompt = string(b)
				}
			}
			if o.Agent == "" {
				return usageErr(fmt.Errorf("--agent is required (have: %s)", strings.Join(agentrun.Names(), ", ")))
			}
			_, cc, unmapped, err := agentrun.BuildCommand(o)
			if err != nil {
				return usageErr(err)
			}
			if o.Strict && len(unmapped) > 0 {
				return usageErr(fmt.Errorf("--strict: %s cannot honour %s", o.Agent, unmappedList(unmapped)))
			}
			if printCmd {
				return a.printCommand(o.Agent, cc, unmapped, asJSON)
			}
			return a.runAgent(cmd.Context(), o, asJSON)
		},
	}
	// Flag parse errors are usage errors too.
	c.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageErr(err) })
	f := c.Flags()
	f.StringVar(&agent, "agent", "", "agent: "+strings.Join(agentrun.Names(), ", "))
	f.StringVar(&model, "model", "", "model name, passed through to the agent")
	f.StringVar(&cwd, "cwd", "", "working directory")
	f.StringVar(&perm, "permission", "", "plan (read only) | ask (the agent's default; headless, what needs approval is denied) | edit (workspace file edits without asking); default ask")
	f.StringArrayVar(&allow, "allow-tool", nil, "tool rule to allow, in the agent's own syntax (repeatable)")
	f.StringArrayVar(&deny, "deny-tool", nil, "tool rule to deny, in the agent's own syntax (repeatable)")
	f.StringVar(&appendSys, "append-system-prompt", "", "text added to the agent's instructions")
	f.IntVar(&maxTurns, "max-turns", 0, "turn limit")
	f.Float64Var(&maxBudget, "max-budget-usd", 0, "spend limit in USD")
	f.StringVar(&effort, "effort", "", "reasoning effort")
	f.StringVar(&resume, "resume", "", "session id to continue")
	f.DurationVar(&timeout, "timeout", 0, "stop the agent and fail the run after this long, for example 10m (default: no limit)")
	f.StringVar(&file, "file", "", "read options from this YAML file (flags win)")
	f.BoolVar(&asJSON, "json", false, "write halo.run/v1 events, one JSON object per line, instead of the final text")
	f.BoolVar(&strict, "strict", false, "refuse to start when the agent cannot honour an option")
	f.BoolVar(&printCmd, "print-command", false, "print the command line, environment additions and warnings; start nothing")
	f.BoolVar(&list, "list", false, "list the agents, whether their binary is on PATH and which options each maps")
	return c
}

func unmappedList(un []agentrun.Unmapped) string {
	parts := make([]string, len(un))
	for i, u := range un {
		parts[i] = u.String()
	}
	return strings.Join(parts, "; ")
}

type runListRow struct {
	Agent   string   `json:"agent"`
	Binary  string   `json:"binary"`
	OnPath  bool     `json:"onPath"`
	Options []string `json:"options"`
	Modes   []string `json:"permissionModes"`
	Status  string   `json:"status"`
}

func (a *app) runList() error {
	var rows []runListRow
	for _, d := range agentrun.Drivers() {
		_, err := exec.LookPath(d.Binary())
		caps := agentrun.Supported(d)
		rows = append(rows, runListRow{d.Name(), d.Binary(), err == nil, caps.Options, caps.Modes, d.Status()})
	}
	return a.emit(rows, func() {
		tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "AGENT\tBINARY\tON PATH\tOPTIONS\tSTATUS")
		for _, r := range rows {
			opts := make([]string, len(r.Options))
			for i, k := range r.Options {
				opts[i] = k
				if k == agentrun.OptPermission {
					opts[i] = "permission(" + strings.Join(r.Modes, ",") + ")"
				}
			}
			on := "no"
			if r.OnPath {
				on = "yes"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Agent, r.Binary, on, strings.Join(opts, " "), r.Status)
		}
		_ = tw.Flush()
	})
}

type printedCommand struct {
	Agent    string            `json:"agent"`
	Argv     []string          `json:"argv"`
	Dir      string            `json:"dir,omitempty"`
	Env      []string          `json:"env,omitempty"`
	Stdin    string            `json:"stdin,omitempty"`
	Files    map[string]string `json:"files,omitempty"`
	Warnings []string          `json:"warnings,omitempty"`
}

func (a *app) printCommand(agent string, c agentrun.Command, un []agentrun.Unmapped, asJSON bool) error {
	p := printedCommand{Agent: agent, Argv: c.Args, Dir: c.Dir, Env: c.Env, Stdin: c.Stdin, Files: c.Files}
	for _, u := range un {
		p.Warnings = append(p.Warnings, fmt.Sprintf("%s: option %s not applied: %s", agent, u.Option, u.Reason))
	}
	if asJSON {
		return json.NewEncoder(a.out).Encode(p)
	}
	words := make([]string, len(p.Argv))
	for i, w := range p.Argv {
		words[i] = shellWord(w)
	}
	fmt.Fprintln(a.out, strings.Join(words, " "))
	if p.Dir != "" {
		fmt.Fprintf(a.out, "dir: %s\n", shellWord(p.Dir))
	}
	for _, e := range p.Env {
		fmt.Fprintf(a.out, "env: %s\n", e)
	}
	if p.Stdin != "" {
		fmt.Fprintf(a.out, "stdin: the prompt (%d bytes)\n", len(p.Stdin))
	}
	for _, name := range slices.Sorted(maps.Keys(c.Files)) {
		fmt.Fprintf(a.out, "file %s/%s (written to a private temp dir for the run):\n%s", agentrun.TmpDir, name, c.Files[name])
	}
	for _, w := range p.Warnings {
		fmt.Fprintf(a.out, "warning: %s\n", w)
	}
	return nil
}

// shellWord quotes s for a POSIX shell, leaving plain words bare.
func shellWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-") == "" {
		return s
	}
	return shellQuote(s)
}

// syncWriter serialises writes: the agent's stderr and our own warning and
// error lines go to the same stream from different goroutines.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

func (a *app) runAgent(ctx context.Context, o agentrun.Options, asJSON bool) error {
	enc := json.NewEncoder(a.out)
	enc.SetEscapeHTML(false)
	errw := &syncWriter{w: a.errw}
	sink := func(ev agentrun.Event) {
		if asJSON {
			_ = enc.Encode(ev) // a closed stdout is the reader's choice; the run still ends in a result
		}
		switch ev.Type {
		case agentrun.EvWarning:
			fmt.Fprintln(errw, "warning:", visible(ev.Message))
		case agentrun.EvError:
			fmt.Fprintln(errw, "error:", visible(ev.Message))
		}
	}
	res, err := agentrun.Run(ctx, o, sink, errw)
	if err != nil {
		return usageErr(err)
	}
	if !asJSON && res.Text != "" {
		fmt.Fprintln(a.out, visible(res.Text))
	}
	if res.OK == nil || !*res.OK {
		return &exitErr{code: exitError}
	}
	return nil
}

// visible replaces control characters in agent-originated text with a visible
// escape, so printing it to a terminal cannot move the cursor, retitle the
// window or inject input. Newline and tab are kept.
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r >= 0x80 && r <= 0x9f:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
