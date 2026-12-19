package agentrun

import (
	"fmt"
	"strings"
)

// Status is how well a driver's facts are established; the evidence is in
// internal/harness/FACTS.md under "Headless run (halo run)".
const (
	StatusVerified   = "verified"   // run against the real binary
	StatusDocs       = "docs"       // confirmed on the vendor's primary docs or source
	StatusUnverified = "UNVERIFIED" // not confirmed; see FACTS.md
)

// Command is what Run starts.
type Command struct {
	Args  []string // Args[0] is the binary name, looked up on PATH
	Env   []string // KEY=VALUE additions to the inherited environment
	Stdin string   // prompt for agents that read it from stdin
	Dir   string   // working directory, for agents with no cwd flag
	// Files are written to a private temporary directory before the agent
	// starts and removed after it exits; TmpDir in a non-free Args element
	// is replaced by that directory's path.
	Files map[string]string

	free map[int]bool // Args indexes holding free text (prompt, system prompt)
}

// TmpDir stands for the directory Command.Files are written to.
const TmpDir = "{tmp}"

// argv builds Command.Args and remembers which elements are free text, which
// the bypass guard must not read as flags or values.
type argv struct {
	a    []string
	free map[int]bool
}

func newArgv(first ...string) *argv { return &argv{a: first, free: map[int]bool{}} }

func (b *argv) add(s ...string) { b.a = append(b.a, s...) }

// text adds prefix+text as one element of free text.
func (b *argv) text(prefix, text string) {
	b.free[len(b.a)] = true
	b.a = append(b.a, prefix+text)
}

func (b *argv) command(stdin, dir string) Command {
	return Command{Args: b.a, Stdin: stdin, Dir: dir, free: b.free}
}

// positional adds the prompt as the last argument, after `--` when it could be
// read as a flag.
func (b *argv) positional(prompt string) {
	if strings.HasPrefix(prompt, "-") {
		b.add("--")
	}
	b.free[len(b.a)] = true
	b.a = append(b.a, prompt)
}

// Driver builds one agent's command line and reads its output stream.
type Driver interface {
	Name() string
	// Binary is the executable looked up on PATH.
	Binary() string
	// Status is StatusVerified, StatusDocs or StatusUnverified.
	Status() string
	// Command maps o to a command line. It returns the options it could not
	// map; o must already be valid (see BuildCommand).
	Command(o Options) (Command, []Unmapped, error)
	// NewParser returns a fresh parser for one run's stdout.
	NewParser(o Options) Parser
}

// Parser translates a vendor's stdout into events, one line at a time. It
// tolerates unknown fields and non-JSON noise lines.
type Parser interface {
	// Feed reads one stdout line (no trailing newline) and returns the events
	// it completes. It never returns a result event.
	Feed(line []byte) []Event
	// Finish is called once stdout has ended. It returns the events that close
	// what is still open (tool calls with no result) and the result event if
	// the vendor's stream carried one; nil means the agent never reported one.
	Finish() (events []Event, result *Event)
}

var drivers = []Driver{claude{}, codex{}, gemini{}, grok{}, copilot{}, cursor{}, opencode{}}

// Drivers returns every driver in documentation order.
func Drivers() []Driver { return append([]Driver(nil), drivers...) }

// Names lists the agent names.
func Names() []string {
	names := make([]string, len(drivers))
	for i, d := range drivers {
		names[i] = d.Name()
	}
	return names
}

// Lookup returns the driver for an agent name.
func Lookup(name string) (Driver, bool) {
	for _, d := range drivers {
		if d.Name() == name {
			return d, true
		}
	}
	return nil, false
}

// BuildCommand validates o, maps it with the driver and applies the bypass
// guard to the result. It starts nothing. A request for the
// read-only mode that the agent cannot express is refused here, not warned
// about: falling back to the agent's default would grant more than was asked.
func BuildCommand(o Options) (Driver, Command, []Unmapped, error) {
	if err := o.Validate(); err != nil {
		return nil, Command{}, nil, err
	}
	d, _ := Lookup(o.Agent)
	c, un, err := d.Command(o)
	if err != nil {
		return nil, Command{}, nil, fmt.Errorf("%s: build command: %w", o.Agent, err)
	}
	if o.perm() == PermPlan {
		for _, u := range un {
			if u.Option == OptPermission {
				return nil, Command{}, nil, fmt.Errorf("%w: %s cannot enforce permission plan (%s)", ErrUsage, o.Agent, u.Reason)
			}
		}
	}
	var checked []string
	for i, a := range c.Args {
		if !c.free[i] {
			checked = append(checked, a)
		}
	}
	if err := Guard(o.Agent, checked); err != nil {
		return nil, Command{}, nil, err
	}
	if err := GuardEnv(c.Env); err != nil {
		return nil, Command{}, nil, err
	}
	return d, c, un, nil
}
