package agentrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// killGrace bounds how long Wait lingers on a killed agent whose children keep
// its stdout open.
const killGrace = 2 * time.Second

// Run starts the agent o selects and sends its events to sink as they arrive.
// Every started run, however it ends (clean finish, vendor-reported failure,
// non-zero exit with garbage output, binary not found, ctx cancelled), ends
// with exactly one result event, which Run also returns. An unusable request
// (bad option, bypass flag, an option the agent cannot honour under
// o.Strict) returns an error wrapping ErrUsage and sends nothing. The child's
// stderr goes to stderr (os.Stderr when nil), never into the event stream.
//
// ponytail: cancel kills the agent process only; its own children are not
// reaped (needs a process group, which is not portable).
func Run(ctx context.Context, o Options, sink func(Event), stderr io.Writer) (Event, error) {
	d, c, unmapped, err := BuildCommand(o)
	if err != nil {
		return Event{}, err
	}
	if o.Strict && len(unmapped) > 0 {
		return Event{}, fmt.Errorf("%w: --strict: %s cannot honour %s", ErrUsage, o.Agent, joinUnmapped(unmapped))
	}
	for _, u := range unmapped {
		sink(warning(fmt.Sprintf("%s: option %s not applied: %s", o.Agent, u.Option, u.Reason)))
	}
	env, dropped := childEnv(c.Env)
	for _, k := range dropped { // the name only, never the value
		sink(warning(fmt.Sprintf("%s: dropped %s from the agent's environment: it %s", o.Agent, k, forbiddenEnv[strings.ToUpper(k)])))
	}
	if o.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.Timeout)
		defer cancel()
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	res := runProcess(ctx, d, o, c, env, sink, stderr)
	sink(res)
	return res, nil
}

func joinUnmapped(un []Unmapped) string {
	parts := make([]string, len(un))
	for i, u := range un {
		parts[i] = u.String()
	}
	return strings.Join(parts, "; ")
}

// runProcess runs the command and returns the result event without sending it.
func runProcess(ctx context.Context, d Driver, o Options, c Command, env []string, sink func(Event), stderr io.Writer) Event {
	start := time.Now()
	fail := func(msg string) Event {
		sink(errorEvent(msg))
		return Event{Type: EvResult, OK: ptr(false), DurationMs: ptr(time.Since(start).Milliseconds())}
	}
	bin, err := exec.LookPath(c.Args[0])
	if err != nil {
		return fail(fmt.Sprintf("%s: binary %q not found on PATH: %v", d.Name(), c.Args[0], err))
	}
	args := c.Args
	if len(c.Files) > 0 {
		dir, err := os.MkdirTemp("", "halo-run-")
		if err != nil {
			return fail(fmt.Sprintf("%s: temp dir: %v", d.Name(), err))
		}
		defer func() { _ = os.RemoveAll(dir) }() // our scratch dir; a leftover is harmless
		for name, body := range c.Files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				return fail(fmt.Sprintf("%s: write %s: %v", d.Name(), name, err))
			}
		}
		args = slices.Clone(c.Args)
		for i, a := range args {
			if !c.free[i] {
				args[i] = strings.ReplaceAll(a, TmpDir, dir)
			}
		}
	}
	cmd := exec.CommandContext(ctx, bin, args[1:]...)
	cmd.Dir = c.Dir
	cmd.Env = env
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	cmd.Stderr = stderr
	cmd.WaitDelay = killGrace
	p := d.NewParser(o)
	lw := &lineWriter{
		fn: func(line []byte) {
			for _, ev := range p.Feed(line) {
				sink(ev)
			}
		},
		overflow: func() {
			sink(warning(fmt.Sprintf("%s: dropped a stdout line longer than %d bytes", d.Name(), maxLine)))
		},
	}
	cmd.Stdout = lw
	err = cmd.Start()
	if err != nil {
		return fail(fmt.Sprintf("%s: start %s: %v", d.Name(), bin, err))
	}
	err = cmd.Wait()
	lw.flush()

	evs, vendor := p.Finish()
	for _, ev := range evs {
		sink(ev)
	}
	var res Event
	if vendor != nil {
		res = *vendor
	}
	res.Type = EvResult
	failMsg := ""
	var ee *exec.ExitError
	switch {
	case o.Timeout > 0 && errors.Is(ctx.Err(), context.DeadlineExceeded):
		failMsg = fmt.Sprintf("%s: timed out after %s", d.Name(), o.Timeout)
	case ctx.Err() != nil:
		failMsg = fmt.Sprintf("%s: cancelled: %v", d.Name(), ctx.Err())
	case errors.As(err, &ee):
		failMsg = fmt.Sprintf("%s: exited with status %d", d.Name(), ee.ExitCode())
	case err != nil:
		failMsg = fmt.Sprintf("%s: wait: %v", d.Name(), err)
	case vendor == nil:
		failMsg = fmt.Sprintf("%s: exited without reporting a result", d.Name())
	}
	// A vendor-reported failure already sent its own error event.
	if failMsg != "" && (vendor == nil || vendor.OK == nil || *vendor.OK) {
		sink(errorEvent(failMsg))
	}
	if failMsg != "" {
		res.OK = ptr(false)
	}
	if res.OK == nil {
		res.OK = ptr(false)
	}
	if res.DurationMs == nil {
		res.DurationMs = ptr(time.Since(start).Milliseconds())
	}
	return res
}

// maxLine caps one stdout line. A longer line is dropped whole (a truncated
// JSON fragment must not reach the parser) and the next line is read normally.
const maxLine = 8 << 20

// lineWriter splits what the child writes into lines for the parser, as it
// arrives. Wait copies stdout through it, so Wait returning means every Write
// is done.
type lineWriter struct {
	buf      []byte
	drop     bool // inside an over-long line, discarding until its newline
	fn       func(line []byte)
	overflow func() // called once per dropped line
}

func (w *lineWriter) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if w.drop {
			if i < 0 {
				break
			}
			w.drop, b = false, b[i+1:]
			continue
		}
		end := i
		if i < 0 {
			end = len(b)
		}
		if len(w.buf)+end > maxLine {
			w.buf, w.drop = nil, i < 0
			w.overflow()
			if i < 0 {
				break
			}
			b = b[i+1:]
			continue
		}
		w.buf = append(w.buf, b[:end]...)
		if i < 0 {
			break
		}
		w.fn(bytes.TrimRight(w.buf, "\r"))
		w.buf, b = w.buf[:0], b[i+1:]
	}
	return n, nil
}

// flush passes on a final line that had no newline.
func (w *lineWriter) flush() {
	if len(w.buf) > 0 && !w.drop {
		w.fn(bytes.TrimRight(w.buf, "\r"))
	}
	w.buf = nil
}

// childEnv is the agent's environment: ours without the variables in
// forbiddenEnv (returned by name), plus the driver's additions.
func childEnv(add []string) (env, dropped []string) {
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if _, bad := forbiddenEnv[strings.ToUpper(k)]; bad {
			dropped = append(dropped, k)
			continue
		}
		env = append(env, e)
	}
	sort.Strings(dropped)
	return append(env, add...), dropped
}
