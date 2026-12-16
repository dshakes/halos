package agentrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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
	if stderr == nil {
		stderr = os.Stderr
	}
	res := runProcess(ctx, d, o, c, sink, stderr)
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
func runProcess(ctx context.Context, d Driver, o Options, c Command, sink func(Event), stderr io.Writer) Event {
	start := time.Now()
	fail := func(msg string) Event {
		sink(errorEvent(msg))
		return Event{Type: EvResult, OK: ptr(false), DurationMs: ptr(time.Since(start).Milliseconds())}
	}
	bin, err := exec.LookPath(c.Args[0])
	if err != nil {
		return fail(fmt.Sprintf("%s: binary %q not found on PATH: %v", d.Name(), c.Args[0], err))
	}
	cmd := exec.CommandContext(ctx, bin, c.Args[1:]...)
	cmd.Dir = c.Dir
	if len(c.Env) > 0 {
		cmd.Env = append(os.Environ(), c.Env...)
	}
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	cmd.Stderr = stderr
	cmd.WaitDelay = killGrace
	p := d.NewParser(o)
	cmd.Stdout = &lineWriter{fn: func(line []byte) {
		for _, ev := range p.Feed(line) {
			sink(ev)
		}
	}}
	err = cmd.Start()
	if err != nil {
		return fail(fmt.Sprintf("%s: start %s: %v", d.Name(), bin, err))
	}
	err = cmd.Wait()
	cmd.Stdout.(*lineWriter).flush()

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

// lineWriter splits what the child writes into lines for the parser, as it
// arrives. Wait copies stdout through it, so Wait returning means every Write
// is done.
type lineWriter struct {
	buf []byte
	fn  func(line []byte)
}

func (w *lineWriter) Write(b []byte) (int, error) {
	w.buf = append(w.buf, b...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(b), nil
		}
		w.fn(bytes.TrimRight(w.buf[:i], "\r"))
		w.buf = w.buf[i+1:]
	}
}

// flush passes on a final line that had no newline.
func (w *lineWriter) flush() {
	if len(w.buf) > 0 {
		w.fn(bytes.TrimRight(w.buf, "\r"))
		w.buf = nil
	}
}
