package agentrun

import (
	"bytes"
	"fmt"
)

// Replay runs a captured stdout through agent's parser and returns every event
// it yields, ending with the result event. complete reports whether the
// vendor's own stream carried a result; when it did not, the result is
// synthesized as a failure. It exists so other packages (internal/eval) read a
// vendor stream with the same parser `halo run` uses.
func Replay(agent string, stdout []byte) (events []Event, complete bool, err error) {
	d, ok := Lookup(agent)
	if !ok {
		return nil, false, fmt.Errorf("replay: unknown agent %q", agent)
	}
	p := d.NewParser(Options{Agent: agent})
	for _, line := range bytes.Split(stdout, []byte("\n")) {
		events = append(events, p.Feed(bytes.TrimRight(line, "\r"))...)
	}
	tail, vendor := p.Finish()
	events = append(events, tail...)
	res := Event{Type: EvResult, OK: ptr(false)}
	if vendor != nil {
		res = *vendor
	}
	return append(events, res), vendor != nil, nil
}
