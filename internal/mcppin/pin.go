package mcppin

import (
	"context"
	"fmt"
	"sort"

	"github.com/dshakes/halos/internal/policy"
	"github.com/dshakes/halos/internal/supplychain"
)

// ToolFinding is a scanner finding in one tool's text. Digest is the tool's
// digest: the key an allowToolFindings entry acknowledges it by.
type ToolFinding struct {
	Tool   string `json:"tool"`
	Digest string `json:"digest"`
	supplychain.Finding
}

func (f ToolFinding) String() string {
	return fmt.Sprintf("%s: %s: %s: %s", f.Rule, Clean(f.Tool), Clean(f.Path), Clean(f.Detail))
}

// ScanTool runs the supplychain scanner over a tool's description and every
// description or title inside its schemas and annotations.
func ScanTool(t Tool) ([]ToolFinding, error) {
	d, err := t.Digest()
	if err != nil {
		return nil, err
	}
	var out []ToolFinding
	scan := func(path, text string) {
		for _, f := range supplychain.ScanText(path, text) {
			out = append(out, ToolFinding{Tool: t.Name, Digest: d, Finding: f})
		}
	}
	scan("description", t.Description)
	if t.Title != "" {
		scan("title", t.Title)
	}
	walkText("inputSchema", t.InputSchema, scan)
	walkText("outputSchema", t.OutputSchema, scan)
	walkText("annotations", t.Annotations, scan)
	return out, nil
}

// walkText calls scan for every string under a "description" or "title" key.
func walkText(path string, v any, scan func(path, text string)) {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range sortedIDs(v) {
			p := path + "." + k
			if s, ok := v[k].(string); ok && (k == "description" || k == "title") {
				scan(p, s)
				continue
			}
			walkText(p, v[k], scan)
		}
	case []any:
		for i, e := range v {
			walkText(fmt.Sprintf("%s[%d]", path, i), e, scan)
		}
	case nil, string, bool, float64:
	default: // annotations arrive as a struct: look at its JSON form
		if m, err := toMap(v); err == nil {
			walkText(path, m, scan)
		}
	}
}

// Unacknowledged are the findings in l that srv's allowToolFindings do not
// acknowledge by tool, rule and tool digest.
func Unacknowledged(srv policy.RegistryServer, l *Listing) ([]ToolFinding, error) {
	var out []ToolFinding
	for _, t := range l.Tools {
		fs, err := ScanTool(t)
		if err != nil {
			return nil, err
		}
		for _, f := range fs {
			ok := false
			for _, a := range srv.AllowToolFindings {
				ok = ok || a.Tool == f.Tool && a.Rule == f.Rule && a.Digest == f.Digest
			}
			if !ok {
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Tool < out[j].Tool })
	return out, nil
}

// Result is one server's outcome of Lock or Verify.
type Result struct {
	Server string `json:"server"`
	// Err is why the server could not be listed or its lock entry used.
	Err      error         `json:"-"`
	Error    string        `json:"error,omitempty"`
	Findings []ToolFinding `json:"findings,omitempty"`
	// Diff is against the lock entry (Verify; Lock when an entry exists).
	Diff *Diff `json:"diff,omitempty"`
	// Lock is the entry Lock would write (nil on an error or a finding).
	Lock *ServerLock `json:"-"`
}

func (r Result) fail(err error) Result {
	r.Err, r.Error = err, Clean(err.Error())
	return r
}

// OK: listed, no unacknowledged finding and, in Verify, no difference.
func (r Result) OK() bool {
	return r.Err == nil && len(r.Findings) == 0 && (r.Diff == nil || r.Diff.Empty())
}

// pull lists srv, scans the listing and compares it with old (may be nil).
func pull(ctx context.Context, srv policy.RegistryServer, old *ServerLock, o Options) (Result, *Listing) {
	r := Result{Server: srv.ID}
	l, err := List(ctx, srv.Resolved(), o)
	if err != nil {
		return r.fail(err), nil
	}
	if r.Findings, err = Unacknowledged(srv, l); err != nil {
		return r.fail(err), nil
	}
	if old != nil {
		d, err := Compare(old, l)
		if err != nil {
			return r.fail(err), nil
		}
		r.Diff = &d
	}
	return r, l
}

// Verify lists srv and compares it with its entry in lock: tools added,
// removed and changed, and scanner findings the policy does not acknowledge.
func Verify(ctx context.Context, srv policy.RegistryServer, lock *Lock, o Options) Result {
	old := lock.Servers[srv.ID]
	if old == nil {
		return Result{Server: srv.ID}.fail(fmt.Errorf("mcppin: %s has no entry for %q; run `halo mcp tools lock --apply`", policy.MCPLockFile, srv.ID))
	}
	r, _ := pull(ctx, srv, old, o)
	return r
}

// LockServer lists srv and, when the scanner has no unacknowledged finding,
// returns the entry to write. old (may be nil) is the current entry, for Diff.
func LockServer(ctx context.Context, srv policy.RegistryServer, old *ServerLock, o Options) Result {
	r, l := pull(ctx, srv, old, o)
	if r.Err == nil && len(r.Findings) == 0 {
		var err error
		if r.Lock, err = NewServerLock(l); err != nil {
			r = r.fail(err)
		}
	}
	return r
}
