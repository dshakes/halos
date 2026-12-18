package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dshakes/halos/internal/mcppin"
	"github.com/dshakes/halos/internal/policy"
	"github.com/dshakes/halos/internal/release"
)

// Device-side MCP tool check (ADR-0044, "The fleet agent"). With
// verifyMCPTools on, halod lists each pinned remote server this device gets
// and compares the answer with the lock in the signed release. It sends no
// credential (it has none) and never starts a stdio server: that would run
// the server's code as root, outside the harness's permissions and sandbox.

// mcpToolCheckEvery spaces the listings of one release: a fleet must not
// poll a server on every cycle.
const mcpToolCheckEvery = 6 * time.Hour

// MCPToolFinding is one pinned server whose tools halod found changed, or
// could not check. It carries tool names only, never server-written text.
type MCPToolFinding struct {
	Server string `json:"server"`
	// Kind: changed (the live tools are not the locked ones) | unchecked.
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// mcpToolCache is the last check's answer, reused for mcpToolCheckEvery.
type mcpToolCache struct {
	key string
	at  time.Time
	out []MCPToolFinding
}

// mcpToolDrift checks the pinned servers of rel that this device gets. nil
// when the check is off or the release pins none.
func (a *Agent) mcpToolDrift(ctx context.Context, rel *release.Release, unit *release.UnitEntry) []MCPToolFinding {
	m := rel.Manifest
	if !a.Cfg.VerifyMCPTools || m.MCPToolLock == nil {
		return nil
	}
	key := rel.Digest
	if unit != nil {
		key += "/" + unit.Name
	}
	if c := a.mcpTools; c.key == key && a.Now().Sub(c.at) < mcpToolCheckEvery {
		return c.out
	}
	var out []MCPToolFinding
	lock, err := mcppin.ParseLock(rel.Blobs[m.MCPToolLock.SHA256])
	if err != nil {
		out = []MCPToolFinding{{Server: "*", Kind: "unchecked", Detail: "the release's tool lock cannot be read: " + mcppin.Clean(err.Error())}}
	}
	list := a.MCPList
	if list == nil {
		list = func(ctx context.Context, s policy.MCPServer) (*mcppin.Listing, error) {
			// AllowPrivate: the URL is from the signed release, not from a
			// request, and internal servers are the common case on a device.
			return mcppin.List(ctx, s, mcppin.Options{AllowPrivate: true})
		}
	}
	for _, p := range approvedPins(m, unit) {
		if !p.ToolPin || err != nil {
			continue
		}
		f := MCPToolFinding{Server: p.ID, Kind: "unchecked"}
		entry := lock.Servers[p.ID]
		switch {
		case entry == nil:
			f.Detail = "the release's tool lock has no entry for it"
		case p.URL == "":
			f.Detail = "a stdio server: halod does not start MCP servers; run `halo mcp tools verify --apply` in CI"
		default:
			l, lerr := list(ctx, policy.MCPServer{Name: p.ID, URL: p.URL})
			if lerr != nil {
				f.Detail = "could not list its tools without credentials: " + mcppin.Clean(lerr.Error())
				break
			}
			d, cerr := mcppin.Compare(entry, l)
			if cerr != nil {
				f.Detail = mcppin.Clean(cerr.Error())
				break
			}
			if d.Empty() {
				continue
			}
			f.Kind, f.Detail = "changed", describeToolDiff(d)
			a.log().Warn("mcp tools: a pinned server's tools are not the locked ones", "server", p.ID, "detail", f.Detail)
		}
		out = append(out, f)
	}
	a.mcpTools = mcpToolCache{key: key, at: a.Now(), out: out}
	return out
}

// describeToolDiff names what differs. Tool names are server-written, so
// they pass through Clean; descriptions are left out.
func describeToolDiff(d mcppin.Diff) string {
	var parts []string
	names := func(label string, n []string) {
		if len(n) > 0 {
			parts = append(parts, label+": "+mcppin.Clean(strings.Join(n, ", ")))
		}
	}
	names("tools added", d.Added)
	names("tools removed", d.Removed)
	var changed []string
	for _, c := range d.Changed {
		changed = append(changed, fmt.Sprintf("%s (%s)", c.Tool, strings.Join(c.Fields, ", ")))
	}
	names("tools changed", changed)
	if d.ServerChanged {
		parts = append(parts, "the server reports another name")
	}
	if d.InstructionsDiff != "" {
		parts = append(parts, "the server's instructions changed")
	}
	return strings.Join(parts, "; ")
}
