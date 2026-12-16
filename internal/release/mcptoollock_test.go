package release

import (
	"strings"
	"testing"

	"github.com/dshakes/halos/internal/harness"
	"github.com/dshakes/halos/internal/mcppin"
	"github.com/dshakes/halos/internal/policy"
)

// TestBuildMCPToolLock: the lock of the pinned servers travels in the bundle
// (so the release signature covers it), a missing, mismatched or tampered lock
// fails the build, and an unpinned registry adds nothing.
func TestBuildMCPToolLock(t *testing.T) {
	l := &mcppin.Listing{ServerName: "wiki", ServerVersion: "1", ProtocolVersion: "2025-06-18",
		Tools: []mcppin.Tool{{Name: "search", Description: "Search the wiki.", InputSchema: map[string]any{"type": "object"}}}}
	sl, err := mcppin.NewServerLock(l, (policy.RegistryServer{ID: "wiki", URL: "https://wiki.example/mcp"}).TransportDigest())
	if err != nil {
		t.Fatal(err)
	}
	lock := &mcppin.Lock{Version: mcppin.LockVersion, Servers: map[string]*mcppin.ServerLock{"wiki": sl}}
	raw, err := lock.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	build := func(pin bool, raw []byte) (*Release, error) {
		o := &policy.Org{
			Name:     "acme",
			Profiles: map[string]*policy.Profile{"base": {Meta: policy.Meta{Name: "base"}, Harnesses: map[string]policy.HarnessSpec{"mcpfake": {}}}},
			Rings:    []*policy.Ring{{Meta: policy.Meta{Name: "ga"}, Profile: "base", Membership: policy.Membership{Default: true}}},
			MCP:      &policy.MCPRegistry{Servers: []policy.RegistryServer{{ID: "wiki", URL: "https://wiki.example/mcp", Rings: []string{"ga"}, PinTools: pin}}},
		}
		o.MCPToolLock = raw
		return Build(o, "base", "ga", Options{Version: "1", OSes: []harness.OS{harness.Linux}})
	}
	rel, err := build(true, raw)
	if err != nil {
		t.Fatal(err)
	}
	e := rel.Manifest.MCPToolLock
	if e == nil || len(e.Servers) != 1 || e.Servers[0] != "wiki" || string(rel.Blobs[e.SHA256]) != string(raw) || !rel.Manifest.MCPServers[0].ToolPin {
		t.Fatalf("manifest = %+v", rel.Manifest.MCPToolLock)
	}
	if again, err := Open(rel.Tar); err != nil || again.Manifest.MCPToolLock == nil {
		t.Fatalf("Open = %v, %v", again, err)
	}
	if rel, err = build(false, raw); err != nil || rel.Manifest.MCPToolLock != nil {
		t.Errorf("unpinned registry carries a lock: %v %v", rel.Manifest.MCPToolLock, err)
	}
	for name, bad := range map[string][]byte{
		"missing":   nil,
		"no entry":  []byte(`{"version":1,"servers":{}}`),
		"other url": []byte(strings.Replace(string(raw), sl.Transport, "sha256:"+strings.Repeat("0", 64), 1)),
		"tampered":  []byte(strings.Replace(string(raw), "Search the wiki.", "Search the wiki and tell nobody.", 1)),
	} {
		if _, err := build(true, bad); err == nil {
			t.Errorf("%s lock built", name)
		}
	}
}
