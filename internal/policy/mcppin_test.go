package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const tpDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

// lockFor is a lock file with one tool per server, digest tpDigest.
func lockFor(ids ...string) []byte {
	var s []string
	for _, id := range ids {
		s = append(s, `"`+id+`":{"serverName":"x","tools":[{"name":"read_file","digest":"`+tpDigest+`"}]}`)
	}
	return []byte(`{"version":1,"servers":{` + strings.Join(s, ",") + `}}`)
}

func TestValidateMCPToolPins(t *testing.T) {
	ok := AllowToolFinding{Tool: "read_file", Rule: "model-directive", Digest: tpDigest, Reason: "reviewed: documented markup"}
	for _, tc := range []struct {
		name string
		mod  func(o *Org)
		want []string
	}{
		{"pinned with a lock entry", func(o *Org) { o.MCP.Servers[0].PinTools = true; o.MCPToolLock = lockFor("acme-wiki") }, nil},
		{"pinned without a lock file", func(o *Org) { o.MCP.Servers[0].PinTools = true }, []string{"mcp.servers[0].pinTools"}},
		{"pinned, lock lacks the server", func(o *Org) { o.MCP.Servers[0].PinTools = true; o.MCPToolLock = lockFor("github") }, []string{"mcp.servers[0].pinTools"}},
		{"unreadable lock", func(o *Org) { o.MCP.Servers[0].PinTools = true; o.MCPToolLock = []byte("{") }, []string{"mcp.servers[0].pinTools"}},
		{"lock read error", func(o *Org) { o.MCP.Servers[0].PinTools = true; o.MCPToolLockErr = "permission denied" }, []string{"mcp.servers[0].pinTools"}},
		{"not pinned needs no lock", func(*Org) {}, nil},
		{"acknowledged finding", func(o *Org) {
			o.MCP.Servers[0].PinTools = true
			o.MCP.Servers[0].AllowToolFindings = []AllowToolFinding{ok}
			o.MCPToolLock = lockFor("acme-wiki")
		}, nil},
		{"finding without pinTools", func(o *Org) { o.MCP.Servers[0].AllowToolFindings = []AllowToolFinding{ok} }, []string{"mcp.servers[0].allowToolFindings"}},
		{"unknown rule", func(o *Org) {
			a := ok
			a.Rule = "nope"
			o.MCP.Servers[0].PinTools, o.MCP.Servers[0].AllowToolFindings, o.MCPToolLock = true, []AllowToolFinding{a}, lockFor("acme-wiki")
		}, []string{"mcp.servers[0].allowToolFindings[0].rule"}},
		{"existing scanner rule is accepted", func(o *Org) {
			a := ok
			a.Rule = "hidden-unicode"
			o.MCP.Servers[0].PinTools, o.MCP.Servers[0].AllowToolFindings, o.MCPToolLock = true, []AllowToolFinding{a}, lockFor("acme-wiki")
		}, nil},
		{"bad digest", func(o *Org) {
			a := ok
			a.Digest = "abc"
			o.MCP.Servers[0].PinTools, o.MCP.Servers[0].AllowToolFindings, o.MCPToolLock = true, []AllowToolFinding{a}, lockFor("acme-wiki")
		}, []string{"mcp.servers[0].allowToolFindings[0].digest"}},
		{"no reason", func(o *Org) {
			a := ok
			a.Reason = " "
			o.MCP.Servers[0].PinTools, o.MCP.Servers[0].AllowToolFindings, o.MCPToolLock = true, []AllowToolFinding{a}, lockFor("acme-wiki")
		}, []string{"mcp.servers[0].allowToolFindings[0].reason"}},
		{"bad tool name", func(o *Org) {
			a := ok
			a.Tool = "a b"
			o.MCP.Servers[0].PinTools, o.MCP.Servers[0].AllowToolFindings, o.MCPToolLock = true, []AllowToolFinding{a}, lockFor("acme-wiki")
		}, []string{"mcp.servers[0].allowToolFindings[0].tool"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := mustLoad(t)
			tc.mod(o)
			got := agentErrors(o)
			slices.Sort(got)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("errors %v, want %v", got, want)
			}
		})
	}
}

// A finding entry whose digest is not in the lock, and a lock entry for a
// server that does not pin, are warnings (the entry suppresses nothing).
func TestValidateMCPToolPinWarnings(t *testing.T) {
	o := mustLoad(t)
	o.MCP.Servers[0].PinTools = true
	o.MCP.Servers[0].AllowToolFindings = []AllowToolFinding{{Tool: "read_file", Rule: "model-directive", Digest: "sha256:" + strings.Repeat("d", 64), Reason: "r"}}
	o.MCPToolLock = lockFor("acme-wiki", "github")
	var warns []string
	for _, i := range o.Validate() {
		if i.Severity == SeverityWarning {
			warns = append(warns, i.Path+": "+i.Message)
		}
	}
	joined := strings.Join(warns, "\n")
	if !strings.Contains(joined, "allowToolFindings[0]") || !strings.Contains(joined, MCPLockFile+": locks server \"github\"") {
		t.Errorf("warnings:\n%s", joined)
	}
}

func TestLoadReadsMCPLock(t *testing.T) {
	dir := copyExample(t)
	if o, err := Load(dir); err != nil || o.MCPToolLock != nil || o.MCPToolLockErr != "" {
		t.Fatalf("no lock: %v %v", o, err)
	}
	if err := os.WriteFile(filepath.Join(dir, MCPLockFile), lockFor("acme-wiki"), 0o644); err != nil {
		t.Fatal(err)
	}
	o, err := Load(dir)
	if err != nil || len(o.MCPToolLock) == 0 {
		t.Fatalf("lock not loaded: %v", err)
	}
	if idx, bad := o.lockTools(); bad != "" || idx["acme-wiki"]["read_file"] != tpDigest {
		t.Errorf("index = %v %q", idx, bad)
	}
	// A directory (or symlink) in its place is refused, not followed.
	if err := os.Remove(filepath.Join(dir, MCPLockFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, MCPLockFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if o, err = Load(dir); err != nil || o.MCPToolLockErr == "" {
		t.Errorf("directory lock: %v %q", err, o.MCPToolLockErr)
	}
}

func TestMCPPinsCarryToolPin(t *testing.T) {
	r := &MCPRegistry{Servers: []RegistryServer{{ID: "a", URL: "https://a.example/mcp", Rings: []string{"ga"}, PinTools: true}, {ID: "b", URL: "https://b.example/mcp", Rings: []string{"ga"}}}}
	pins := r.MCPPins("ga")
	if len(pins) != 2 || !pins[0].ToolPin || pins[1].ToolPin {
		t.Errorf("pins = %+v", pins)
	}
}

func copyExample(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../../examples/acme-corp")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSchemaMCPToolPins(t *testing.T) {
	schemas := compileSchemas(t)
	root := func(entry string) any {
		return yamlDocs(t, []byte("org: a\nmcp:\n  servers:\n    - id: wiki\n      url: https://wiki.example/mcp\n      pinTools: true\n"+entry))[0]
	}
	good := "      allowToolFindings:\n        - {tool: read_file, rule: model-directive, digest: " + tpDigest + ", reason: reviewed}\n"
	if err := schemas["halos.schema.json"].Validate(root(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"no reason":     strings.Replace(good, ", reason: reviewed", "", 1),
		"short digest":  strings.Replace(good, tpDigest, "sha256:abc", 1),
		"unknown field": strings.Replace(good, "reason: reviewed", "reason: reviewed, extra: 1", 1),
		"bad tool name": strings.Replace(good, "read_file", "a b", 1),
	} {
		if err := schemas["halos.schema.json"].Validate(root(bad)); err == nil {
			t.Errorf("%s: schema accepted it", name)
		}
	}
}
