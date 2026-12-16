package server

import (
	"net/http"
	"slices"
	"testing"

	"github.com/dshakes/halos/internal/harness"
)

// TestAgents: a viewer reads the registry's adapters; the answer is the same
// harness.Matrix the CLI and the MCP tool print, and any session may read it, as with /harnesses.
func TestAgents(t *testing.T) {
	e := rbacEnv(t)
	viewer := Principal{ID: "v@acme.example", Groups: []string{"g-viewer"}}
	got := decode[Agents](t, e.as(viewer, "GET", "/api/v1/agents", ""))
	if len(got.Agents) != 7 {
		t.Fatalf("want 7 agents, got %d: %+v", len(got.Agents), got.Agents)
	}
	if !slices.Equal(got.Capabilities, harness.AllCapabilities()) {
		t.Errorf("capabilities = %v", got.Capabilities)
	}
	matrix := harness.Matrix()
	for _, a := range got.Agents {
		if !slices.Equal(a.Capabilities, matrix[a.Name]) {
			t.Errorf("%s: %v, registry says %v", a.Name, a.Capabilities, matrix[a.Name])
		}
		if a.Binary == "" {
			t.Errorf("%s: no binary", a.Name)
		}
	}
	// The same registry data as /harnesses: any session reads it.
	if c := e.as(dev, "GET", "/api/v1/agents", "").Code; c != http.StatusOK {
		t.Errorf("developer: %d, want 200", c)
	}
}
