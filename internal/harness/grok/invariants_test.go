package grok_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/dshakes/halos/internal/harness"
	"github.com/dshakes/halos/internal/harness/grok"
	"github.com/dshakes/halos/internal/harness/hutil/hutiltest"
	"github.com/dshakes/halos/internal/policy"
	"github.com/dshakes/halos/internal/release"
)

// Invariant 1 over every example policy and a profile with every field set:
// no rendered file carries an always-approve, bypass or unsandboxed value, the
// lock is present, and the release backstop accepts the output.
func TestNoBypassInAnyRenderedFile(t *testing.T) {
	type tc struct {
		name string
		p    *policy.Profile
		g    *policy.Gateway
	}
	full, g := hutiltest.Fixture()
	cases := []tc{{"fixture", full, g}}
	dirs, err := os.ReadDir("../../../examples")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		org, err := policy.Load(filepath.Join("../../../examples", d.Name()))
		if err != nil {
			t.Fatalf("load %s: %v", d.Name(), err)
		}
		for name := range org.Profiles {
			p, err := org.ResolveProfile(name)
			if err != nil {
				t.Fatalf("%s/%s: %v", d.Name(), name, err)
			}
			cases = append(cases, tc{d.Name() + "/" + name, p, org.Gateway})
		}
	}
	if len(cases) < 5 {
		t.Fatalf("only %d profiles found; examples moved?", len(cases))
	}
	// Auto is the one non-default mode rendered; run every profile as auto too.
	for _, c := range cases[:len(cases):len(cases)] {
		ap := *c.p
		ap.Permissions.Mode = "auto"
		cases = append(cases, tc{c.name + "+auto", &ap, c.g})
	}
	for _, c := range cases {
		for _, os := range []harness.OS{harness.Linux, harness.Darwin, harness.Windows} {
			files, _, err := grok.Adapter{}.Render(c.p, harness.Context{Gateway: c.g, Ring: "ga", Release: "1.0.0", OS: os})
			if err != nil {
				// A profile an adapter refuses is not a bypass; the example's own gateway protocol may be one.
				t.Logf("%s/%s: %v", c.name, os, err)
				continue
			}
			for _, f := range files {
				if tok := policy.BypassToken(string(f.Data)); tok != "" {
					t.Errorf("%s/%s %s: bypass token %q", c.name, os, f.Path, tok)
				}
				for _, bad := range []string{"always-approve", "yolo = true", `profile = 'off'`, `profile = "off"`, "devbox"} {
					if strings.Contains(string(f.Data), bad) {
						t.Errorf("%s/%s %s contains %q", c.name, os, f.Path, bad)
					}
				}
				if strings.HasSuffix(f.Path, "requirements.toml") {
					var m map[string]any
					if err := toml.Unmarshal(f.Data, &m); err != nil {
						t.Fatalf("%s: %v", f.Path, err)
					}
					if ui, _ := m["ui"].(map[string]any); ui["disable_bypass_permissions_mode"] != true || ui["yolo"] != false {
						t.Errorf("%s/%s: always-approve lock missing: ui = %v", c.name, os, ui)
					}
				}
			}
			if err := release.CheckRendered("grok-build", os, files, c.p, c.g); err != nil {
				t.Errorf("%s/%s: %v", c.name, os, err)
			}
		}
	}
}
