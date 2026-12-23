//go:build !windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dshakes/halos/internal/release"
)

// halod runs as root, so the version probe must never execute a CLI another
// user could have replaced (Homebrew's prefix is writable by the console user).
func TestVersionProbeRunsOnlyTrustedBinaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir, bin string)
		want  string
	}{
		{"trusted", func(*testing.T, string, string) {}, "1.2.3"},
		{"group-writable dir", func(t *testing.T, dir, _ string) { chmod(t, dir, 0o775) }, ""},
		{"group-writable binary", func(t *testing.T, _, bin string) { chmod(t, bin, 0o775) }, ""},
		{"link to a writable dir", func(t *testing.T, dir, bin string) {
			cellar := filepath.Join(filepath.Dir(dir), "Cellar")
			if err := os.Mkdir(cellar, 0o755); err != nil {
				t.Fatal(err)
			}
			real := filepath.Join(cellar, "claude")
			if err := os.Rename(bin, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, bin); err != nil {
				t.Fatal(err)
			}
			chmod(t, cellar, 0o775)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "opt/homebrew/bin")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(dir, "claude")
			if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, dir, bin)
			ran := false
			a := &Agent{Root: root, Cfg: Config{OS: "darwin"}, Run: func(context.Context, string, ...string) ([]byte, error) {
				ran = true
				return []byte("1.2.3 (Claude Code)"), nil
			}}
			if got := a.installedVersion(context.Background(), "claude-code", release.Artifact{}, false); got != tc.want {
				t.Errorf("version = %q, want %q", got, tc.want)
			}
			if ran != (tc.want != "") {
				t.Errorf("executed = %v", ran)
			}
		})
	}
}

func chmod(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, m); err != nil { // explicit: umask does not apply
		t.Fatal(err)
	}
}
