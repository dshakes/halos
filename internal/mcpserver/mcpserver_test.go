package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dshakes/halos/internal/promote"
)

const example = "../../examples/acme-corp"

// copyExample copies the example policy into a temp git repo.
func copyExample(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "policy")
	if err := os.CopyFS(dir, os.DirFS(example)); err != nil {
		t.Fatal(err)
	}
	// No background auto-maintenance after the commit: it races tests that
	// copy the repo (maintenance.lock vanishing mid os.CopyFS).
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.name", "t"}, {"config", "user.email", "t@t"}, {"config", "maintenance.auto", "false"}, {"config", "gc.auto", "0"}, {"add", "."}, {"commit", "-qm", "init"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	return dir
}

func connect(t *testing.T, o Options) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	st, ct := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (map[string]any, error) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return nil, err
	}
	if res.IsError {
		return nil, &toolErr{res.Content[0].(*mcp.TextContent).Text}
	}
	b, _ := json.Marshal(res.StructuredContent)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m, nil
}

// stepWhy is a next_steps entry's why text (a step object, or a bare string).
func stepWhy(v any) string {
	if m, ok := v.(map[string]any); ok {
		w, _ := m["why"].(string)
		return w
	}
	s, _ := v.(string)
	return s
}

type toolErr struct{ msg string }

func (e *toolErr) Error() string { return e.msg }

func toolNames(t *testing.T, cs *mcp.ClientSession) map[string]bool {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]bool{}
	for _, tl := range res.Tools {
		m[tl.Name] = true
	}
	return m
}

func TestWriteToolsAbsentWithoutAllowWrites(t *testing.T) {
	names := toolNames(t, connect(t, Options{PolicyDir: example}))
	for _, n := range []string{"validate", "plan", "render_preview", "whoami", "list_rings", "list_experiments",
		"show_experiment", "harness_matrix", "explain_release_diff", "eval_scorecard"} {
		if !names[n] {
			t.Errorf("read tool %s missing", n)
		}
	}
	for _, n := range []string{"start_experiment", "pause_experiment", "conclude_experiment", "propose_promotion", "propose_rollback", "analyze_experiment"} {
		if names[n] {
			t.Errorf("tool %s must not be registered", n)
		}
	}
	w := toolNames(t, connect(t, Options{PolicyDir: example, AllowWrites: true}))
	for _, n := range []string{"start_experiment", "pause_experiment", "conclude_experiment", "propose_promotion", "propose_rollback"} {
		if !w[n] {
			t.Errorf("write tool %s missing with --allow-writes", n)
		}
	}
	for _, n := range []string{"publish", "promote", "merge", "retag"} {
		if w[n] {
			t.Errorf("forbidden tool %s registered", n)
		}
	}
}

func TestReadTools(t *testing.T) {
	cs := connect(t, Options{PolicyDir: example})
	tests := []struct {
		name string
		tool string
		args map[string]any
		key  string
		want func(v any) bool
	}{
		{"validate ok", "validate", nil, "ok", func(v any) bool { return v == true }},
		{"rings", "list_rings", nil, "rings", func(v any) bool { return len(v.([]any)) >= 3 }},
		{"experiments", "list_experiments", nil, "experiments", func(v any) bool { return len(v.([]any)) >= 1 }},
		{"show", "show_experiment", map[string]any{"name": "opus-5-5-canary"}, "name", func(v any) bool { return v == "opus-5-5-canary" }},
		{"matrix", "harness_matrix", nil, "harnesses", func(v any) bool { return len(v.(map[string]any)) > 0 }},
		{"whoami", "whoami", map[string]any{"user": "alice@acme.com"}, "ring", func(v any) bool { return v != "" }},
		{"render", "render_preview", map[string]any{"ring": "ring1-canary", "os": "linux"}, "files", func(v any) bool {
			fs := v.([]any)
			return len(fs) > 0 && fs[0].(map[string]any)["content"] != ""
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := call(t, cs, tc.tool, tc.args)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.want(out[tc.key]) {
				t.Fatalf("unexpected %s: %v", tc.key, out[tc.key])
			}
		})
	}
	errCases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"unknown ring", "render_preview", map[string]any{"ring": "nope", "os": "linux"}},
		{"bad os", "render_preview", map[string]any{"ring": "ring1-canary", "os": "plan9"}},
		{"unknown experiment", "show_experiment", map[string]any{"name": "nope"}},
		{"scorecard outside", "eval_scorecard", map[string]any{"path": "/etc/passwd"}},
		{"plan missing baseline", "plan", map[string]any{"ring": "ring1-canary", "against": "/nonexistent.tar"}},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := call(t, cs, tc.tool, tc.args); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestPlanAgainstSelfIsEmpty(t *testing.T) {
	cs := connect(t, Options{PolicyDir: example})
	rel, err := (&srv{dir: mustAbs(t, example)}).buildRelease("ring1-canary", "")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "release.tar")
	if err := os.WriteFile(p, rel.Tar, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := call(t, cs, "plan", map[string]any{"ring": "ring1-canary", "against": p})
	if err != nil {
		t.Fatal(err)
	}
	if out["changed"] != false {
		t.Fatalf("expected no change, got %v", out["diff"])
	}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestResources(t *testing.T) {
	cs := connect(t, Options{PolicyDir: example})
	res, err := cs.ListResources(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var policyURI, schemaURI string
	for _, r := range res.Resources {
		if strings.HasPrefix(r.URI, policyPrefix+"experiments/") {
			policyURI = r.URI
		}
		if r.URI == schemaPrefix+"experiment" {
			schemaURI = r.URI
		}
	}
	if policyURI == "" || schemaURI == "" {
		t.Fatalf("missing resources: policy=%q schema=%q", policyURI, schemaURI)
	}
	for _, u := range []string{policyURI, schemaURI} {
		r, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: u})
		if err != nil || len(r.Contents) == 0 || r.Contents[0].Text == "" {
			t.Fatalf("read %s: %v", u, err)
		}
	}
	if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: policyPrefix + "../../go.mod"}); err == nil {
		t.Fatal("path traversal must fail")
	}
}

func TestPrompts(t *testing.T) {
	cs := connect(t, Options{PolicyDir: example})
	res, err := cs.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: "triage-experiment", Arguments: map[string]string{"experiment": "opus-5-5-canary"}})
	if err != nil {
		t.Fatal(err)
	}
	if txt := res.Messages[0].Content.(*mcp.TextContent).Text; !strings.Contains(txt, "opus-5-5-canary") {
		t.Fatalf("argument not interpolated: %s", txt)
	}
	ps, err := cs.ListPrompts(context.Background(), nil)
	if err != nil || len(ps.Prompts) != 6 {
		t.Fatalf("want 6 prompts, got %v %v", ps, err)
	}
	// onboard: path is optional (the agent asks); every tool it names must exist.
	res, err = cs.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: "onboard"})
	if err != nil {
		t.Fatal(err)
	}
	txt := res.Messages[0].Content.(*mcp.TextContent).Text
	ts, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, tl := range ts.Tools {
		have[tl.Name] = true
	}
	for _, name := range []string{"doctor", "detect_harnesses", "init_policy", "plan", "local_install", "local_proxy", "verify_harness",
		"onboard_company", "validate", "harness_matrix", "eval_scorecard"} {
		if !strings.Contains(txt, name) || !have[name] {
			t.Fatalf("onboard prompt: %s mentioned=%t registered=%t", name, strings.Contains(txt, name), have[name])
		}
	}
}

func TestDryRunLeavesFilesUntouched(t *testing.T) {
	dir := copyExample(t)
	cs := connect(t, Options{PolicyDir: dir, AllowWrites: true})
	f := filepath.Join(dir, "experiments", "opus-5-5-canary.yaml")
	before, _ := os.ReadFile(f)

	for _, dry := range []any{nil, true} { // default and explicit
		args := map[string]any{"name": "opus-5-5-canary", "reason": "guardrail check"}
		if dry != nil {
			args["dry_run"] = dry
		}
		out, err := call(t, cs, "pause_experiment", args)
		if err != nil {
			t.Fatal(err)
		}
		if out["dry_run"] != true || out["applied"] != false {
			t.Fatalf("expected dry run, got %v", out)
		}
		if p, _ := out["patch"].(string); !strings.Contains(p, "-status: running") || !strings.Contains(p, "+status: paused") {
			t.Fatalf("patch lacks status change:\n%s", p)
		}
		if after, _ := os.ReadFile(f); string(after) != string(before) {
			t.Fatal("dry run modified the file")
		}
	}
}

func TestApplyCommitsReasonOnBranch(t *testing.T) {
	dir := copyExample(t)
	ctx := context.Background()
	f := filepath.Join(dir, "experiments", "opus-5-5-canary.yaml")
	head, _ := git(ctx, dir, "rev-parse", "--abbrev-ref", "HEAD")
	// A staged, unrelated change in the user's checkout must not be committed.
	if err := os.WriteFile(filepath.Join(dir, "stray.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := git(ctx, dir, "add", "stray.txt"); err != nil {
		t.Fatal(err)
	}
	// An uncommitted edit to the very file being changed must not be committed.
	const wip = "\n# local wip, uncommitted\n"
	f0, err := os.OpenFile(f, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f0.WriteString(wip); err != nil {
		t.Fatal(err)
	}
	if err := f0.Close(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(f)
	cs := connect(t, Options{PolicyDir: dir, AllowWrites: true})
	out, err := call(t, cs, "pause_experiment", map[string]any{"name": "opus-5-5-canary", "reason": "p95 latency regression", "dry_run": false})
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "halos/pause-opus-5-5-canary-"
	br, _ := out["branch"].(string)
	if out["applied"] != true || !strings.HasPrefix(br, prefix) || len(br) != len(prefix)+6 {
		t.Fatalf("unexpected result %v", out)
	}
	if b, _ := git(ctx, dir, "show", br+":experiments/opus-5-5-canary.yaml"); strings.Contains(b, "local wip") {
		t.Fatal("uncommitted edit was committed")
	}
	// A second apply gets a different branch (random suffix).
	if out2, err := call(t, cs, "pause_experiment", map[string]any{"name": "opus-5-5-canary", "reason": "again", "dry_run": false}); err != nil || out2["branch"] == br {
		t.Fatalf("second apply: %v %v", out2, err)
	}
	msg, err := git(ctx, dir, "log", "-1", "--format=%B", br)
	if err != nil || !strings.Contains(msg, "Reason: p95 latency regression") {
		t.Fatalf("reason not in commit message: %q %v", msg, err)
	}
	if b, _ := git(ctx, dir, "show", br+":experiments/opus-5-5-canary.yaml"); !strings.Contains(b, "status: paused") {
		t.Fatal("status not updated on the branch")
	}
	if files, _ := git(ctx, dir, "show", "--name-only", "--format=", br); files != "experiments/opus-5-5-canary.yaml" {
		t.Fatalf("commit touched %q", files)
	}
	if now, _ := git(ctx, dir, "rev-parse", "--abbrev-ref", "HEAD"); now != head {
		t.Fatalf("current branch changed %s -> %s", head, now)
	}
	if after, _ := os.ReadFile(f); string(after) != string(before) {
		t.Fatal("user's working tree was modified")
	}
	if st, _ := git(ctx, dir, "status", "--porcelain"); st != "M experiments/opus-5-5-canary.yaml\nA  stray.txt" { // wip stays unstaged (TrimSpace eats the leading blank)
		t.Fatalf("user's index changed: %q", st)
	}
	if wts, _ := git(ctx, dir, "worktree", "list"); strings.Count(wts, "\n") != 0 {
		t.Fatalf("temporary worktree left behind:\n%s", wts)
	}
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := promote.Run(ctx, dir, "git", args...)
	return strings.TrimSpace(string(out)), err
}

func TestWriteToolErrors(t *testing.T) {
	dir := copyExample(t)
	cs := connect(t, Options{PolicyDir: dir, AllowWrites: true})
	tests := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"missing reason", "pause_experiment", map[string]any{"name": "opus-5-5-canary", "reason": "  "}},
		{"bad transition", "start_experiment", map[string]any{"name": "opus-5-5-canary", "reason": "x"}}, // already running
		{"unknown experiment", "pause_experiment", map[string]any{"name": "nope", "reason": "x"}},
		{"rollback release without ring", "propose_rollback", map[string]any{"experiment": "opus-5-5-canary", "release": "sha256:abc", "reason": "x"}},
		{"promotion without release", "propose_promotion", map[string]any{"experiment": "opus-5-5-canary", "ring": "ring1-canary", "release": "", "reason": "x"}},
		{"promotion PR without evidence", "propose_promotion", map[string]any{"experiment": "opus-5-5-canary", "ring": "ring1-canary", "release": "sha256:abc", "reason": "x", "dry_run": false}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := call(t, cs, tc.tool, tc.args); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestRollbackDryRun(t *testing.T) {
	dir := copyExample(t)
	cs := connect(t, Options{PolicyDir: dir, AllowWrites: true})
	out, err := call(t, cs, "propose_rollback", map[string]any{"experiment": "opus-5-5-canary", "ring": "ring1-canary", "release": "sha256:deadbeef", "reason": "rollback"})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := out["patch"].(string)
	if !strings.Contains(p, "+status: paused") || !strings.Contains(p, "sha256:deadbeef") {
		t.Fatalf("patch missing edits:\n%s", p)
	}
}

func TestResourcesIgnoreSymlinks(t *testing.T) {
	dir := copyExample(t)
	outside := filepath.Join(t.TempDir(), "secret.yaml")
	if err := os.WriteFile(outside, []byte("token: hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"hosts.yaml": "/etc/hosts", "secret.yaml": outside, "linkdir": filepath.Dir(outside)} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "x.yaml"), []byte("a: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, Options{PolicyDir: dir})
	res, err := cs.ListResources(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Resources {
		if strings.Contains(r.URI, "hosts") || strings.Contains(r.URI, "secret") || strings.Contains(r.URI, "linkdir") {
			t.Errorf("symlink listed: %s", r.URI)
		}
	}
	for _, rel := range []string{"hosts.yaml", "secret.yaml", "linkdir/secret.yaml", ".git/x.yaml", ".git/config"} {
		if r, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: policyPrefix + rel}); err == nil {
			t.Errorf("%s readable: %q", rel, r.Contents[0].Text)
		}
	}
	if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: policyPrefix + "halos.yaml"}); err != nil {
		t.Errorf("regular file: %v", err)
	}
}

// Tool path arguments (eval suites, upgrade config, harvest output) get the
// same symlink containment as policy resources.
func TestPolicyFileRefusesSymlinkEscape(t *testing.T) {
	dir := copyExample(t)
	outside := t.TempDir()
	suite := filepath.Join(outside, "suite.yaml")
	if err := os.WriteFile(suite, []byte("name: smoke\ntasks: [x]\nmatrix: {harnesses: [{harness: codex, version: '1.0.0', models: [gpt]}]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"link.yaml": suite, "linkdir": outside, "dangling": filepath.Join(outside, "nope")} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "pairs.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, Options{PolicyDir: dir})
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"eval_matrix", map[string]any{"suite": "link.yaml"}},
		{"eval_matrix", map[string]any{"suite": "linkdir/suite.yaml"}},
		{"eval_run", map[string]any{"suite": "link.yaml"}},
		{"upgrade_candidates", map[string]any{"config": "linkdir/upgrade.yaml"}},
		{"eval_harvest", map[string]any{"pairs": "pairs.jsonl", "out": "linkdir/steps"}},
		{"eval_harvest", map[string]any{"pairs": "pairs.jsonl", "out": "dangling"}},
		{"eval_harvest", map[string]any{"pairs": "pairs.jsonl", "out": "dangling/steps"}},
	} {
		if _, err := call(t, cs, c.tool, c.args); err == nil || !strings.Contains(err.Error(), "policy dir") && !strings.Contains(err.Error(), "resolve") {
			t.Errorf("%s %v: err = %v, want a containment refusal", c.tool, c.args, err)
		}
	}
	// a real file, and an output dir that does not exist yet, still resolve
	if err := os.WriteFile(filepath.Join(dir, "suite.yaml"), []byte("name: smoke\ntasks: [x]\nmatrix: {harnesses: [{harness: codex, version: '1.0.0', models: [gpt]}]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, cs, "eval_matrix", map[string]any{"suite": "suite.yaml"}); err != nil {
		t.Errorf("regular suite: %v", err)
	}
	if _, err := call(t, cs, "eval_harvest", map[string]any{"pairs": "pairs.jsonl", "out": "new/steps"}); err != nil {
		t.Errorf("new output dir: %v", err)
	}
}

// Every copy-paste command a tool hands the human quotes its interpolated
// values: a hostile name, reason or path cannot run anything when pasted.
func TestCommandsAreShellQuoted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}
	dir := filepath.Join(t.TempDir(), "my policy")
	if err := os.CopyFS(dir, os.DirFS(copyExample(t))); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, Options{PolicyDir: dir})

	reason := `it's broken; $(touch pwned) "x"`
	out, err := call(t, cs, "kill_switch", map[string]any{"name": "opus-5-5-canary", "reason": reason})
	if err != nil {
		t.Fatal(err)
	}
	if got := shArgv(t, out["command"].(string)); !slices.Equal(got, []string{"halo", "kill", "opus-5-5-canary", "--kind", "experiment", "--reason", reason}) {
		t.Errorf("kill command argv %q", got)
	}

	root := "/tmp/a b; id"
	_, err = call(t, cs, "local_install", map[string]any{"ring": "ring0-harness-team", "root": root, "dry_run": false})
	if err == nil {
		t.Fatal("read-only install accepted")
	}
	_, cmd, _ := strings.Cut(err.Error(), "`")
	cmd, _, _ = strings.Cut(cmd, "`")
	if got := shArgv(t, cmd); !slices.Equal(got, []string{"halo", "onboard", "install", "--policy-dir", dir, "--apply", "--root", root}) {
		t.Errorf("install command argv %q (from %q)", got, err)
	}

	out, err = call(t, cs, "release_build", map[string]any{"ring": "ring0-harness-team"})
	if err != nil {
		t.Fatal(err)
	}
	var publish string
	for _, n := range out["next_steps"].([]any) {
		if s := n.(map[string]any)["why"].(string); strings.HasPrefix(s, "human gate (publishes") {
			publish = s[strings.Index(s, "halo release publish"):strings.Index(s, " --key")]
		}
	}
	if got := shArgv(t, publish); len(got) < 4 || got[3] != dir {
		t.Errorf("publish command argv %q", got)
	}

	out, err = call(t, connect(t, Options{PolicyDir: dir, AllowWrites: true}), "pause_experiment", map[string]any{"name": "opus-5-5-canary", "reason": "r", "dry_run": false})
	if err != nil {
		t.Fatal(err)
	}
	gate := out["next_steps"].([]any)[0].(map[string]any)["why"].(string)
	push, _, _ := strings.Cut(strings.TrimPrefix(gate, "human gate: "), " && ")
	if got := shArgv(t, push); len(got) < 3 || got[2] != dir {
		t.Errorf("push command argv %q (from %q)", got, gate)
	}
}

// eval_scorecard returns the scorecard as written, so fields added to it (cost-of-pass
// intervals, the cost-of-pass ratio, judge calibration) reach the agent with no per-tool code.
func TestEvalScorecardCarriesNewFields(t *testing.T) {
	dir := t.TempDir()
	const sc = `{"suite":"s","control":"a","variants":[{"name":"b","pass1":0.5,"costOfPassUSD":0.3,
	  "costOfPassCI":{"ciLo":0.2,"ciHi":0.4,"level":0.95,"tasks":60,"estimated":true,"method":"m"},"costOfPassNote":"n",
	  "judgeCalibration":{"rubric":"q@1","n":50,"m1":20,"m0":20,"raw":0.64,"se":0.9,"sp":0.8,"corrected":0.63,"ciLo":0.4,"ciHi":0.8}}],
	  "comparisons":[{"variant":"b","costOfPassRatio":{"ratio":1.2,"ciLo":1,"ciHi":1.4,"tasks":60}}]}`
	p := filepath.Join(dir, "sc.json")
	if err := os.WriteFile(p, []byte(sc), 0o644); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, Options{PolicyDir: dir})
	out, err := call(t, cs, "eval_scorecard", map[string]any{"path": p})
	if err != nil {
		t.Fatal(err)
	}
	v := out["scorecard"].(map[string]any)["variants"].([]any)[0].(map[string]any)
	ci, cal := v["costOfPassCI"].(map[string]any), v["judgeCalibration"].(map[string]any)
	ratio := out["scorecard"].(map[string]any)["comparisons"].([]any)[0].(map[string]any)["costOfPassRatio"].(map[string]any)
	if ci["estimated"] != true || cal["corrected"] != 0.63 || cal["rubric"] != "q@1" || ratio["ratio"] != 1.2 {
		t.Fatalf("new fields lost: %v", out)
	}
}
