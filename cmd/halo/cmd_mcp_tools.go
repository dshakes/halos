package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dshakes/halos/internal/mcppin"
	"github.com/dshakes/halos/internal/policy"
)

// MCP tool pinning (ADR-0044): lock the tool definitions the policy's MCP
// servers report, and verify them later. Both start or contact the servers,
// so both show what they would do and need --apply.

var envRefRe = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)

type toolsFlags struct {
	server       string
	timeout      time.Duration
	allowPrivate bool
	apply        bool
}

func (f *toolsFlags) add(c *cobra.Command, verb string) {
	c.Flags().StringVar(&f.server, "server", "", "only this registry server id (default: every server with pinTools)")
	c.Flags().DurationVar(&f.timeout, "timeout", mcppin.DefaultTimeout, "time limit per server")
	c.Flags().BoolVar(&f.allowPrivate, "allow-private", false, "allow loopback, private and link-local destinations (an internal remote server)")
	c.Flags().BoolVar(&f.apply, "apply", false, verb+" (default: only show which commands would run and which servers would be contacted)")
}

// pinned returns the registry servers to pin: those with pinTools, or just --server.
func (f *toolsFlags) pinned(org *policy.Org) ([]policy.RegistryServer, error) {
	if org.MCP == nil {
		return nil, errors.New("halos.yaml has no mcp registry")
	}
	var out []policy.RegistryServer
	for _, s := range org.MCP.Servers {
		if s.PinTools && (f.server == "" || s.ID == f.server) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		if f.server != "" {
			return nil, fmt.Errorf("mcp server %q does not exist or does not set pinTools: true", f.server)
		}
		return nil, errors.New("no mcp server sets pinTools: true")
	}
	return out, nil
}

func (f *toolsFlags) options() mcppin.Options {
	return mcppin.Options{Timeout: f.timeout, AllowPrivate: f.allowPrivate}
}

// toolsPlan prints what applying would do: the command a stdio server runs, the
// URL and header names (never values) a remote one is sent.
func (a *app) toolsPlan(servers []policy.RegistryServer) {
	for _, s := range servers {
		r := s.Resolved()
		switch {
		case r.URL != "":
			fmt.Fprintf(a.out, "%s: would contact %s (https POST: initialize, tools/list)\n", s.ID, r.URL)
			for _, k := range slices.Sorted(maps.Keys(r.Headers)) {
				fmt.Fprintf(a.out, "    header %s%s\n", k, envNote(r.Headers[k]))
			}
		default:
			fmt.Fprintf(a.out, "%s: would run %s (stdio: initialize, tools/list)\n", s.ID, strings.Join(r.Command, " "))
			fmt.Fprintf(a.out, "    environment: only %s", strings.Join(mcppin.BaseEnv, ", "))
			if len(s.PinEnv) > 0 {
				fmt.Fprintf(a.out, " and, from pinEnv, %s", strings.Join(s.PinEnv, ", "))
			}
			fmt.Fprintln(a.out, " (names only; values are never printed)")
		}
	}
}

// envNote names the environment variables a header value reads, not the value.
func envNote(v string) string {
	var names []string
	for _, m := range envRefRe.FindAllStringSubmatch(v, -1) {
		names = append(names, m[1])
	}
	if len(names) == 0 {
		return " (literal value from the policy)"
	}
	return " (value from $" + strings.Join(names, ", $") + ")"
}

// printResult writes one server's outcome. Everything a server returned goes
// through mcppin.Clean (inside the mcppin printers), never raw to the terminal.
func (a *app) printResult(w io.Writer, r mcppin.Result, id string) {
	switch {
	case r.Err != nil:
		fmt.Fprintf(w, "%s %s: %s\n", a.red("error"), id, mcppin.Clean(r.Err.Error()))
	case r.OK():
		fmt.Fprintf(w, "%s %s: no difference\n", a.green("ok"), id)
	}
	if r.Err != nil {
		return
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "%s %s: %s\n", a.yellow("finding"), id, f)
	}
	if r.Diff == nil {
		return
	}
	for _, n := range r.Diff.Notes {
		fmt.Fprintf(w, "%s %s: %s\n", a.dim("note"), id, n)
	}
	if r.Diff.InstructionsDiff != "" {
		fmt.Fprintf(w, "%s %s: server instructions changed\n%s\n", a.yellow("changed"), id, indent(r.Diff.InstructionsDiff))
	}
	if r.Diff.TransportChanged {
		fmt.Fprintf(w, "%s %s: the policy's url or command differs from the one locked; re-run `halo mcp tools lock --apply`\n", a.yellow("changed"), id)
	}
	for _, t := range r.Diff.Added {
		fmt.Fprintf(w, "%s %s: tool added: %s\n", a.yellow("changed"), id, mcppin.Clean(t))
	}
	for _, t := range r.Diff.Removed {
		fmt.Fprintf(w, "%s %s: tool removed: %s\n", a.yellow("changed"), id, mcppin.Clean(t))
	}
	for _, c := range r.Diff.Changed {
		fmt.Fprintf(w, "%s %s: tool %s changed: %s\n", a.yellow("changed"), id, mcppin.Clean(c.Tool), strings.Join(c.Fields, ", "))
		if c.DescriptionDiff != "" {
			fmt.Fprintln(w, indent(c.DescriptionDiff))
		}
	}
}

func indent(s string) string { return "    " + strings.ReplaceAll(s, "\n", "\n    ") }

func (a *app) cmdMCPTools() *cobra.Command {
	c := &cobra.Command{Use: "tools", Short: "Pin and verify what MCP servers tell the model: tool descriptions and schemas (ADR-0044)"}
	var lf, vf toolsFlags
	lock := &cobra.Command{
		Use:         "lock",
		Annotations: policyDirAnno,
		Short:       "Record the tool definitions of the servers with pinTools in mcp-tools.lock.json",
		Long: `Starts each stdio server (its policy command, without a shell) or contacts each
remote server (https, the policy headers, the SSRF-safe client), calls initialize
and tools/list, scans every description, the server's instructions and every string and
property name in the schemas and, when the
scanner has no unacknowledged finding, writes mcp-tools.lock.json: per server its
name, version and protocol version, and per tool a SHA-256 over the RFC 8785
canonical {name, title, description, inputSchema, outputSchema, annotations},
stored with the readable definition. Review the lock in the pull request like any
policy change.

Without --apply it only prints what it would run or contact. A finding blocks the
lock; acknowledge it in halos.yaml (mcp.servers[].allowToolFindings: tool, rule,
digest, reason) after a human has read it. Nothing is written when any server fails.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := policyDir(cmd, args)
			if err != nil {
				return err
			}
			return a.runLock(cmd.Context(), dir, &lf)
		},
	}
	lf.add(lock, "run or contact the servers and write the lock")
	verify := &cobra.Command{
		Use:         "verify",
		Annotations: policyDirAnno,
		Short:       "Re-list the servers' tools and compare them with the lock (exit 2 on any difference)",
		Long: `Lists the tools of every server with pinTools again and reports, per server,
tools added, removed and changed (which field: description, inputSchema,
outputSchema, annotations, title) with a readable diff of the description, plus
scanner findings the policy does not acknowledge. A changed definition after
approval is a rug pull. Exit 2 on any difference or finding, 1 when a server
cannot be listed. It cannot see a server that answers differently to other
clients. Without --apply it only prints what it would run or contact.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := policyDir(cmd, args)
			if err != nil {
				return err
			}
			return a.runVerify(cmd.Context(), dir, &vf)
		},
	}
	vf.add(verify, "run or contact the servers and compare")
	c.AddCommand(lock, verify)
	return c
}

func (a *app) runLock(ctx context.Context, dir string, f *toolsFlags) error {
	org, err := policy.Load(dir)
	if err != nil {
		return err
	}
	servers, err := f.pinned(org)
	if err != nil {
		return err
	}
	if !f.apply {
		a.toolsPlan(servers)
		fmt.Fprintln(a.out, "dry run: nothing was run or contacted; add --apply to lock these servers")
		return nil
	}
	old, _, err := mcppin.ReadLock(dir)
	if err != nil {
		return err
	}
	next := &mcppin.Lock{Version: mcppin.LockVersion, Servers: map[string]*mcppin.ServerLock{}}
	if f.server != "" {
		next.Servers = old.Servers // keep the other servers' entries
	}
	var results []mcppin.Result
	bad := false
	for _, s := range servers {
		r := mcppin.LockServer(ctx, s, old.Servers[s.ID], f.options())
		results = append(results, r)
		if r.Lock != nil {
			next.Servers[s.ID] = r.Lock
		}
		bad = bad || r.Err != nil || len(r.Findings) > 0
	}
	if err := a.emit(map[string]any{"results": results, "written": !bad}, func() {
		for _, r := range results {
			a.printResult(a.out, r, r.Server)
			for _, fd := range r.Findings {
				fmt.Fprintf(a.out, "    to acknowledge after review, under mcp.servers[id=%s].allowToolFindings:\n      - {tool: %s, rule: %s, digest: %s, reason: \"<why this is safe>\"}\n",
					r.Server, mcppin.Clean(fd.Tool), fd.Rule, fd.Digest)
			}
		}
	}); err != nil {
		return err
	}
	if bad {
		return a.resultExit(results, "nothing written: fix or acknowledge the findings above")
	}
	if err := mcppin.WriteLock(dir, next); err != nil {
		return err
	}
	if !a.json {
		fmt.Fprintf(a.out, "wrote %s for %d server(s); review it in the pull request\n", policy.MCPLockFile, len(servers))
	}
	return nil
}

func (a *app) runVerify(ctx context.Context, dir string, f *toolsFlags) error {
	org, err := policy.Load(dir)
	if err != nil {
		return err
	}
	servers, err := f.pinned(org)
	if err != nil {
		return err
	}
	if !f.apply {
		a.toolsPlan(servers)
		fmt.Fprintln(a.out, "dry run: nothing was run or contacted; add --apply to verify these servers")
		return nil
	}
	lock, ok, err := mcppin.ReadLock(dir)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s does not exist: run `halo mcp tools lock --apply`", policy.MCPLockFile)
	}
	var results []mcppin.Result
	for _, s := range servers {
		results = append(results, mcppin.Verify(ctx, s, lock, f.options()))
	}
	if err := a.emit(map[string]any{"results": results}, func() {
		for _, r := range results {
			a.printResult(a.out, r, r.Server)
		}
	}); err != nil {
		return err
	}
	return a.resultExit(results, "")
}

// resultExit is exit 1 when a server could not be listed, 2 on a difference or
// finding, else nil. The messages go to stderr; the details are printed.
func (a *app) resultExit(results []mcppin.Result, note string) error {
	code := 0
	for _, r := range results {
		switch {
		case r.Err != nil:
			code = exitError
		case !r.OK() && code == 0:
			code = exitValidation
		}
	}
	if code == 0 {
		return nil
	}
	if note != "" {
		fmt.Fprintln(a.errw, note)
	}
	return &exitErr{code: code}
}
