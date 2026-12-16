package mcppin

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dshakes/halos/internal/a2a"
	"github.com/dshakes/halos/internal/policy"
)

// Limits of one server listing. A hostile server can answer with an endless
// or enormous tool list; every limit is an error, never a silent truncation.
const (
	DefaultTimeout = 30 * time.Second
	MaxTools       = 500
	// MaxBytes bounds everything read from one server, all messages together.
	MaxBytes = 8 << 20
	// maxFrame bounds one JSON-RPC message or SSE event.
	maxFrame = 4 << 20
)

// ErrTooLarge: a server sent more than MaxBytes.
var ErrTooLarge = fmt.Errorf("mcppin: server sent more than %d bytes", MaxBytes)

// Options tunes List. The zero value is valid.
type Options struct {
	Timeout time.Duration // per server, connect and listing together; 0 = DefaultTimeout
	// AllowPrivate permits loopback, private and link-local destinations of a
	// remote server (an internal server); otherwise only public addresses.
	AllowPrivate bool
	// RootCAs overrides the system roots (tests, private PKI).
	RootCAs *x509.CertPool
	// Getenv resolves ${VAR} in the server's headers (default os.Getenv).
	Getenv func(string) (string, bool)
	// Env, when set, is a stdio server's whole environment (tests). Otherwise
	// it gets BaseEnv from this process plus the variables PassEnv names.
	Env []string
	// PassEnv names the variables, besides the base set, a stdio server gets
	// (policy mcp.servers[].pinEnv).
	PassEnv []string
	// Lookup reads the operator's environment (default os.LookupEnv).
	Lookup func(string) (string, bool)
}

// BaseEnv is what a stdio server gets without being named in pinEnv: what a
// process needs to run at all. Not the operator's credentials. A name ending
// in _ matches by prefix (LC_ for the locale).
var BaseEnv = []string{"PATH", "HOME", "TMPDIR", "TZ", "LANG", "LC_",
	"SystemRoot", "SystemDrive", "windir", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "PATHEXT", "COMSPEC"}

// environ builds a stdio server's environment and the names it holds.
func (o Options) environ() ([]string, error) {
	if o.Env != nil {
		return o.Env, nil
	}
	lookup := o.Lookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		for _, b := range BaseEnv {
			if k == b || strings.HasSuffix(b, "_") && strings.HasPrefix(k, b) || runtime.GOOS == "windows" && strings.EqualFold(k, b) {
				out = append(out, kv)
				break
			}
		}
	}
	for _, n := range o.PassEnv {
		v, ok := lookup(n)
		if !ok {
			return nil, fmt.Errorf("pinEnv names %s, which is not set in the environment", n)
		}
		out = append(out, n+"="+v)
	}
	return out, nil
}

// Listing is what one server reported.
type Listing struct {
	ServerName, ServerVersion, ProtocolVersion string
	// Instructions is the server's initialize instructions, untrusted text
	// clients may give to the model.
	Instructions string
	Tools        []Tool
}

// List connects to s, runs initialize and tools/list, and returns what it
// reports. A stdio server is started (its command, never through a shell); a
// remote server gets https requests through the SSRF-safe client of
// internal/a2a with the policy headers. The server's output is data only.
func List(ctx context.Context, s policy.MCPServer, o Options) (*Listing, error) {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	left := &budget{}
	left.n.Store(MaxBytes)
	var t mcp.Transport
	var wait func()
	var err error
	switch {
	case s.URL != "":
		t, err = o.httpTransport(s, left, timeout)
	case len(s.Command) > 0:
		t, wait, err = o.stdioTransport(ctx, s.Command, left)
	default:
		err = errors.New("server has neither url nor command")
	}
	if err != nil {
		return nil, fmt.Errorf("mcppin: server %s: %w", s.Name, err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "halo-mcp-pin", Version: "1"}, nil)
	cs, err := client.Connect(ctx, t, nil)
	if err != nil {
		cancel()
		if wait != nil {
			wait()
		}
		return nil, fmt.Errorf("mcppin: server %s: connect: %w", s.Name, err)
	}
	defer func() {
		cancel() // before Close: a hung server must not block it
		_ = cs.Close()
		if wait != nil {
			wait()
		}
	}()
	out := &Listing{}
	if r := cs.InitializeResult(); r != nil {
		out.ProtocolVersion, out.Instructions = r.ProtocolVersion, r.Instructions
		if r.ServerInfo != nil {
			out.ServerName, out.ServerVersion = r.ServerInfo.Name, r.ServerInfo.Version
		}
	}
	for t, err := range cs.Tools(ctx, nil) {
		switch {
		case err != nil:
			return nil, fmt.Errorf("mcppin: server %s: tools/list: %w", s.Name, err)
		case len(out.Tools) >= MaxTools:
			return nil, fmt.Errorf("mcppin: server %s lists more than %d tools", s.Name, MaxTools)
		case !policy.IsMCPToolName(t.Name):
			return nil, fmt.Errorf("mcppin: server %s lists a tool named %q, not an MCP tool name (1-128 of A-Z a-z 0-9 _ - .)", s.Name, Clean(t.Name))
		}
		tool := Tool{Name: t.Name, Title: t.Title, Description: t.Description, InputSchema: t.InputSchema, OutputSchema: t.OutputSchema}
		if t.Annotations != nil {
			tool.Annotations = t.Annotations
		}
		out.Tools = append(out.Tools, tool)
	}
	sort.Slice(out.Tools, func(i, j int) bool { return out.Tools[i].Name < out.Tools[j].Name })
	return out, nil
}

// budget is the bytes a server may still send.
type budget struct{ n atomic.Int64 }

// capReader reads from rc until the shared budget is spent, then fails.
type capReader struct {
	rc io.ReadCloser
	b  *budget
}

func (c *capReader) Read(p []byte) (int, error) {
	left := c.b.n.Load()
	if left <= 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > left {
		p = p[:left]
	}
	n, err := c.rc.Read(p)
	c.b.n.Add(-int64(n))
	return n, err
}

func (c *capReader) Close() error { return c.rc.Close() }

// stdioTransport starts command and speaks MCP over its pipes. wait stops and
// reaps the process; its stderr is discarded. ponytail: only the process is
// killed, not a process group; a server that forks may leave a child.
func (o Options) stdioTransport(ctx context.Context, command []string, left *budget) (mcp.Transport, func(), error) {
	cmd := exec.CommandContext(ctx, command[0], command[1:]...) //nolint:gosec // the command is the reviewed policy entry, run without a shell
	env, err := o.environ()
	if err != nil {
		return nil, nil, err
	}
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start %s: %w", command[0], err)
	}
	return &mcp.IOTransport{Reader: &capReader{rc: out, b: left}, Writer: in, MaxLineLength: maxFrame},
		func() { _ = cmd.Wait() }, nil
}

func (o Options) httpTransport(s policy.MCPServer, left *budget, timeout time.Duration) (mcp.Transport, error) {
	if _, ok := policy.CanonicalResource(s.URL); !ok {
		return nil, fmt.Errorf("url %q must be an https URL without query, fragment or credentials", s.URL)
	}
	getenv := o.Getenv
	if getenv == nil {
		getenv = os.LookupEnv
	}
	hdr := http.Header{}
	for k, v := range s.Headers {
		var missing []string
		val := os.Expand(v, func(name string) string {
			x, ok := getenv(name)
			if !ok {
				missing = append(missing, name)
			}
			return x
		})
		if len(missing) > 0 {
			return nil, fmt.Errorf("header %s needs environment variable(s) %s, which are not set", k, strings.Join(missing, ", "))
		}
		hdr.Set(k, val)
	}
	hc := a2a.Fetcher{Timeout: timeout, AllowPrivate: o.AllowPrivate, RootCAs: o.RootCAs}.HTTPClient()
	hc.Transport = &guardTransport{base: hc.Transport, header: hdr, b: left}
	return &mcp.StreamableClientTransport{Endpoint: s.URL, HTTPClient: hc, MaxRetries: -1, DisableStandaloneSSE: true, MaxEventSize: maxFrame}, nil
}

// guardTransport adds the policy headers and caps what is read.
type guardTransport struct {
	base   http.RoundTripper
	header http.Header
	b      *budget
}

func (g *guardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for k, v := range g.header {
		req.Header[k] = v
	}
	resp, err := g.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &capReader{rc: resp.Body, b: g.b}
	return resp, nil
}
