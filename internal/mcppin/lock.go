// Package mcppin pins what an MCP server tells the model (ADR-0044): each
// tool's name, description and schemas are hashed over their RFC 8785
// canonical form into mcp-tools.lock.json, a later listing is compared with
// the lock (rug pull), and descriptions are scanned for known poisoning
// patterns. Everything a server returns is untrusted data.
package mcppin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/dshakes/halos/internal/a2a"
	"github.com/dshakes/halos/internal/fsutil"
	"github.com/dshakes/halos/internal/policy"
	"github.com/dshakes/halos/internal/supplychain"
)

// LockVersion is the lock file format version.
const LockVersion = 1

// Lock is mcp-tools.lock.json.
type Lock struct {
	Version int                    `json:"version"`
	Servers map[string]*ServerLock `json:"servers"`
}

// ServerLock is one server's locked tools. The description and schemas are
// stored beside the digest so a change can be reviewed in the pull request.
type ServerLock struct {
	ServerName      string `json:"serverName"`
	ServerVersion   string `json:"serverVersion"`
	ProtocolVersion string `json:"protocolVersion"`
	// Transport is policy.RegistryServer.TransportDigest at lock time: the
	// URL or command the listing was taken from. A policy that now names
	// another one needs a new lock.
	Transport string `json:"transport"`
	// Instructions is the initialize result's instructions, which clients may
	// give to the model, with its digest (both omitted when the server sent none).
	Instructions       string `json:"instructions,omitempty"`
	InstructionsDigest string `json:"instructionsDigest,omitempty"`
	// ToolsDigest covers the sorted set of tool names and digests, so adding
	// or removing a tool is a change.
	ToolsDigest string     `json:"toolsDigest"`
	Tools       []ToolLock `json:"tools"`
}

// ToolLock is one locked tool: its digest and the definition it covers.
type ToolLock struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	Tool   Tool   `json:"definition"`
}

// Tool is the part of a tool definition the model reads, and the digest covers.
type Tool struct {
	Name         string `json:"name"`
	Title        string `json:"title,omitempty"`
	Description  string `json:"description"`
	InputSchema  any    `json:"inputSchema"`
	OutputSchema any    `json:"outputSchema,omitempty"`
	Annotations  any    `json:"annotations,omitempty"`
}

// Digest is "sha256:<hex>" over the RFC 8785 canonical JSON of t: stable
// under key order and whitespace, changed by any field.
func (t Tool) Digest() (string, error) {
	return digestOf(t)
}

func digestOf(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("mcppin: encode: %w", err)
	}
	c, err := a2a.Canonicalize(b)
	if err != nil {
		return "", fmt.Errorf("mcppin: canonicalize: %w", err)
	}
	sum := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// NewServerLock locks a listing: tools sorted by name, each with its digest.
func NewServerLock(l *Listing, transport string) (*ServerLock, error) {
	s := &ServerLock{Transport: transport, Instructions: l.Instructions, ServerName: l.ServerName, ServerVersion: l.ServerVersion, ProtocolVersion: l.ProtocolVersion, Tools: []ToolLock{}}
	names := map[string]string{}
	for _, t := range l.Tools {
		d, err := t.Digest()
		if err != nil {
			return nil, fmt.Errorf("tool %s: %w", Clean(t.Name), err)
		}
		if _, dup := names[t.Name]; dup {
			return nil, fmt.Errorf("tool %s is listed twice", Clean(t.Name))
		}
		names[t.Name] = d
		s.Tools = append(s.Tools, ToolLock{Name: t.Name, Digest: d, Tool: t})
	}
	sort.Slice(s.Tools, func(i, j int) bool { return s.Tools[i].Name < s.Tools[j].Name })
	var err error
	if l.Instructions != "" {
		if s.InstructionsDigest, err = digestOf(l.Instructions); err != nil {
			return nil, err
		}
	}
	s.ToolsDigest, err = digestOf(names) // a JSON object: canonicalization sorts the names
	return s, err
}

// Check verifies the lock is self-consistent: every digest matches the
// definition beside it and the tool set digest matches the tools. A lock
// edited by hand to hide a change fails here.
func (l *Lock) Check() error {
	if l.Version != LockVersion {
		return fmt.Errorf("mcppin: lock version %d, want %d", l.Version, LockVersion)
	}
	for _, id := range sortedIDs(l.Servers) {
		s := l.Servers[id]
		if s == nil {
			return fmt.Errorf("mcppin: lock server %q is empty", id)
		}
		if s.Instructions != "" || s.InstructionsDigest != "" {
			if d, err := digestOf(s.Instructions); err != nil || d != s.InstructionsDigest {
				return fmt.Errorf("mcppin: lock %s: instructionsDigest does not match the stored instructions (edited by hand?)", id)
			}
		}
		names := map[string]string{}
		for _, t := range s.Tools {
			d, err := t.Tool.Digest()
			switch {
			case err != nil:
				return fmt.Errorf("mcppin: lock %s/%s: %w", id, t.Name, err)
			case d != t.Digest || t.Tool.Name != t.Name:
				return fmt.Errorf("mcppin: lock %s/%s: digest does not match the stored definition (edited by hand?); re-run `halo mcp tools lock --apply`", id, t.Name)
			}
			names[t.Name] = d
		}
		if d, err := digestOf(names); err != nil || d != s.ToolsDigest {
			return fmt.Errorf("mcppin: lock %s: toolsDigest does not match its tools (edited by hand?)", id)
		}
	}
	return nil
}

// ReadLock reads mcp-tools.lock.json under dir. A missing file is an empty
// lock (ok false).
func ReadLock(dir string) (l *Lock, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, policy.MCPLockFile))
	if errors.Is(err, os.ErrNotExist) {
		return &Lock{Version: LockVersion, Servers: map[string]*ServerLock{}}, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("mcppin: %w", err)
	}
	l, err = ParseLock(b)
	return l, err == nil, err
}

// ParseLock decodes lock bytes (strictly: unknown fields are errors) and
// checks them.
func ParseLock(b []byte) (*Lock, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var l Lock
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("mcppin: parse %s: %w", policy.MCPLockFile, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("mcppin: parse %s: trailing data", policy.MCPLockFile)
	}
	if l.Servers == nil {
		l.Servers = map[string]*ServerLock{}
	}
	return &l, l.Check()
}

// Marshal is the lock as written to disk: indented, servers by id.
func (l *Lock) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false) // a description reads as written in the diff
	if err := enc.Encode(l); err != nil {
		return nil, fmt.Errorf("mcppin: encode lock: %w", err)
	}
	return escapeUnsafe(buf.Bytes()), nil
}

// escapeUnsafe rewrites every character Clean would neutralize (control,
// invisible and bidirectional characters, line and paragraph separators) as a
// JSON \uXXXX escape, so none can reorder or break a line in the diff a
// reviewer reads. They occur only inside JSON strings, where the escape means
// the same character: digests and the parsed lock are unchanged.
func escapeUnsafe(b []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(b) {
		switch {
		case !unsafeRune(r):
			out.WriteRune(r)
		case r >= 0x10000:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.Bytes()
}

// WriteLock writes the lock atomically to dir.
func WriteLock(dir string, l *Lock) error {
	b, err := l.Marshal()
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(filepath.Join(dir, policy.MCPLockFile), b, 0o644); err != nil {
		return fmt.Errorf("mcppin: write lock: %w", err)
	}
	return nil
}

func sortedIDs[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Clean makes text from a server safe to print on a terminal: control
// characters (ESC and the other C0 and C1 controls), and invisible or
// bidirectional-override characters, become visible \u escapes. Tab and
// newline are kept.
func Clean(s string) string {
	if !strings.ContainsFunc(s, unsafeRune) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unsafeRune(r) {
			fmt.Fprintf(&b, `\u{%x}`, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	switch {
	case r == '\t' || r == '\n':
		return false
	case unicode.IsControl(r), r == 0xFFFD, supplychain.HiddenRune(r):
		return true
	}
	return false
}

// Change is one locked tool whose definition differs from the live one.
type Change struct {
	Tool string `json:"tool"`
	// Fields: title, description, inputSchema, outputSchema, annotations.
	Fields []string `json:"fields"`
	// DescriptionDiff is a readable diff when the description changed.
	DescriptionDiff string `json:"descriptionDiff,omitempty"`
}

// Diff is the difference between a server's lock and its live listing.
type Diff struct {
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Changed []Change `json:"changed,omitempty"`
	// Notes are server name, version and protocol changes: the name failing
	// verification is a different server, a version bump alone is information.
	Notes []string `json:"notes,omitempty"`
	// ServerChanged: the server reports another name.
	ServerChanged bool `json:"serverChanged,omitempty"`
	// TransportChanged: the policy's url or command is not the one locked.
	TransportChanged bool `json:"transportChanged,omitempty"`
	// InstructionsDiff is set when the server's instructions changed.
	InstructionsDiff string `json:"instructionsDiff,omitempty"`
}

// Empty reports no difference that fails verification.
func (d Diff) Empty() bool {
	return len(d.Added)+len(d.Removed)+len(d.Changed) == 0 && !d.ServerChanged && !d.TransportChanged && d.InstructionsDiff == ""
}

// Compare diffs a server's lock with its live listing.
func Compare(lock *ServerLock, live *Listing) (Diff, error) {
	var d Diff
	if lock.ServerName != live.ServerName {
		d.ServerChanged = true
	}
	for _, n := range [][3]string{{"server name", lock.ServerName, live.ServerName}, {"server version", lock.ServerVersion, live.ServerVersion}, {"protocol version", lock.ProtocolVersion, live.ProtocolVersion}} {
		if n[1] != n[2] {
			d.Notes = append(d.Notes, fmt.Sprintf("%s changed: %q -> %q", n[0], Clean(n[1]), Clean(n[2])))
		}
	}
	if lock.Instructions != live.Instructions {
		d.InstructionsDiff = TextDiff(lock.Instructions, live.Instructions)
	}
	locked := map[string]Tool{}
	for _, t := range lock.Tools {
		locked[t.Name] = t.Tool
	}
	seen := map[string]bool{}
	for _, t := range live.Tools {
		seen[t.Name] = true
		old, ok := locked[t.Name]
		if !ok {
			d.Added = append(d.Added, t.Name)
			continue
		}
		od, err := old.Digest()
		if err != nil {
			return d, err
		}
		nd, err := t.Digest()
		if err != nil {
			return d, err
		}
		if od == nd {
			continue
		}
		c := Change{Tool: t.Name}
		for _, f := range []struct {
			name string
			a, b any
		}{{"title", old.Title, t.Title}, {"description", old.Description, t.Description}, {"inputSchema", old.InputSchema, t.InputSchema},
			{"outputSchema", old.OutputSchema, t.OutputSchema}, {"annotations", old.Annotations, t.Annotations}} {
			ad, err1 := digestOf(f.a)
			bd, err2 := digestOf(f.b)
			if err := errors.Join(err1, err2); err != nil {
				return d, err
			}
			if ad != bd {
				c.Fields = append(c.Fields, f.name)
			}
		}
		if slices.Contains(c.Fields, "description") {
			c.DescriptionDiff = TextDiff(old.Description, t.Description)
		}
		d.Changed = append(d.Changed, c)
	}
	for n := range locked {
		if !seen[n] {
			d.Removed = append(d.Removed, n)
		}
	}
	sort.Strings(d.Added)
	sort.Strings(d.Removed)
	sort.Slice(d.Changed, func(i, j int) bool { return d.Changed[i].Tool < d.Changed[j].Tool })
	return d, nil
}

// TextDiff shows what changed between two descriptions: the words they do not
// share at the start and the end, with a few words of context. The text is
// server data: it is passed through Clean.
func TextDiff(old, cur string) string {
	a, b := strings.Fields(old), strings.Fields(cur)
	p := 0
	for p < len(a) && p < len(b) && a[p] == b[p] {
		p++
	}
	s := 0
	for s < len(a)-p && s < len(b)-p && a[len(a)-1-s] == b[len(b)-1-s] {
		s++
	}
	if p == len(a) && p == len(b) {
		return "(whitespace only)"
	}
	const ctx = 6
	lo, hi := max(0, p-ctx), min(len(a), len(a)-s+ctx)
	hiB := min(len(b), len(b)-s+ctx)
	ell := func(from, to, n int, w []string) string {
		out := strings.Join(w[from:to], " ")
		if from > 0 {
			out = "... " + out
		}
		if to < n {
			out += " ..."
		}
		return out
	}
	return "- " + Clean(ell(lo, hi, len(a), a)) + "\n+ " + Clean(ell(lo, hiB, len(b), b))
}

// toMap is v's JSON form as generic data.
func toMap(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m any
	err = json.Unmarshal(b, &m)
	return m, err
}
