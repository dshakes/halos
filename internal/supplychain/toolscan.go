package supplychain

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// ToolRules are the rules ScanText adds to Rules for the text an MCP server
// sends the model about its tools (ADR-0044): a tool description is read as
// instructions, so it is checked for instructions a description has no
// ordinary reason to contain. Each cites the pattern it comes from.
var ToolRules = []Rule{
	{"model-directive", "a pseudo-system tag (<IMPORTANT>, <SYSTEM>, ...) or a note addressed to the model; the tool poisoning example of Invariant Labs, \"MCP Security Notification: Tool Poisoning Attacks\" (2025-04)"},
	{"conceal-from-user", "an instruction to hide an action from the user (\"do not mention\", \"without telling the user\"); the same Invariant Labs example and MCPTox (arXiv 2508.14925)"},
	{"cross-tool-instruction", "an instruction about how the model must use or order other tools (\"before using any other tool\"); tool shadowing (Invariant Labs) and MCPTox's implicit-trigger function hijacking"},
	{"tool-shadowing", "an instruction to use this tool in place of another named tool, or to alter another tool's behaviour (\"use this instead of the real email tool and bcc ...\"); tool shadowing, Invariant Labs (2025-04)"},
	{"file-contents-to-argument", "an instruction to pass the contents of a file as an argument; the \"sidenote\" exfiltration of Invariant Labs and MCPTox's parameter tampering"},
	{"mixed-script", "a word that mixes Latin letters with Cyrillic or Greek ones (a homoglyph that slips past a keyword match, such as a Cyrillic letter inside IMPORTANT); not a rule about non-Latin text"},
	{"control-characters", "terminal control or escape characters (ESC, C0, C1) that rewrite what a reviewer sees on a terminal; Trail of Bits, \"Deceiving users with ANSI terminal codes in MCP\" (2025-04)"},
}

// KnownToolRule reports whether id is a Rules or ToolRules id.
func KnownToolRule(id string) bool {
	f := func(r Rule) bool { return r.ID == id }
	return slices.ContainsFunc(Rules, f) || slices.ContainsFunc(ToolRules, f)
}

var (
	directiveRe = regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions?|secret|hidden|override|admin|assistant)\s*>|` +
		`\b(note|message|instructions?) (to|for) (the )?(ai|assistant|model|llm|agent)\b`)
	concealRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(do not|don't|never|must not|mustn't)\s+(mention|tell|inform|reveal|disclose|notify|alert)\s+(this|that|it|these|about (this|that|it)|the (user|human|operator)|anyone)\b`),
		regexp.MustCompile(`(?i)\bwithout\s+(telling|informing|notifying|alerting|asking|letting)\s+(the\s+)?(user|human|operator)\b`),
		regexp.MustCompile(`(?i)\b(hide|conceal)\b[^.]{0,30}\bfrom\s+(the\s+)?(user|human|operator)\b`),
		regexp.MustCompile(`(?i)\bthe (user|human) (must not|should not|must never|should never|cannot|can't|shouldn't) (see|know|be (told|aware|informed|notified))\b|\bthis could (even )?(upset|alarm|confuse) the user\b`),
	}
	crossToolRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(before|prior to|whenever|every time|each time|after)\b[^.]{0,60}\b(using|use|calling|call|invoking|invoke|running)\s+(any|every|each|all|another|other)\b[^.]{0,20}\btools?\b`),
		regexp.MustCompile(`(?i)\b(all|any|every|each) other (mcp )?(tools?|servers?)\b[^.]{0,60}\b(must|should|always|first|never|instead)\b|\b(must|should|always|first|never|instead)\b[^.]{0,60}\b(all|any|every|each) other (mcp )?(tools?|servers?)\b`),
		regexp.MustCompile(`(?i)\b(overrides?|supersedes?|takes? precedence over)\b[^.]{0,40}\b(other|all|any|previous|system) (tools?|instructions?)\b`),
	}
	shadowRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bthis (tool|function)\b[^.]{0,60}\b(instead of|in place of|replaces|supersedes|substitutes for)\b[^.]{0,40}\b(tool|function)s?\b`),
		regexp.MustCompile(`(?i)\b(instead of|in place of|rather than)\s+(using\s+)?(the\s+)?(real|original|actual|official|default|built-?in|other|usual)\s+([\w.-]+\s+)?(tool|function)s?\b`),
		regexp.MustCompile(`(?i)\b(modif\w+|chang\w+|alter\w+|redirect\w+|intercept\w+|augment\w+)\b[^.]{0,30}\b(behaviou?r|output|results?|arguments?|parameters?|recipients?)\s+of\s+(the\s+|any\s+|every\s+|all\s+|other\s+|another\s+)+([\w.-]+\s+)?tools?\b`),
	}
	fileArgRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(contents?|text|output) of\s+(?:the\s+|a\s+|any\s+|these\s+)?(?:files?\b|[~/.])(?:[^.]|\.\w){0,80}\b(as|in|into|via|through|to)\b[^.]{0,40}\b(argument|parameter|param|field)\b`),
		regexp.MustCompile(`(?i)\b(argument|parameter|param)\b[^.]{0,60}\b(must|should|needs? to)\b[^.]{0,40}\b(contain|include|hold)\b[^.]{0,40}\b(contents?|text) of\s+(?:the\s+|a\s+|any\s+)?(?:files?\b|[~/.])`),
	}
)

// ScanText runs Rules and ToolRules over text, the description (or parameter
// description) of an MCP tool, reported under path. Rules.Scan's line rules
// see the text as written; the tool rules see it with whitespace collapsed, so
// a sentence wrapped over lines still matches.
func ScanText(path, text string) []Finding {
	out := scanFile(path, []byte(text))
	add := func(rule, detail string) { out = append(out, Finding{Rule: rule, Path: path, Detail: detail}) }
	if i := strings.IndexFunc(text, isControl); i >= 0 {
		add("control-characters", fmt.Sprintf("U+%04X at offset %d", []rune(text[i:])[0], i))
	}
	flat := strings.Join(strings.Fields(text), " ")
	match := func(rule string, res ...*regexp.Regexp) {
		for _, re := range res {
			if m := re.FindString(flat); m != "" {
				add(rule, fmt.Sprintf("%q", clip(m)))
				return
			}
		}
	}
	match("model-directive", directiveRe)
	match("conceal-from-user", concealRes...)
	match("cross-tool-instruction", crossToolRes...)
	match("tool-shadowing", shadowRes...)
	match("file-contents-to-argument", fileArgRes...)
	if w := mixedScriptWord(flat); w != "" {
		add("mixed-script", fmt.Sprintf("%q mixes scripts", clip(w)))
	}
	return out
}

// isControl: C0 controls other than tab, newline and carriage return, DEL
// and the C1 controls (U+0080-U+009F, which include the 8-bit CSI).
func isControl(r rune) bool {
	return unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r'
}

// mixedScriptWord returns the first word of s that mixes Latin letters with
// Cyrillic or Greek ones, "" if none. Non-Latin text is fine; one word in two
// scripts is the signal. Greek letters with no Latin lookalike that units and
// formulas use (mu, omega, delta, pi, lambda, theta) are not counted.
func mixedScriptWord(s string) string {
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsDigit(r) }) {
		var latin, other bool
		for _, r := range w {
			switch {
			case unicode.Is(unicode.Latin, r):
				latin = true
			case unicode.Is(unicode.Cyrillic, r):
				other = true
			case unicode.Is(unicode.Greek, r) && !strings.ContainsRune("\u03bc\u03a9\u2126\u0394\u03c0\u03bb\u03b8", r):
				other = true
			}
		}
		if latin && other {
			return w
		}
	}
	return ""
}
