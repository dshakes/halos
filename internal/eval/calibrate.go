package eval

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/dshakes/halos/internal/stats"
)

// CalibrationMethod names the estimator behind JudgeCalibration.
const CalibrationMethod = "Rogan-Gladen correction with the Agresti-Coull-adjusted Wald interval of arXiv 2511.21140 (eq. 7-12)"

// HumanLabel is one line of a labels JSONL file: a human's verdict on one
// judged trial. A trial is keyed the way a scorecard keys it: task, variant
// and repeat. Rubric is required: the rubric ref (id@version) the human judged
// against, which must be the one the calibration is for. A label without it
// cannot be told apart from one made under an older rubric version.
type HumanLabel struct {
	Task    string `json:"task"`
	Variant string `json:"variant"`
	Repeat  int    `json:"repeat"`
	Pass    *bool  `json:"pass"`
	Rubric  string `json:"rubric"`
}

// LoadLabels reads human labels from a JSONL file. Unknown fields, a missing
// pass or rubric (id@version), and a trial labelled twice are errors.
func LoadLabels(path string) ([]HumanLabel, error) {
	f, err := os.Open(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("labels: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only
	return ReadLabels(f)
}

// ReadLabels is LoadLabels over a reader.
func ReadLabels(r io.Reader) ([]HumanLabel, error) {
	var out []HumanLabel
	seen := map[trialKey]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for line := 1; sc.Scan(); line++ {
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var l HumanLabel
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&l); err != nil {
			return nil, fmt.Errorf("labels line %d: %w", line, err)
		}
		if l.Task == "" || l.Variant == "" || l.Pass == nil {
			return nil, fmt.Errorf("labels line %d: task, variant and pass are required", line)
		}
		if id, ver, ok := strings.Cut(l.Rubric, "@"); !ok || id == "" || ver == "" {
			return nil, fmt.Errorf("labels line %d: rubric (id@version) is required: a calibration is valid only for the rubric version the labels were made under, and a label without one could have been made under an older version", line)
		}
		k := trialKey{l.Task, l.Variant, l.Repeat}
		if seen[k] {
			return nil, fmt.Errorf("labels line %d: trial %s is labelled twice", line, k)
		}
		seen[k] = true
		out = append(out, l)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("labels: %w", err)
	}
	return out, nil
}

type trialKey struct {
	task, variant string
	repeat        int
}

func (k trialKey) String() string { return fmt.Sprintf("%s/%s#%d", k.variant, k.task, k.repeat) }

// JudgeCalibration is the bias-corrected judged pass rate of one variant. The
// raw judged rate stays in Raw (and in the scorecard's pass1 and judgeScore,
// which are never rewritten). It is valid only for Rubric.
type JudgeCalibration struct {
	Rubric string `json:"rubric"` // id@version the error rates were measured on
	stats.Calibration
	Method   string   `json:"method"`
	Warnings []string `json:"warnings,omitempty"`
}

// judgeVerdict is trial t's judge outcome under rubric ref: ok is false when
// the trial has none (programmatic graders only, a grader error, another
// rubric).
func judgeVerdict(t Trial, ref string) (pass, ok bool) {
	for _, g := range t.Grades {
		if g.Rubric == ref && g.Error == "" && g.Score != nil {
			return g.Pass, true
		}
	}
	return false, false
}

func rubricID(ref string) string { id, _, _ := strings.Cut(ref, "@"); return id }

// Calibrate estimates the judge's sensitivity and specificity on rubric from
// the human labels and fills VariantScore.JudgeCalibration for every variant
// with judged trials. rubric may be empty when the scorecard used exactly one.
// It refuses when a label names a trial that is not in the scorecard or has
// no judge verdict under rubric (trials graded only by programmatic graders
// are not judge verdicts), when a label was made under another rubric, when a
// measured trial was judged under another version of the same rubric, and
// whenever stats.JudgeCalibration refuses (se + sp <= 1, too few labels of
// either kind). Error rates are pooled over all labelled variants and applied
// to each variant; a warning says so for a variant with no labels of its own.
func (sc *Scorecard) Calibrate(labels []HumanLabel, rubric string) error {
	refs := rubricRefs(sc.Trials)
	if rubric == "" {
		switch len(refs) {
		case 0:
			return errors.New("calibrate: the scorecard has no judge verdicts")
		case 1:
			rubric = refs[0]
		default:
			return fmt.Errorf("calibrate: the scorecard used several rubrics (%s); choose one with --rubric", strings.Join(refs, ", "))
		}
	}
	if !strings.Contains(rubric, "@") {
		return fmt.Errorf("calibrate: rubric %q must be id@version", rubric)
	}
	byKey := make(map[trialKey]Trial, len(sc.Trials))
	for _, t := range sc.Trials {
		byKey[trialKey{t.Task, t.Variant, t.Repeat}] = t
		if t.Unavailable != "" {
			continue
		}
		for _, g := range t.Grades {
			if g.Rubric != "" && g.Rubric != rubric && rubricID(g.Rubric) == rubricID(rubric) {
				return fmt.Errorf("calibrate: %s/%s#%d was judged under %s; a calibration measured on %s does not apply to another rubric version", t.Variant, t.Task, t.Repeat, g.Rubric, rubric)
			}
		}
	}

	var m1, tp, m0, tn int
	labelled := map[string]bool{}
	var problems []string
	for _, l := range labels {
		k := trialKey{l.Task, l.Variant, l.Repeat}
		t, ok := byKey[k]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("%s is not in the scorecard", k))
			continue
		case l.Rubric != rubric:
			problems = append(problems, fmt.Sprintf("%s was labelled under rubric %s, not %s", k, l.Rubric, rubric))
			continue
		}
		judged, ok := judgeVerdict(t, rubric)
		if !ok {
			problems = append(problems, fmt.Sprintf("%s has no judge verdict under %s (graded only by programmatic graders, a grader error, or another rubric)", k, rubric))
			continue
		}
		labelled[l.Variant] = true
		if *l.Pass {
			m1++
			if judged {
				tp++
			}
		} else {
			m0++
			if !judged {
				tn++
			}
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		total, more := len(problems), ""
		if total > 5 {
			more, problems = fmt.Sprintf(" (and %d more)", total-5), problems[:5]
		}
		return fmt.Errorf("calibrate: %d labels cannot be used: %s%s", total, strings.Join(problems, "; "), more)
	}

	// Per-variant judged counts, then one stats call each.
	type count struct{ n, passes, repeated int }
	counts := map[string]*count{}
	perTask := map[string]map[string]int{}
	for _, t := range sc.Trials {
		if t.Unavailable != "" {
			continue
		}
		pass, ok := judgeVerdict(t, rubric)
		if !ok {
			continue
		}
		c := counts[t.Variant]
		if c == nil {
			c, perTask[t.Variant] = &count{}, map[string]int{}
			counts[t.Variant] = c
		}
		c.n++
		perTask[t.Variant][t.Task]++
		if perTask[t.Variant][t.Task] == 2 {
			c.repeated++
		}
		if pass {
			c.passes++
		}
	}
	if len(counts) == 0 {
		return fmt.Errorf("calibrate: no trial has a judge verdict under %s", rubric)
	}
	out := map[string]*JudgeCalibration{}
	for name, c := range counts {
		cal, err := stats.JudgeCalibration(c.passes, c.n, tp, m1, tn, m0, bootstrapAlpha)
		if err != nil {
			return fmt.Errorf("calibrate %s: %w", name, err)
		}
		jc := &JudgeCalibration{Rubric: rubric, Calibration: cal, Method: CalibrationMethod}
		if !labelled[name] {
			jc.Warnings = append(jc.Warnings, "no human labels from this variant: the judge's error rates are pooled from the other variants and assumed equal")
		}
		if c.repeated > 0 {
			jc.Warnings = append(jc.Warnings, "tasks have repeated trials, which are correlated; the interval treats judged trials as independent and is narrower than it should be")
		}
		out[name] = jc
	}
	for i := range sc.Variants {
		sc.Variants[i].JudgeCalibration = out[sc.Variants[i].Name]
	}
	return nil
}
