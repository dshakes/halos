package eval

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

const calRubric = "quality@1"

func judged(variant string, i int, judgePass bool, rubric string) Trial {
	s := 0.0
	if judgePass {
		s = 1
	}
	return Trial{Task: fmt.Sprintf("t%02d", i), Variant: variant, Pass: judgePass, CostUSD: 0.1,
		Grades: []Grade{{Grader: "judge:" + rubric, Pass: judgePass, Score: &s, Rubric: rubric}}}
}

// calScorecard has 50 tasks, one trial each, for "base" and "cand". The judge
// passes base on t00-t17 (18 of the 20 human-pass tasks), t20-t23 (4 of the 20
// human-fail tasks) and t40-t49: 32 of 50, raw 0.64. It passes cand on all 50.
func calScorecard(t *testing.T) *Scorecard {
	t.Helper()
	var trials []Trial
	for i := range 50 {
		basePass := i <= 17 || (i >= 20 && i <= 23) || i >= 40
		trials = append(trials, judged("base", i, basePass, calRubric), judged("cand", i, true, calRubric))
	}
	sc, err := BuildScorecard(gateSuite(t, Thresholds{}), trials, 1)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// calLabels: base t00-t19 human-pass (judge passed 18: se = 0.9), t20-t39
// human-fail (judge failed 16: sp = 0.8).
func calLabels() []HumanLabel {
	var ls []HumanLabel
	for i := range 40 {
		p := i < 20
		ls = append(ls, HumanLabel{Task: fmt.Sprintf("t%02d", i), Variant: "base", Pass: &p, Rubric: calRubric})
	}
	return ls
}

func TestCalibrate(t *testing.T) {
	sc := calScorecard(t)
	pass1 := sc.Variants[0].Pass1
	if err := sc.Calibrate(calLabels(), ""); err != nil {
		t.Fatal(err)
	}
	// theta = (0.64 + 0.8 - 1) / (0.9 + 0.8 - 1) = 0.44 / 0.7 = 0.628571.
	c := sc.Variants[0].JudgeCalibration
	if c == nil || c.Rubric != calRubric || c.N != 50 || c.M1 != 20 || c.M0 != 20 ||
		math.Abs(c.Raw-0.64) > 1e-12 || math.Abs(c.Se-0.9) > 1e-12 || math.Abs(c.Sp-0.8) > 1e-12 || math.Abs(c.Corrected-0.628571) > 1e-6 ||
		!(c.CILo < c.Corrected && c.Corrected < c.CIHi) || len(c.Warnings) != 0 {
		t.Fatalf("base calibration = %+v", c)
	}
	if sc.Variants[0].Pass1 != pass1 || sc.Variants[0].Pass1 != 0.64 {
		t.Errorf("raw pass1 was overwritten: %v", sc.Variants[0].Pass1)
	}
	// cand: raw 1.0, (1+0.8-1)/0.7 = 1.14 clips to 1; no labels of its own, so a warning.
	d := sc.Variants[1].JudgeCalibration
	if d == nil || d.Raw != 1 || d.Corrected != 1 || len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "pooled") {
		t.Fatalf("cand calibration = %+v", d)
	}
	md := sc.Markdown()
	for _, want := range []string{"## Judge calibration", "quality@1", "64.0%", "62.9%", "| 0.90 | 0.80 | 20 | 20 |"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
}

func TestCalibrateRefusals(t *testing.T) {
	yes := true
	lab := func(task, variant string, pass bool) HumanLabel {
		return HumanLabel{Task: task, Variant: variant, Pass: &pass, Rubric: calRubric}
	}
	with := func(extra ...HumanLabel) []HumanLabel { return append(calLabels(), extra...) }
	programmatic := func(sc *Scorecard) { // a trial graded only by a command grader: no judge verdict
		sc.Trials = append(sc.Trials, Trial{Task: "prog", Variant: "base", Pass: true, Grades: []Grade{{Grader: "command", Pass: true}}})
	}
	tests := []struct {
		name   string
		mut    func(*Scorecard)
		labels []HumanLabel
		rubric string
		want   string
	}{
		{"label for a trial not in the scorecard", nil, with(lab("t99", "base", true)), "", "base/t99#0 is not in the scorecard"},
		{"label for a repeat not in the scorecard", nil, with(HumanLabel{Task: "t00", Variant: "base", Repeat: 3, Pass: &yes, Rubric: calRubric}), "", "base/t00#3 is not in the scorecard"},
		{"label for a programmatic-only trial", programmatic, with(lab("prog", "base", true)), "", "has no judge verdict"},
		{"label made under another rubric", nil, with(HumanLabel{Task: "t40", Variant: "base", Pass: &yes, Rubric: "quality@2"}), "", "labelled under rubric quality@2"},
		{"trials judged under another version", func(sc *Scorecard) {
			sc.Trials = append(sc.Trials, judged("cand", 60, true, "quality@2"))
		}, calLabels(), "quality@1", "judged under quality@2"},
		{"several rubrics need a choice", func(sc *Scorecard) {
			sc.Trials = append(sc.Trials, judged("cand", 60, true, "other@1"))
		}, calLabels(), "", "choose one with --rubric"},
		{"rubric without a version", nil, calLabels(), "quality", "id@version"},
		{"too few human-pass labels", nil, func() []HumanLabel {
			var ls []HumanLabel
			for i := range 25 {
				p := i >= 5 // 5 human-pass, 20 human-fail
				ls = append(ls, lab(fmt.Sprintf("t%02d", i), "base", p))
			}
			return ls
		}(), "", "at least 10"},
		{"judge no better than chance", nil, func() []HumanLabel {
			// base t40-t49 are judged pass: calling them human-fail and t24-t39 (judged fail) human-pass
			// gives se = 0 and sp = 0.
			var ls []HumanLabel
			for i := 24; i < 40; i++ {
				ls = append(ls, lab(fmt.Sprintf("t%02d", i), "base", true))
			}
			for i := 40; i < 50; i++ {
				ls = append(ls, lab(fmt.Sprintf("t%02d", i), "base", false))
			}
			return ls
		}(), "", "no better than chance"},
		{"no labels", nil, nil, "", "at least 10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sc := calScorecard(t)
			if tt.mut != nil {
				tt.mut(sc)
			}
			err := sc.Calibrate(tt.labels, tt.rubric)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			for _, v := range sc.Variants {
				if v.JudgeCalibration != nil {
					t.Fatalf("a refused calibration still set %+v", v.JudgeCalibration)
				}
			}
		})
	}
}

func TestReadLabels(t *testing.T) {
	good := `{"task":"a","variant":"v","repeat":1,"pass":true,"rubric":"q@1"}` + "\n\n" + `{"task":"b","variant":"v","pass":false,"rubric":"q@1"}` + "\n"
	ls, err := ReadLabels(strings.NewReader(good))
	if err != nil || len(ls) != 2 || ls[0].Repeat != 1 || *ls[1].Pass || ls[1].Rubric != "q@1" {
		t.Fatalf("got %+v, %v", ls, err)
	}
	for name, in := range map[string]string{
		"missing pass":      `{"task":"a","variant":"v","rubric":"q@1"}`,
		"missing task":      `{"variant":"v","pass":true,"rubric":"q@1"}`,
		"unknown field":     `{"task":"a","variant":"v","pass":true,"rubric":"q@1","verdict":"ok"}`,
		"duplicate":         `{"task":"a","variant":"v","pass":true,"rubric":"q@1"}` + "\n" + `{"task":"a","variant":"v","pass":false,"rubric":"q@1"}`,
		"missing rubric":    `{"task":"a","variant":"v","pass":true}`,
		"rubric no version": `{"task":"a","variant":"v","pass":true,"rubric":"q"}`,
		"rubric no id":      `{"task":"a","variant":"v","pass":true,"rubric":"@1"}`,
		"not json":          `task a passes`,
	} {
		if _, err := ReadLabels(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), "line") {
			t.Errorf("%s: err = %v, want a line-numbered error", name, err)
		}
	}
}
