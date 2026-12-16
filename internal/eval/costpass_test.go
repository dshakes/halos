package eval

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
)

func costSuite(t *testing.T) *Suite { return gateSuite(t, Thresholds{}) }

func TestCostOfPassScorecard(t *testing.T) {
	yes, no := true, false
	est := func(ts []Trial) []Trial {
		for i := range ts {
			ts[i].CostEstimated = true
		}
		return ts
	}
	build := func(base, cand []Trial) *Scorecard {
		t.Helper()
		sc, err := BuildScorecard(costSuite(t), append(base, cand...), 1)
		if err != nil {
			t.Fatal(err)
		}
		return sc
	}
	var base []Trial // a: 0.10 x 3, 2 pass; b: 0.20 x 3, 1 pass. total 0.9 / 3 passes = 0.30
	base = append(base, arm("base", "a", 0.10, 1, yes, yes, no)...)
	base = append(base, arm("base", "b", 0.20, 1, no, no, yes)...)

	t.Run("hand computed with an interval and a small-sample warning", func(t *testing.T) {
		var cand []Trial // same passes, twice the cost: cost-of-pass 0.60, ratio exactly 2
		cand = append(cand, arm("cand", "a", 0.20, 1, yes, yes, no)...)
		cand = append(cand, arm("cand", "b", 0.40, 1, no, no, yes)...)
		sc := build(base, cand)
		v := sc.Variants[0]
		if v.CostOfPass == nil || math.Abs(*v.CostOfPass-0.30) > 1e-12 {
			t.Fatalf("cost-of-pass = %v, want 0.30", v.CostOfPass)
		}
		ci := v.CostOfPassCI
		if ci == nil || ci.Tasks != 2 || ci.CILo > 0.30 || ci.CIHi < 0.30 || ci.Estimated || !strings.Contains(ci.Warning, "2 tasks") {
			t.Fatalf("CI = %+v", ci)
		}
		// Task a ratio 0.30/2 = 0.15, task b 0.60/1 = 0.60: resamples give 0.15, 0.30 (a+b: 0.9/3) or 0.60.
		if math.Abs(ci.CILo-0.15) > 1e-12 || math.Abs(ci.CIHi-0.60) > 1e-12 {
			t.Errorf("CI [%v, %v], want [0.15, 0.60]", ci.CILo, ci.CIHi)
		}
		r := sc.Comparisons[0].CostOfPassRatio
		if r == nil || math.Abs(r.Ratio-2) > 1e-12 || math.Abs(r.CILo-2) > 1e-12 || math.Abs(r.CIHi-2) > 1e-12 || math.Abs(r.Baseline-0.30) > 1e-12 || r.Tasks != 2 {
			t.Fatalf("ratio = %+v, want 2 [2,2] over base 0.30 on 2 tasks", r)
		}
	})

	t.Run("estimated cost stays labelled", func(t *testing.T) {
		sc := build(est(append([]Trial(nil), base...)), est(append(arm("cand", "a", 0.2, 1, yes, yes, no), arm("cand", "b", 0.4, 1, no, no, yes)...)))
		if !sc.Variants[0].CostEstimated || !sc.Variants[0].CostOfPassCI.Estimated || !sc.Comparisons[0].CostOfPassRatio.Estimated {
			t.Fatalf("estimated flag lost: %+v / %+v", sc.Variants[0].CostOfPassCI, sc.Comparisons[0].CostOfPassRatio)
		}
		if !strings.Contains(sc.Markdown(), "~$0.3000 (~$0.1500-~$0.6000)") || !strings.Contains(sc.Markdown(), "(estimated cost)") {
			t.Fatalf("report does not mark the estimate:\n%s", sc.Markdown())
		}
	})

	t.Run("zero passes is undefined, never 0 or infinity", func(t *testing.T) {
		cand := append(arm("cand", "a", 0.1, 1, no, no, no), arm("cand", "b", 0.1, 1, no, no, no)...)
		sc := build(base, cand)
		v := sc.Variants[1]
		if v.CostOfPass != nil || v.CostOfPassCI != nil || v.CostOfPassNote != "undefined: no passing attempts" {
			t.Fatalf("variant = %+v", v)
		}
		c := sc.Comparisons[0]
		if c.CostOfPassRatio != nil || !strings.Contains(c.CostOfPassRatioNote, "no passing attempts") {
			t.Fatalf("comparison = %+v", c)
		}
		b, err := sc.JSON()
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Variants []map[string]any `json:"variants"`
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if _, ok := got.Variants[1]["costOfPassUSD"]; ok {
			t.Error("costOfPassUSD must be absent, not 0 or null-valued infinity")
		}
		if got.Variants[1]["costOfPassNote"] == nil {
			t.Error("the reason must be in the JSON")
		}
	})

	t.Run("no reported cost is undefined with its own reason", func(t *testing.T) {
		cand := append(arm("cand", "a", 0, 1, yes, yes, no), arm("cand", "b", 0, 1, no, no, yes)...)
		sc := build(base, cand)
		if v := sc.Variants[1]; v.CostOfPass != nil || v.CostOfPassNote != "undefined: the harness reported no cost" {
			t.Fatalf("variant = %+v", v)
		}
	})

	t.Run("deterministic for a seed", func(t *testing.T) {
		a, _ := build(base, append(arm("cand", "a", 0.2, 1, yes, yes, no), arm("cand", "b", 0.4, 1, no, no, yes)...)).JSON()
		b, _ := build(base, append(arm("cand", "a", 0.2, 1, yes, yes, no), arm("cand", "b", 0.4, 1, no, no, yes)...)).JSON()
		if string(a) != string(b) {
			t.Fatal("scorecard JSON differs between identical builds")
		}
	})
}

// tasksTrials gives each of n tasks one trial per variant; pass(variant, i) decides it.
func tasksTrials(n int, pass func(variant string, i int) bool) []Trial {
	var out []Trial
	for i := range n {
		for _, v := range []string{"base", "cand"} {
			out = append(out, Trial{Task: fmt.Sprintf("t%03d", i), Variant: v, Pass: pass(v, i), CostUSD: 0.1})
		}
	}
	return out
}

func TestScorecardNonInferiority(t *testing.T) {
	tests := []struct {
		name   string
		tasks  int
		pass   func(string, int) bool
		margin float64
		want   string
	}{
		{"identical arms", 100, func(string, int) bool { return true }, 0.05, "non_inferior"},
		// 100 tasks, 30 lost on cand: delta -0.30, interval about -0.39..-0.21, all below -0.05.
		{"clearly worse", 100, func(v string, i int) bool { return v == "base" || i >= 30 }, 0.05, "inferior"},
		// 100 tasks, 4 lost: delta -0.04, sd 0.196, se 0.0196, interval about -0.08..0: straddles -0.05.
		{"on the margin", 100, func(v string, i int) bool { return v == "base" || i >= 4 }, 0.05, "inconclusive"},
		{"too few tasks", 20, func(string, int) bool { return true }, 0.05, "inconclusive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sc, err := BuildScorecard(costSuite(t), tasksTrials(tt.tasks, tt.pass), 7)
			if err != nil {
				t.Fatal(err)
			}
			r, err := sc.NonInferiority("cand", tt.margin, 0.025)
			if err != nil {
				t.Fatal(err)
			}
			if r.Verdict != tt.want || r.Tasks != tt.tasks || !strings.Contains(r.Method, "paired") {
				t.Fatalf("got %+v, want %s on %d tasks", r, tt.want, tt.tasks)
			}
			again, _ := sc.NonInferiority("cand", tt.margin, 0.025)
			if again != r {
				t.Fatal("not deterministic for a fixed scorecard seed")
			}
		})
	}
	sc, _ := BuildScorecard(costSuite(t), tasksTrials(60, func(string, int) bool { return true }), 7)
	if _, err := sc.NonInferiority("base", 0.05, 0.025); err == nil {
		t.Error("the control cannot be compared with itself")
	}
	if _, err := sc.NonInferiority("ghost", 0.05, 0.025); err == nil || !strings.Contains(err.Error(), "no tasks") {
		t.Errorf("unknown variant: %v", err)
	}
	if _, err := sc.NonInferiority("cand", 0, 0.025); err == nil {
		t.Error("margin 0 must be rejected")
	}
}

// An old scorecard, written before cost-of-pass intervals, non-inferiority and
// calibration, still loads, round-trips without the new keys, and reads as before.
func TestOldScorecardStillLoads(t *testing.T) {
	const old = `{"suite":"s","control":"base","variants":[
	  {"name":"base","trials":3,"pass1":0.6,"pass1CILo":0.3,"pass1CIHi":0.9,"costPerTaskUSD":0.1,"wallP50Ms":1,"wallP95Ms":1,"tokens":1,"toolErrors":0,"errors":0,
	   "passAtK":0,"passHatK":0,"toolCalls":0,"gradeErrors":0,"turnsPerTask":0,"turnsP50":0,"turnsP95":0,"tokensPerTask":0,"costPerTurnUSD":0,"tokensPerTurn":0,"costOfPassUSD":0.15,
	   "inputTokens":0,"outputTokens":0,"cachedTokens":0,"cacheHitRate":0},
	  {"name":"cand","trials":3,"pass1":0.6,"pass1CILo":0.3,"pass1CIHi":0.9,"costPerTaskUSD":0.1,"wallP50Ms":1,"wallP95Ms":1,"tokens":1,"toolErrors":0,"errors":0,
	   "passAtK":0,"passHatK":0,"toolCalls":0,"gradeErrors":0,"turnsPerTask":0,"turnsP50":0,"turnsP95":0,"tokensPerTask":0,"costPerTurnUSD":0,"tokensPerTurn":0,
	   "inputTokens":0,"outputTokens":0,"cachedTokens":0,"cacheHitRate":0}],
	 "comparisons":[{"variant":"cand","control":"base","tasks":3,"delta":0,"ciLo":-0.1,"ciHi":0.1,"verdict":"no_significant_difference"}],
	 "trials":[{"task":"a","variant":"base","repeat":0,"pass":true,"costUSD":0.1,"turns":0,"wallMs":1,"tokens":1,"toolErrors":0,"toolCalls":0}],"seed":1}`
	var sc Scorecard
	if err := json.Unmarshal([]byte(old), &sc); err != nil {
		t.Fatal(err)
	}
	v := sc.Variants[0]
	if v.CostOfPass == nil || *v.CostOfPass != 0.15 || v.CostOfPassCI != nil || v.JudgeCalibration != nil || sc.Comparisons[0].CostOfPassRatio != nil {
		t.Fatalf("old fields misread: %+v", v)
	}
	b, err := sc.JSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"costOfPassCI", "costOfPassNote", "judgeCalibration", "costOfPassRatio"} {
		if strings.Contains(string(b), k) {
			t.Errorf("re-encoded old scorecard gained %q", k)
		}
	}
	if md := sc.Markdown(); strings.Contains(md, "Judge calibration") || strings.Contains(md, "Cost-of-pass vs control") {
		t.Errorf("old scorecard renders new sections:\n%s", md)
	}
}
