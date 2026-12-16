package rollout

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dshakes/halos/internal/eval"
	"github.com/dshakes/halos/internal/policy"
	"github.com/dshakes/halos/internal/stats"
)

// niCard is a scorecard of n tasks, one trial each, where cand fails the tasks
// lost(i) says it does and base always passes. Costs: base 0.10, cand 0.10*costX.
func niCard(t *testing.T, n int, lost func(i int) bool, costX float64) *eval.Scorecard {
	t.Helper()
	s := &eval.Suite{Name: "s", Tasks: []string{"t"}, Repeats: 1, Gate: eval.Thresholds{MaxRegressedTasks: 1000}, // the pass rate is the gate's business, not the regressed-task count
		Variants: []eval.Variant{{Name: "ctl", Harness: "claude"}, {Name: "new", Harness: "claude"}}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	var trials []eval.Trial
	for i := range n {
		task := fmt.Sprintf("t%03d", i)
		trials = append(trials,
			eval.Trial{Task: task, Variant: "ctl", Pass: true, CostUSD: 0.10},
			eval.Trial{Task: task, Variant: "new", Pass: !lost(i), CostUSD: 0.10 * costX})
	}
	sc, err := eval.BuildScorecard(s, trials, 3)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func niGate(margin float64) *policy.ScorecardGate {
	return &policy.ScorecardGate{File: "sc.json", Variant: "new", NonInferiorityMargin: &margin}
}

func TestScorecardGateNonInferiority(t *testing.T) {
	never := func(int) bool { return false }
	tests := []struct {
		name   string
		card   *eval.Scorecard
		gate   *policy.ScorecardGate
		status string
		in     []string // substrings of Value+Detail
	}{
		{"identical passes", niCard(t, 100, never, 1), niGate(0.05), GatePass, []string{"non-inferiority non-inferior", "paired percentile bootstrap", "100 tasks"}},
		// 30 of 100 lost: interval about -0.39..-0.21, entirely below -0.05.
		{"clearly worse is inferior and fails", niCard(t, 100, func(i int) bool { return i < 30 }, 1), niGate(0.05), GateFail, []string{"non-inferiority inferior", "100 tasks"}},
		// 4 of 100 lost: delta -0.04, interval about -0.08..0 straddles -0.05: not a pass.
		{"straddling the margin is inconclusive and pending", niCard(t, 100, func(i int) bool { return i < 4 }, 1), niGate(0.05), GatePending, []string{"non-inferiority inconclusive", "not enough evidence to pass"}},
		// Only 20 tasks: inconclusive whatever the interval says, with a warning.
		{"few tasks is pending with a warning", niCard(t, 20, never, 1), niGate(0.05), GatePending, []string{"inconclusive", "only 20 paired tasks"}},
		{"explicit alpha is used", niCard(t, 100, never, 1), func() *policy.ScorecardGate {
			g, a := niGate(0.05), 0.1
			g.NonInferiorityAlpha = &a
			return g
		}(), GatePass, []string{"80% interval"}},
		// minPass1 still applies next to a non-inferiority margin.
		{"pass@1 floor still fails", niCard(t, 100, never, 1), func() *policy.ScorecardGate {
			g := niGate(0.05)
			g.MinPass1 = 1.1
			return g
		}(), GateFail, nil},
		{"no trials in the scorecard is pending", &eval.Scorecard{Control: "ctl", Variants: []eval.VariantScore{{Name: "new", Pass1: 0.9}},
			Comparisons: []eval.Comparison{{Variant: "new", Control: "ctl", Verdict: eval.VerdictNoDiff}}}, niGate(0.05), GatePending, []string{"not computable"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := scorecardGate(tt.gate, Evidence{Scorecard: tt.card})
			if g.Status != tt.status {
				t.Fatalf("status %s, want %s: %+v", g.Status, tt.status, g)
			}
			for _, s := range tt.in {
				if !strings.Contains(g.Value+" | "+g.Detail, s) {
					t.Errorf("%q not in value %q detail %q", s, g.Value, g.Detail)
				}
			}
			if !strings.Contains(g.Threshold, "non-inferior within") {
				t.Errorf("threshold %q does not show the margin", g.Threshold)
			}
			if again := scorecardGate(tt.gate, Evidence{Scorecard: tt.card}); again != g {
				t.Error("gate is not deterministic")
			}
		})
	}
}

// Without a margin the old point-estimate rule applies unchanged, whatever the trials say.
func TestScorecardGateWithoutMarginUnchanged(t *testing.T) {
	card := niCard(t, 100, func(i int) bool { return i < 4 }, 1) // delta -0.04
	g := scorecardGate(&policy.ScorecardGate{File: "sc.json", Variant: "new", MaxRegression: 0.02}, Evidence{Scorecard: card})
	if g.Status != GateFail || strings.Contains(g.Value, "non-inferiority") {
		t.Fatalf("maxRegression 0.02 vs delta -0.04: %+v", g)
	}
	g = scorecardGate(&policy.ScorecardGate{File: "sc.json", Variant: "new", MaxRegression: 0.05}, Evidence{Scorecard: niCard(t, 100, func(int) bool { return false }, 1)})
	if g.Status != GatePass || strings.Contains(g.Value, "non-inferiority") {
		t.Fatalf("maxRegression 0.05 vs identical arms: %+v", g)
	}
}

func TestScorecardGateCostOfPass(t *testing.T) {
	gate := func(limit float64) *policy.ScorecardGate {
		return &policy.ScorecardGate{File: "sc.json", Variant: "new", MaxCostOfPassRatio: limit}
	}
	never := func(int) bool { return false }
	// Costs 1.5x per task with the same passes: every task has ratio 1.5, interval [1.5, 1.5].
	tests := []struct {
		name   string
		card   *eval.Scorecard
		limit  float64
		status string
		in     string
	}{
		{"confidently over fails", niCard(t, 60, never, 1.5), 1.2, GateFail, "confidently over the limit"},
		{"inside passes", niCard(t, 200, never, 1.1), 1.2, GatePass, "cost-of-pass 1.10x control"},
		// Interval [1.10, 1.10] is inside the limit, but 60 tasks is below the minimum
		// at which the upper bound is trusted (its false-pass rate is above nominal there).
		{"inside but too few tasks stays pending", niCard(t, 60, never, 1.1), 1.2, GatePending, "too optimistic below 200"},
		{"no ratio in an old scorecard is pending", plainCard(), 1.2, GatePending, "no cost-of-pass ratio"},
		{"a ratio that cannot be estimated is pending", func() *eval.Scorecard {
			c := plainCard()
			c.Comparisons[0].CostOfPassRatioNote = "undefined: an arm has no passing attempts on the compared tasks"
			return c
		}(), 1.2, GatePending, "no passing attempts"},
		{"interval straddling the limit is pending", func() *eval.Scorecard {
			c := plainCard()
			c.Comparisons[0].CostOfPassRatio = &eval.CostOfPassRatio{Ratio: 1.15, CILo: 1.0, CIHi: 1.4, Level: 0.95, Tasks: 80, Estimated: true}
			return c
		}(), 1.2, GatePending, "straddles the limit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := scorecardGate(gate(tt.limit), Evidence{Scorecard: tt.card})
			if g.Status != tt.status || !strings.Contains(g.Value+" | "+g.Detail, tt.in) {
				t.Fatalf("got %+v, want %s containing %q", g, tt.status, tt.in)
			}
			if !strings.Contains(g.Threshold, "cost-of-pass <= 1.20x") {
				t.Errorf("threshold %q", g.Threshold)
			}
		})
	}
	// An estimate stays labelled in the gate output.
	c := plainCard()
	c.Comparisons[0].CostOfPassRatio = &eval.CostOfPassRatio{Ratio: 1.15, CILo: 1.0, CIHi: 1.4, Level: 0.95, Tasks: 80, Estimated: true}
	if g := scorecardGate(gate(1.2), Evidence{Scorecard: c}); !strings.Contains(g.Value, "estimated cost") {
		t.Errorf("estimate not labelled: %q", g.Value)
	}
}

// plainCard is a scorecard with no trials and no cost-of-pass ratio, like one written by an older halo.
func plainCard() *eval.Scorecard { return card(0.9, 0, eval.VerdictNoDiff) }

// A non-inferiority gate is evaluated end to end: inferior rolls back,
// inconclusive holds, non-inferior lets a good step advance.
func TestEvaluateNonInferiority(t *testing.T) {
	good := func(c *eval.Scorecard) Evidence {
		return Evidence{Report: rep(500, stats.Pass, "gateway"), Scorecard: c}
	}
	withMargin := func(r *policy.Rollout) {
		m := 0.05
		sc := r.Steps[1].Gates.Scorecard
		sc.MaxRegression, sc.MinPass1, sc.NonInferiorityMargin = 0, 0, &m
	}
	tests := []struct {
		name string
		card *eval.Scorecard
		want Action
	}{
		{"non-inferior advances", niCard(t, 100, func(int) bool { return false }, 1), Advance},
		{"inferior rolls back", niCard(t, 100, func(i int) bool { return i < 30 }, 1), Rollback},
		{"inconclusive holds", niCard(t, 100, func(i int) bool { return i < 4 }, 1), Hold},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := testRollout()
			withMargin(r)
			d := Evaluate(r, at(1, t0), good(tt.card), t0.Add(3*time.Hour))
			if d.Action != tt.want {
				t.Fatalf("got %s (%v), want %s", d.Action, d.Reasons, tt.want)
			}
		})
	}
}
