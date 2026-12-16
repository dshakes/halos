package eval

import (
	"errors"
	"fmt"
	"sort"

	"github.com/dshakes/halos/internal/stats"
)

// CostOfPassMethod names the interval behind CostOfPassCI and CostOfPassRatio.
const CostOfPassMethod = "percentile bootstrap over tasks of total cost / passing attempts (task = resampling unit)"

// CostOfPassCI is the interval of a variant's cost-of-pass (total cost over
// all attempts / passing attempts). Tasks are resampled whole because the
// attempts of one task are correlated.
type CostOfPassCI struct {
	CILo  float64 `json:"ciLo"`
	CIHi  float64 `json:"ciHi"`
	Level float64 `json:"level"`
	Tasks int     `json:"tasks"`
	// Estimated: some cost came from the suite's pricing table, so the
	// interval is an estimate too (it mirrors VariantScore.CostEstimated).
	Estimated bool   `json:"estimated,omitempty"`
	Method    string `json:"method"`
	Warning   string `json:"warning,omitempty"`
}

// CostOfPassRatio is variant cost-of-pass / control cost-of-pass over the
// tasks both ran, paired by task. 1.2 means a solved task costs 20% more.
// Flaky tasks stay in: unlike a pass-rate delta, a cost per solve is a total,
// and the failed attempts on a flaky task are part of what a solve costs.
type CostOfPassRatio struct {
	Ratio     float64 `json:"ratio"`
	CILo      float64 `json:"ciLo"`
	CIHi      float64 `json:"ciHi"`
	Level     float64 `json:"level"`
	Baseline  float64 `json:"baselineUSD"` // the control's cost-of-pass over the same tasks
	Tasks     int     `json:"tasks"`
	Estimated bool    `json:"estimated,omitempty"`
	Method    string  `json:"method"`
	Warning   string  `json:"warning,omitempty"`
}

func sortedTasks(m map[string]*armTask) []string {
	out := make([]string, 0, len(m))
	for t := range m {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func smallTasksWarning(n int) string {
	if n >= stats.CostOfPassMinTasks {
		return ""
	}
	return fmt.Sprintf("rests on %d tasks; below %d the percentile bootstrap upper bound is optimistic on skewed costs (measured chance of a bound at or under the truth: 3-6%% at 50-100 tasks, up to 13%% at 20, nominal 2.5%%), so a cost-of-pass gate stays pending", n, stats.CostOfPassMinTasks)
}

// isFlaky: the baseline outcome varies across its trials of the task.
func isFlaky(b *armTask) bool { return b.n >= 2 && b.passes > 0 && b.passes < b.n }

// costOfPassCI fills vs.CostOfPassCI, or vs.CostOfPassNote saying why the
// cost-of-pass is undefined (no passing attempts, or cost not reported) or
// its interval could not be estimated. tasks are the variant's measured trials.
func costOfPassCI(vs *VariantScore, tasks map[string]*armTask, seed uint64) {
	names := sortedTasks(tasks)
	num, den := make([]float64, len(names)), make([]float64, len(names))
	var solved float64
	for i, t := range names {
		num[i], den[i] = tasks[t].cost, float64(tasks[t].passes)
		solved += den[i]
	}
	switch {
	case vs.CostOfPass != nil:
	case solved == 0:
		vs.CostOfPassNote = "undefined: no passing attempts"
		return
	default:
		vs.CostOfPassNote = "undefined: the harness reported no cost"
		return
	}
	b, err := stats.RatioBootstrap(num, den, bootstrapIters, seed, bootstrapAlpha)
	if err != nil {
		vs.CostOfPassNote = "interval not estimable: " + err.Error()
		return
	}
	vs.CostOfPassCI = &CostOfPassCI{CILo: b.CILo, CIHi: b.CIHi, Level: 1 - bootstrapAlpha, Tasks: b.N, Estimated: vs.CostEstimated,
		Method: CostOfPassMethod, Warning: smallTasksWarning(b.N)}
}

// costOfPassRatio compares cost-of-pass of cand against base over their common
// tasks. The ratio is nil, with a note, when either arm has no
// passing attempts or no cost, or the interval is unstable.
func costOfPassRatio(base, cand map[string]*armTask, seed uint64, estimated bool) (*CostOfPassRatio, string) {
	var nc, dc, nt, dt []float64
	for _, t := range sortedTasks(base) {
		b, c := base[t], cand[t]
		if c == nil {
			continue
		}
		nc, dc = append(nc, b.cost), append(dc, float64(b.passes))
		nt, dt = append(nt, c.cost), append(dt, float64(c.passes))
	}
	sum := func(x []float64) (s float64) {
		for _, v := range x {
			s += v
		}
		return s
	}
	switch {
	case len(nc) == 0:
		return nil, "undefined: no common tasks"
	case sum(dc) == 0 || sum(dt) == 0:
		return nil, "undefined: an arm has no passing attempts on the compared tasks"
	case sum(nc) == 0 || sum(nt) == 0:
		return nil, "undefined: the harness reported no cost"
	}
	r, base0, err := stats.PairedRatioOfRatiosBootstrap(nc, dc, nt, dt, bootstrapIters, seed, bootstrapAlpha)
	if err != nil {
		return nil, "interval not estimable: " + err.Error()
	}
	return &CostOfPassRatio{Ratio: r.Mean, CILo: r.CILo, CIHi: r.CIHi, Level: 1 - bootstrapAlpha, Baseline: base0, Tasks: r.N,
		Estimated: estimated, Method: CostOfPassMethod + ", paired", Warning: smallTasksWarning(r.N)}, ""
}

// taskPassRates groups measured trials' pass outcomes by task for one variant.
func taskPassRates(trials []Trial, variant string) map[string][]float64 {
	out := map[string][]float64{}
	for _, t := range trials {
		if t.Variant == variant && t.Unavailable == "" {
			out[t.Task] = append(out[t.Task], b2f(t.Pass))
		}
	}
	return out
}

// NonInferiority decides whether variant's pass rate is not worse than the
// scorecard control's by more than margin at one-sided level alpha, with the
// paired-by-task bootstrap over the tasks both ran (see stats.NonInferiority).
// The scorecard's own seed makes a rerun of the gate give the same answer.
func (sc *Scorecard) NonInferiority(variant string, margin, alpha float64) (stats.NIResult, error) {
	if variant == sc.Control {
		return stats.NIResult{}, errors.New("variant is the scorecard's control")
	}
	_, c, v := pairedRates(taskPassRates(sc.Trials, sc.Control), taskPassRates(sc.Trials, variant))
	if len(c) == 0 {
		return stats.NIResult{}, fmt.Errorf("no tasks measured for both %q and control %q", variant, sc.Control)
	}
	return stats.NonInferiority(c, v, margin, alpha, bootstrapIters, sc.Seed)
}
