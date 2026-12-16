package stats

import (
	"math"
	"math/rand/v2"
	"strings"
	"testing"
)

func near(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

func TestNonInferiorityDecision(t *testing.T) {
	rep := func(n int, v float64) []float64 {
		x := make([]float64, n)
		for i := range x {
			x[i] = v
		}
		return x
	}
	half := func(n int) []float64 { // first half 0.2 below the baseline, second half equal
		x := rep(n, 1)
		for i := 0; i < n/2; i++ {
			x[i] = 0.8
		}
		return x
	}
	tests := []struct {
		name       string
		c, v       []float64
		margin     float64
		want       string
		warn       bool
		ciLo, ciHi float64
		errPart    string
	}{
		// 60 paired diffs all 0: every resample mean is 0, interval [0,0], 0 > -0.1.
		{"identical is non-inferior", rep(60, 1), rep(60, 1), 0.1, NonInferior, false, 0, 0, ""},
		// 60 diffs all -0.5: interval [-0.5,-0.5], upper -0.5 < -0.1.
		{"much worse is inferior", rep(60, 1), rep(60, 0.5), 0.1, Inferior, false, -0.5, -0.5, ""},
		// 30 diffs of -0.2 and 30 of 0: mean -0.1 = -margin, sd 0.1, se 0.1/sqrt(60) = 0.0129,
		// 95% interval about -0.1 +- 0.025: it straddles -0.1.
		{"on the margin is inconclusive", rep(60, 1), half(60), 0.1, NIInconclusive, false, -0.125, -0.075, ""},
		// 20 tasks, all equal: the interval would say non-inferior, but 20 < NIMinTasks.
		{"too few tasks is inconclusive", rep(20, 1), rep(20, 1), 0.1, NIInconclusive, true, 0, 0, ""},
		{"zero margin", rep(60, 1), rep(60, 1), 0, "", false, 0, 0, "margin"},
		{"negative margin", rep(60, 1), rep(60, 1), -0.1, "", false, 0, 0, "margin"},
		{"length mismatch", rep(60, 1), rep(59, 1), 0.1, "", false, 0, 0, "differ in length"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := NonInferiority(tt.c, tt.v, tt.margin, 0.025, 2000, 1)
			if tt.errPart != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errPart) {
					t.Fatalf("err = %v, want %q", err, tt.errPart)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.Verdict != tt.want || (r.Warning != "") != tt.warn {
				t.Errorf("verdict %q warning %q, want %q warn=%v (%+v)", r.Verdict, r.Warning, tt.want, tt.warn, r)
			}
			if !near(r.CILo, tt.ciLo, 0.01) || !near(r.CIHi, tt.ciHi, 0.01) {
				t.Errorf("CI [%.4f, %.4f], want about [%.3f, %.3f]", r.CILo, r.CIHi, tt.ciLo, tt.ciHi)
			}
			if r.Tasks != len(tt.c) || r.Method != NIMethod || r.Margin != tt.margin || r.Alpha != 0.025 {
				t.Errorf("provenance wrong: %+v", r)
			}
		})
	}
}

func TestNonInferiorityRejectsBadAlpha(t *testing.T) {
	x := []float64{1, 1}
	for _, a := range []float64{0, -0.1, 0.5, 0.7, math.NaN()} {
		if _, err := NonInferiority(x, x, 0.1, a, 100, 1); err == nil || !strings.Contains(err.Error(), "alpha") {
			t.Errorf("alpha %v: err = %v", a, err)
		}
	}
}

// TestNonInferiorityErrorRate: when the true difference equals -margin the
// chance of declaring non-inferiority must stay near alpha. Tasks are
// independent Bernoulli pairs: baseline pass rate pb, variant pb-margin, one
// trial per task, no pairing correlation (the high-variance case). Measured at
// 6000 runs per cell (seed 7): 0.024 to 0.030 at n=50..400 for pb=0.95, 0.020 to
// 0.027 for pb=0.5 and 0.8 down to n=20. At pb=0.95 the rate was 0.036 at n=30
// and 0.055 at n=20: the percentile bootstrap breaks down when the baseline is
// near 1 and tasks are few, which is why NIMinTasks is 50. The tolerance is
// alpha + 0.015, three binomial standard errors at 1000 runs.
func TestNonInferiorityErrorRate(t *testing.T) {
	const alpha, margin, iters = 0.025, 0.1, 300
	runs := 1000
	if testing.Short() {
		runs = 300
	}
	for _, pb := range []float64{0.8, 0.95} {
		for _, n := range []int{NIMinTasks, 100} {
			rng := rand.New(rand.NewPCG(7, uint64(n)))
			wrong := 0
			for r := range runs {
				c, v := make([]float64, n), make([]float64, n)
				for i := range c {
					if rng.Float64() < pb {
						c[i] = 1
					}
					if rng.Float64() < pb-margin {
						v[i] = 1
					}
				}
				res, err := NonInferiority(c, v, margin, alpha, iters, uint64(r+1))
				if err != nil {
					t.Fatal(err)
				}
				if res.Verdict == NonInferior {
					wrong++
				}
			}
			got := float64(wrong) / float64(runs)
			t.Logf("pb=%.2f n=%d: declared non-inferior at the margin in %.4f of %d runs (alpha %.3f)", pb, n, got, runs, alpha)
			if got > alpha+0.015 {
				t.Errorf("pb=%.2f n=%d: false non-inferiority rate %.4f > %.3f", pb, n, got, alpha+0.015)
			}
		}
	}
}

func TestRatioBootstrap(t *testing.T) {
	tests := []struct {
		name     string
		num, den []float64
		mean     float64
		lo, hi   float64
		errPart  string
	}{
		// Every unit has ratio 2 (12/6): every resample is 2.
		{"constant ratio", []float64{2, 4, 6}, []float64{1, 2, 3}, 2, 2, 2, ""},
		// Units (10,1) and (0,1): a resample of two draws is (10,10) -> 10, (10,0) or (0,10) -> 5,
		// (0,0) -> 0 with probability 1/4, 1/2, 1/4, so the 2.5% quantile is 0 and the 97.5% is 10.
		{"two units", []float64{10, 0}, []float64{1, 1}, 5, 0, 10, ""},
		{"no denominator", []float64{1, 2}, []float64{0, 0}, 0, 0, 0, "denominator is 0"},
		// One of five units has a denominator: 0.8^5 = 33% of resamples miss it, more than alpha.
		{"unstable denominator", []float64{1, 1, 1, 1, 1}, []float64{1, 0, 0, 0, 0}, 0, 0, 0, "too many resamples"},
		{"empty", nil, nil, 0, 0, 0, "non-empty"},
		{"length mismatch", []float64{1}, []float64{1, 2}, 0, 0, 0, "index-aligned"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := RatioBootstrap(tt.num, tt.den, 2000, 1, 0.05)
			if tt.errPart != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errPart) {
					t.Fatalf("err = %v, want %q", err, tt.errPart)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.Mean != tt.mean || r.CILo != tt.lo || r.CIHi != tt.hi || r.N != len(tt.num) {
				t.Errorf("got %+v, want mean %v CI [%v, %v]", r, tt.mean, tt.lo, tt.hi)
			}
		})
	}
}

func TestPairedRatioOfRatiosBootstrap(t *testing.T) {
	// Control 2/1 per unit (ratio 2), treatment 3/1 per unit (ratio 3): ratio 1.5, base 2.
	r, base, err := PairedRatioOfRatiosBootstrap([]float64{2, 2}, []float64{1, 1}, []float64{3, 3}, []float64{1, 1}, 500, 1, 0.05)
	if err != nil {
		t.Fatal(err)
	}
	if r.Mean != 1.5 || r.CILo != 1.5 || r.CIHi != 1.5 || base != 2 {
		t.Errorf("got %+v base %v, want ratio 1.5 [1.5,1.5] base 2", r, base)
	}
	for name, a := range map[string][4][]float64{
		"treatment never passes": {{2, 2}, {1, 1}, {3, 3}, {0, 0}},
		"control costs nothing":  {{0, 0}, {1, 1}, {3, 3}, {1, 1}},
		"misaligned":             {{2, 2}, {1, 1}, {3}, {1, 1}},
	} {
		if _, _, err := PairedRatioOfRatiosBootstrap(a[0], a[1], a[2], a[3], 100, 1, 0.05); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// TestCostOfPassCoverage: a 95% RatioBootstrap interval on a skewed cost
// distribution. Per task: cost scale lognormal(0, 0.5); per attempt (3 per
// task) cost scale * lognormal(0, 1); the task's pass probability is
// Beta(3,2) (mean 0.6), independent of cost. The target is the population
// cost-of-pass E[cost]/E[pass] = exp(0.125+0.5)/0.6. Measured at 1500 to 2500
// runs (seed 7): coverage 0.88 at 10 tasks, 0.90 at 20, 0.92 at 30, 0.93 at 50
// to 200 and 0.947 at 400. A percentile bootstrap of a ratio of sums on data
// this skewed (log-sd of a task's cost near 1.1) runs a few points under
// nominal until n is large. So the property asserted is coverage >= 0.90 at 50
// and 100 tasks (nominal less 5 points; the worst measured cell is 0.93 and
// Monte Carlo noise at 600 runs is 0.01), and callers warn below
// CostOfPassMinTasks tasks.
func TestCostOfPassCoverage(t *testing.T) {
	truth := math.Exp(0.125+0.5) / 0.6
	runs := 600
	if testing.Short() {
		runs = 200
	}
	for _, n := range []int{50, 100} {
		rng := rand.New(rand.NewPCG(7, uint64(n)))
		cover := 0
		for r := range runs {
			num, den := make([]float64, n), make([]float64, n)
			for i := range n {
				scale := math.Exp(0.5 * rng.NormFloat64())
				u := []float64{rng.Float64(), rng.Float64(), rng.Float64(), rng.Float64()}
				for a := range u { // the 3rd smallest of 4 uniforms is Beta(3,2)
					for b := a + 1; b < len(u); b++ {
						if u[b] < u[a] {
							u[a], u[b] = u[b], u[a]
						}
					}
				}
				for range 3 {
					num[i] += scale * math.Exp(rng.NormFloat64())
					if rng.Float64() < u[2] {
						den[i]++
					}
				}
			}
			b, err := RatioBootstrap(num, den, 300, uint64(r+1), 0.05)
			if err != nil {
				t.Fatal(err)
			}
			if b.CILo <= truth && truth <= b.CIHi {
				cover++
			}
		}
		got := float64(cover) / float64(runs)
		t.Logf("n=%d tasks: coverage %.3f of %d runs (nominal 0.95)", n, got, runs)
		if got < 0.90 {
			t.Errorf("n=%d: coverage %.3f < 0.90", n, got)
		}
	}
}

func TestJudgeCalibration(t *testing.T) {
	// p = 120/200 = 0.6; se = 36/40 = 0.9; sp = 32/40 = 0.8.
	// theta = (0.6 + 0.8 - 1) / (0.9 + 0.8 - 1) = 0.4 / 0.7 = 0.571429.
	// Interval, alpha 0.05, z = 1.959964 (paper eq. 8-12):
	//   n~ = 200 + 3.841459 = 203.841459; p~ = (120 + 1.920730) / 203.841459 = 0.598115
	//   q0~ = (32+1)/42 = 0.785714; q1~ = (36+1)/42 = 0.880952; q0~ + q1~ - 1 = 0.666667
	//   theta~ = (0.598115 + 0.785714 - 1) / 0.666667 = 0.575744
	//   v0 = q0~(1-q0~)/42 = 0.0040087; v1 = q1~(1-q1~)/42 = 0.0024970
	//   p~(1-p~)/n~ = 0.0011792; (1-theta~)^2 v0 = 0.00072153; theta~^2 v1 = 0.00082771
	//   half = z sqrt(0.0027284) / 0.666667 = 1.959964 * 0.052234 / 0.666667 = 0.153561
	//   shift = 2 z^2 (-(1-theta~) v0 + theta~ v1) = 7.682918 * (-0.0017007 + 0.0014376) = -0.002021
	//   interval = 0.575744 - 0.002021 -+ 0.153561 = [0.42016, 0.72728]
	c, err := JudgeCalibration(120, 200, 36, 40, 32, 40, 0.05)
	if err != nil {
		t.Fatal(err)
	}
	if !near(c.Raw, 0.6, 1e-12) || !near(c.Se, 0.9, 1e-12) || !near(c.Sp, 0.8, 1e-12) || !near(c.Corrected, 0.571429, 1e-6) {
		t.Errorf("point estimates wrong: %+v", c)
	}
	if !near(c.CILo, 0.42016, 2e-4) || !near(c.CIHi, 0.72728, 2e-4) || c.N != 200 || c.M1 != 40 || c.M0 != 40 || !near(c.Level, 0.95, 1e-12) {
		t.Errorf("interval wrong: %+v", c)
	}

	// p = 0.1 is below 1-sp = 0.2: (0.1+0.8-1)/0.7 < 0 clips to 0.
	if c, err = JudgeCalibration(10, 100, 18, 20, 16, 20, 0.05); err != nil || c.Corrected != 0 || c.CILo != 0 {
		t.Errorf("want clipped 0, got %+v err %v", c, err)
	}
	// p = 1: (1+0.8-1)/0.7 > 1 clips to 1.
	if c, err = JudgeCalibration(100, 100, 18, 20, 16, 20, 0.05); err != nil || c.Corrected != 1 || c.CIHi != 1 {
		t.Errorf("want clipped 1, got %+v err %v", c, err)
	}

	refusals := []struct {
		name                      string
		passes, n, tp, m1, tn, m0 int
		alpha                     float64
		want                      string
	}{
		// se = 10/20, sp = 10/20: se + sp = 1.
		{"chance", 5, 10, 10, 20, 10, 20, 0.05, "no better than chance"},
		// se = 8/20 = 0.4, sp = 0.5: below chance.
		{"worse than chance", 5, 10, 8, 20, 10, 20, 0.05, "no better than chance"},
		{"too few human-pass", 5, 10, 8, 9, 10, 20, 0.05, "at least 10"},
		{"too few human-fail", 5, 10, 8, 20, 9, 9, 0.05, "at least 10"},
		{"no trials", 0, 0, 8, 10, 8, 10, 0.05, "inconsistent"},
		{"passes over n", 11, 10, 8, 10, 8, 10, 0.05, "inconsistent"},
		{"bad alpha", 5, 10, 8, 10, 8, 10, 0, "alpha"},
	}
	for _, r := range refusals {
		t.Run(r.name, func(t *testing.T) {
			if _, err := JudgeCalibration(r.passes, r.n, r.tp, r.m1, r.tn, r.m0, r.alpha); err == nil || !strings.Contains(err.Error(), r.want) {
				t.Errorf("err = %v, want %q", err, r.want)
			}
		})
	}
}

// TestJudgeCalibrationCoverage: the corrected interval covers the true pass
// rate at about the nominal level at realistic sizes. n = 200 judged trials,
// m1 = m0 = 40 labels, se = 0.9, sp = 0.8, 95% interval, seed 11. Measured at
// 20000 runs: coverage 0.955 to 0.965 across theta in {0.1, 0.3, 0.6, 0.9}; at
// m = 10 it is 0.98 to 0.998 (the paper's Agresti-Coull adjustment errs
// conservative) and at m = 100 0.953 to 0.954. The tolerance is [0.93, 0.985]:
// the lower edge is 2.5 points under nominal (about 7 binomial standard errors
// at 4000 runs, so passing is not luck) and the upper edge guards against an
// interval that has quietly become too wide to be useful.
func TestJudgeCalibrationCoverage(t *testing.T) {
	// m = 40: coverage near nominal at every true rate, including the edges
	// (0.1 and 0.9), where an adjusted Wald interval is hardest. Measured at 20000
	// runs: 0.957 / 0.955 / 0.956 / 0.965 at theta 0.1 / 0.3 / 0.6 / 0.9.
	for _, theta := range []float64{0.1, 0.3, 0.6, 0.9} {
		got := calCoverage(t, theta, 40)
		t.Logf("theta=%.1f n=200 m1=m0=40: coverage %.4f (nominal 0.95)", theta, got)
		if got < 0.93 || got > 0.985 {
			t.Errorf("theta=%.1f m=40: coverage %.4f outside [0.93, 0.985]", theta, got)
		}
	}
}

// TestJudgeCalibrationCoverageFewLabels: at the minimum m = 10 labels per class the
// paper's Agresti-Coull adjustment is conservative, not exact: an independent
// 20000-run measurement gave 0.977-0.985 at theta 0.1-0.6 and 0.997-0.998 at 0.9,
// intervals that are too wide rather than too narrow. So this asserts only
// that coverage is not below nominal minus simulation error (0.93; 4000 runs
// give a standard error of 0.0034), with no upper bound.
func TestJudgeCalibrationCoverageFewLabels(t *testing.T) {
	for _, theta := range []float64{0.1, 0.3, 0.6, 0.9} {
		got := calCoverage(t, theta, CalMinLabels)
		t.Logf("theta=%.1f n=200 m1=m0=%d: coverage %.4f (nominal 0.95; conservative is allowed)", theta, CalMinLabels, got)
		if got < 0.93 {
			t.Errorf("theta=%.1f m=%d: coverage %.4f < 0.93", theta, CalMinLabels, got)
		}
	}
}

// calCoverage is the share of runs whose 95% calibrated interval covers theta:
// n = 200 judged trials, m labels per class, se = 0.9, sp = 0.8, seed 11 (4000 runs).
func calCoverage(t *testing.T, theta float64, m int) float64 {
	t.Helper()
	const n, se, sp = 200, 0.9, 0.8
	runs := 4000
	if testing.Short() {
		runs = 1000
	}
	draw := func(rng *rand.Rand, k int, p float64) int {
		x := 0
		for range k {
			if rng.Float64() < p {
				x++
			}
		}
		return x
	}
	rng := rand.New(rand.NewPCG(11, 12))
	cover, refused := 0, 0
	for range runs {
		x := draw(rng, n, theta*se+(1-theta)*(1-sp))
		c, err := JudgeCalibration(x, n, draw(rng, m, se), m, draw(rng, m, sp), m, 0.05)
		if err != nil { // the code refuses a draw whose labels show no better than chance: the operator sees an error, not an interval
			refused++
			continue
		}
		if c.CILo <= theta && theta <= c.CIHi {
			cover++
		}
	}
	if refused > runs/100 {
		t.Fatalf("theta=%.1f m=%d: %d of %d runs refused (expected about 1 in 10000 at m=10)", theta, m, refused, runs)
	}
	return float64(cover) / float64(runs-refused)
}

// costTask draws one task's shared effects: a cost scale lognormal(0, sd) and a
// pass probability Beta(3,2) (the 3rd smallest of 4 uniforms).
func costTask(rng *rand.Rand, sd float64) (scale, p float64) {
	scale = math.Exp(sd * rng.NormFloat64())
	u := []float64{rng.Float64(), rng.Float64(), rng.Float64(), rng.Float64()}
	for a := range u {
		for b := a + 1; b < len(u); b++ {
			if u[b] < u[a] {
				u[a], u[b] = u[b], u[a]
			}
		}
	}
	return scale, u[2]
}

// costAttempts is 3 attempts of one task: cost mult*scale*lognormal(0,1), pass with probability p.
func costAttempts(rng *rand.Rand, scale, p, mult float64) (cost, passes float64) {
	for range 3 {
		cost += mult * scale * math.Exp(rng.NormFloat64())
		if rng.Float64() < p {
			passes++
		}
	}
	return cost, passes
}

// TestCostOfPassBoundaryErrorRate states the direction the maxCostOfPassRatio
// gate depends on. The gate passes when the paired ratio interval's upper bound
// is at or under the limit, so with the true ratio equal to the limit (1.2) its
// false-pass rate is P(upper bound <= 1.2), nominal 0.025 for a 95% interval.
// Tasks are the same in both arms (shared cost scale and pass probability,
// independent attempts: correlated attempts within a task). The variant costs
// 1.2x per attempt; in "heterogeneous" the multiplier also varies by task
// (1.2 * lognormal with mean 1), the hardest case measured.
//
// Measured, percentile interval, 2000 runs, 400 resamples, seed 7 (rng PCG(7, n)),
// false-pass rate (cells: shared sd 0.5 / shared sd 1.0 / heterogeneous sd 0.5 /
// heterogeneous sd 1.0):
//
//	n=20   0.049 / 0.046 / 0.062 / 0.065
//	n=50   0.029 / 0.032 / 0.037 / 0.047
//	n=100  0.026 / 0.032 / 0.036 / 0.035
//	n=200  0.029 / 0.032 / 0.045 / 0.054
//	n=400  0.025 / 0.029 / 0.035 / 0.044
//
// A BCa interval (jackknife over tasks, Efron 1987) measured on the same seeds
// was no better for this ratio: 0.055/0.067/0.080/0.087 at n=20, 0.035/0.046/
// 0.043/0.058 at 50, 0.035/0.044/0.042/0.053 at 100, 0.033/0.045/0.051/0.064 at
// 200 and two-sided coverage 0.88-0.94 versus 0.90-0.95 for the percentile, so
// it was not adopted. The single-arm interval is worse (upper bound at or under
// the truth: 0.061 / 0.107 at 50 tasks, 0.036 / 0.062 at 200, sd 0.5 / 1.0; BCa
// 0.052 / 0.090 and 0.035 / 0.048), which is why its warning stands until 200.
//
// The gate's stated level is therefore not nominal: it is at most about 0.055 at
// 200 tasks. This test asserts that figure (<= 0.065 = the worst measured cell
// plus two standard errors at 1000 runs) at 200 tasks, and asserts that the
// error at 20 tasks really is above nominal (> 0.04), the reason for the
// minimum task count. It runs 1000 runs, not 2000, to stay within seconds.
func TestCostOfPassBoundaryErrorRate(t *testing.T) {
	const limit = 1.2
	runs := 1000
	if testing.Short() {
		runs = 300
	}
	cells := []struct {
		name   string
		sd     float64
		hetero bool
	}{{"shared sd 0.5", 0.5, false}, {"heterogeneous sd 1.0", 1.0, true}}
	for _, n := range []int{20, CostOfPassMinTasks} {
		for _, c := range cells {
			rng := rand.New(rand.NewPCG(7, uint64(n)))
			pass := 0
			for r := range runs {
				nc, dc, nt, dt := make([]float64, n), make([]float64, n), make([]float64, n), make([]float64, n)
				for i := range n {
					scale, p := costTask(rng, c.sd)
					nc[i], dc[i] = costAttempts(rng, scale, p, 1)
					mult := limit
					if c.hetero {
						mult *= math.Exp(0.5*rng.NormFloat64() - 0.125)
					}
					nt[i], dt[i] = costAttempts(rng, scale, p, mult)
				}
				q, _, err := PairedRatioOfRatiosBootstrap(nc, dc, nt, dt, 300, uint64(r+1), 0.05)
				if err != nil {
					t.Fatal(err)
				}
				if q.CIHi <= limit {
					pass++
				}
			}
			got := float64(pass) / float64(runs)
			t.Logf("n=%d %s: false-pass rate %.3f of %d runs (nominal 0.025)", n, c.name, got, runs)
			switch {
			case n == CostOfPassMinTasks && got > 0.065:
				t.Errorf("n=%d %s: false-pass rate %.3f > 0.065", n, c.name, got)
			case n == 20 && c.hetero && !testing.Short() && got <= 0.04:
				t.Errorf("n=20 %s: false-pass rate %.3f is not above nominal; revisit CostOfPassMinTasks", c.name, got)
			}
		}
	}
}
