package stats

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
)

// Non-inferiority outcomes of NonInferiority.
const (
	NonInferior    = "non_inferior"
	Inferior       = "inferior"
	NIInconclusive = "inconclusive"
)

// NIMethod names the interval behind a NIResult.
const NIMethod = "paired percentile bootstrap over tasks, (1-2*alpha) two-sided interval"

// NIMinTasks is the fewest paired tasks on which NonInferiority will call
// anything but inconclusive. Below it the percentile bootstrap is too
// anti-conservative: see TestNonInferiorityErrorRate, which measures the
// rate of wrongly declaring non-inferiority at the margin at several sizes
// (and arXiv 2609.35815, which cautions against bootstrap CIs under ~100 items).
const NIMinTasks = 50

// NIResult is a non-inferiority decision for treatment - control (a rate
// difference; positive is better).
type NIResult struct {
	Verdict string  `json:"verdict"` // non_inferior | inferior | inconclusive
	Delta   float64 `json:"delta"`
	CILo    float64 `json:"ciLo"` // lower bound of the (1-2*alpha) interval
	CIHi    float64 `json:"ciHi"`
	Margin  float64 `json:"margin"`
	Alpha   float64 `json:"alpha"` // one-sided level
	Tasks   int     `json:"tasks"`
	Method  string  `json:"method"`
	Warning string  `json:"warning,omitempty"`
}

// NonInferiority decides whether treatment is not worse than control by more
// than margin, at one-sided level alpha: non-inferior when the lower bound of
// the two-sided (1-2*alpha) interval for treatment-control is above -margin,
// inferior when its upper bound is below -margin, otherwise inconclusive.
// control and treatment are index-aligned per-task rates. With fewer than
// NIMinTasks tasks the result is inconclusive whatever the interval says.
func NonInferiority(control, treatment []float64, margin, alpha float64, iters int, seed uint64) (NIResult, error) {
	if !(margin > 0) {
		return NIResult{}, fmt.Errorf("stats: non-inferiority margin must be > 0, got %v", margin)
	}
	if !(alpha > 0 && alpha < 0.5) {
		return NIResult{}, fmt.Errorf("stats: non-inferiority alpha must be in (0, 0.5), got %v", alpha)
	}
	b, err := PairedBootstrap(control, treatment, iters, seed, 2*alpha)
	if err != nil {
		return NIResult{}, err
	}
	r := NIResult{Verdict: NIInconclusive, Delta: b.Mean, CILo: b.CILo, CIHi: b.CIHi, Margin: margin, Alpha: alpha, Tasks: b.N, Method: NIMethod}
	switch {
	case b.N < NIMinTasks:
		r.Warning = fmt.Sprintf("only %d paired tasks; the bootstrap interval is unreliable below %d, so the result is inconclusive", b.N, NIMinTasks)
	case b.CILo > -margin:
		r.Verdict = NonInferior
	case b.CIHi < -margin:
		r.Verdict = Inferior
	}
	return r, nil
}

// CostOfPassMinTasks is the fewest tasks on which a cost-of-pass interval may
// pass a gate. Measured on skewed costs with correlated attempts (see
// TestCostOfPassBoundaryErrorRate), the chance that the percentile interval's
// upper bound lies at or under the truth (a false pass when the true ratio
// equals the limit; nominal 0.025) for the paired ratio is 0.046-0.065 at 20
// tasks, 0.029-0.047 at 50, 0.026-0.036 at 100, 0.029-0.054 at 200, 0.025-0.044 at 400. A BCa
// interval was tried and was worse for the paired ratio, so it was not adopted.
// 200 follows the reviewer's suggestion and is where the single-arm interval
// is also nearest nominal; the level is stated in the warning and the docs.
const CostOfPassMinTasks = 200

// RatioBootstrap is a percentile bootstrap CI of sum(num)/sum(den) (e.g. total
// cost / passing attempts) resampling whole units: pass one entry per task,
// the sums over that task's attempts, because attempts of a task are
// correlated. Resamples whose denominator is 0 are dropped; when more than
// alpha of them are, the ratio is too unstable to report and an error is
// returned. Mean is the ratio on the full sample.
func RatioBootstrap(num, den []float64, iters int, seed uint64, alpha float64) (BootstrapResult, error) {
	n := len(num)
	if n == 0 || len(den) != n {
		return BootstrapResult{}, errors.New("stats: ratio bootstrap needs two non-empty index-aligned samples")
	}
	if iters < 1 {
		return BootstrapResult{}, errors.New("stats: bootstrap iters must be >= 1")
	}
	var sn, sd float64
	for i := range num {
		sn, sd = sn+num[i], sd+den[i]
	}
	if !(sd > 0) {
		return BootstrapResult{}, errors.New("stats: ratio denominator is 0")
	}
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // seeded PRNG for reproducible bootstrap CIs; not security sensitive
	rs := make([]float64, 0, iters)
	for range iters {
		var a, d float64
		for range n {
			j := rng.IntN(n)
			a, d = a+num[j], d+den[j]
		}
		if d > 0 {
			rs = append(rs, a/d)
		}
	}
	if float64(iters-len(rs)) > alpha*float64(iters) {
		return BootstrapResult{}, errors.New("stats: ratio denominator is 0 in too many resamples")
	}
	sort.Float64s(rs)
	q := func(p float64) float64 { return rs[int(p*float64(len(rs)-1))] }
	return BootstrapResult{Mean: sn / sd, CILo: q(alpha / 2), CIHi: q(1 - alpha/2), N: n}, nil
}

// PairedRatioOfRatiosBootstrap estimates [sum(numT)/sum(denT)] / [sum(numC)/sum(denC)]
// (e.g. the cost-of-pass of a variant relative to its baseline) with a paired
// percentile bootstrap over the index-aligned units (tasks). Resamples where
// either denominator or the control numerator is 0 are dropped; more than alpha
// of them is an error. Base is the control ratio.
func PairedRatioOfRatiosBootstrap(numC, denC, numT, denT []float64, iters int, seed uint64, alpha float64) (r BootstrapResult, base float64, err error) {
	n := len(numC)
	if n == 0 || len(denC) != n || len(numT) != n || len(denT) != n {
		return r, 0, errors.New("stats: ratio bootstrap needs four non-empty index-aligned samples")
	}
	if iters < 1 {
		return r, 0, errors.New("stats: bootstrap iters must be >= 1")
	}
	ratio := func(pick []int) (float64, float64, bool) {
		var nc, dc, nt, dt float64
		for i := range n {
			j := i
			if pick != nil {
				j = pick[i]
			}
			nc, dc, nt, dt = nc+numC[j], dc+denC[j], nt+numT[j], dt+denT[j]
		}
		if !(dc > 0 && dt > 0 && nc > 0) {
			return 0, 0, false
		}
		return nc / dc, nt / dt, true
	}
	c0, t0, ok := ratio(nil)
	if !ok {
		return r, 0, errors.New("stats: a ratio denominator or the control numerator is 0")
	}
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // seeded PRNG for reproducible bootstrap CIs; not security sensitive
	rs := make([]float64, 0, iters)
	pick := make([]int, n)
	for range iters {
		for i := range pick {
			pick[i] = rng.IntN(n)
		}
		if c, t, ok := ratio(pick); ok {
			rs = append(rs, t/c)
		}
	}
	if float64(iters-len(rs)) > alpha*float64(iters) {
		return r, 0, errors.New("stats: ratio denominator is 0 in too many resamples")
	}
	sort.Float64s(rs)
	q := func(p float64) float64 { return rs[int(p*float64(len(rs)-1))] }
	return BootstrapResult{Mean: t0 / c0, CILo: q(alpha / 2), CIHi: q(1 - alpha/2), N: n}, c0, nil
}

// CalMinLabels is the fewest human labels of each kind (judge-sensitivity
// items m1 and judge-specificity items m0) JudgeCalibration accepts. The paper
// (arXiv 2511.21140, section 4.2, Algorithm 1) uses a pilot of 10 per label
// type to estimate the judge's error rates and gives no lower threshold;
// below 10 the estimates of se and sp are not meaningful.
const CalMinLabels = 10

// Calibration is the Rogan-Gladen correction of a judged pass rate.
type Calibration struct {
	N         int     `json:"n"`         // judged trials the rate rests on
	M1        int     `json:"m1"`        // human-pass labels
	M0        int     `json:"m0"`        // human-fail labels
	Raw       float64 `json:"raw"`       // judged pass rate p
	Se        float64 `json:"se"`        // P(judge pass | human pass)
	Sp        float64 `json:"sp"`        // P(judge fail | human fail)
	Corrected float64 `json:"corrected"` // theta, clipped to [0,1]
	CILo      float64 `json:"ciLo"`
	CIHi      float64 `json:"ciHi"`
	Level     float64 `json:"level"` // 1 - alpha, two-sided
}

// JudgeCalibration corrects a judge's pass rate for its own error rates, after
// Rogan and Gladen (1978) as reported in arXiv 2511.21140, "How to Correctly
// Report LLM-as-a-Judge Evaluations", section 4. passes of n judged trials
// passed; of m1 human-pass items the judge passed tp; of m0 human-fail items
// the judge failed tn.
//
//	theta = (p + sp - 1) / (se + sp - 1)                       (paper eq. 7)
//
// The interval is the paper's eq. 8-12, not the bare delta-method Wald
// interval of the task brief: the delta-method variance
//
//	Var = [p(1-p)/n + (1-theta)^2 sp(1-sp)/m0 + theta^2 se(1-se)/m1] / (se+sp-1)^2   (eq. 15)
//
// is evaluated at "add two successes and two failures" (Agresti-Coull)
// adjusted values p~ = (n p + z^2/2)/(n + z^2), q~ = (m q + 1)/(m + 2), with
// n~ = n + z^2 and m~ = m + 2, and the centre is shifted by d(theta~) (eq. 12),
// which the paper recommends for small calibration counts. Values are clipped
// to [0,1]. The point estimate is the unadjusted eq. 7.
//
// It refuses (error) when n < 1, when m1 or m0 < CalMinLabels, or when
// se + sp <= 1: the judge is then no better than chance and the correction
// undefined or sign-flipped.
func JudgeCalibration(passes, n, tp, m1, tn, m0 int, alpha float64) (Calibration, error) {
	if !(alpha > 0 && alpha < 1) {
		return Calibration{}, fmt.Errorf("stats: calibration alpha must be in (0, 1), got %v", alpha)
	}
	if n < 1 || passes < 0 || passes > n || tp < 0 || tp > m1 || tn < 0 || tn > m0 {
		return Calibration{}, errors.New("stats: calibration counts are inconsistent")
	}
	if m1 < CalMinLabels || m0 < CalMinLabels {
		return Calibration{}, fmt.Errorf("stats: need at least %d human labels of each kind to estimate the judge's error rates, got %d human-pass and %d human-fail", CalMinLabels, m1, m0)
	}
	p, se, sp := float64(passes)/float64(n), float64(tp)/float64(m1), float64(tn)/float64(m0)
	if se+sp <= 1 {
		return Calibration{}, fmt.Errorf("stats: judge sensitivity %.3f + specificity %.3f <= 1: no better than chance, cannot correct", se, sp)
	}
	theta := clip01((p + sp - 1) / (se + sp - 1))

	z := NormalQuantile(1 - alpha/2)
	nt, m0t, m1t := float64(n)+z*z, float64(m0+2), float64(m1+2)
	pt := (float64(passes) + z*z/2) / nt
	q0t, q1t := (float64(tn)+1)/m0t, (float64(tp)+1)/m1t
	den := q0t + q1t - 1
	if den <= 0 {
		// Unadjusted se+sp > 1 but the +1/+2 shrinkage pulled it to <= 1: the
		// evidence for a better-than-chance judge is too thin to interval.
		return Calibration{}, fmt.Errorf("stats: judge error rates are too uncertain at m1=%d, m0=%d to give an interval; label more items", m1, m0)
	}
	tht := (pt + q0t - 1) / den
	v0, v1 := q0t*(1-q0t)/m0t, q1t*(1-q1t)/m1t
	shift := 2 * z * z * (-(1-tht)*v0 + tht*v1)
	half := z * math.Sqrt(pt*(1-pt)/nt+(1-tht)*(1-tht)*v0+tht*tht*v1) / den
	return Calibration{
		N: n, M1: m1, M0: m0, Raw: p, Se: se, Sp: sp, Corrected: theta,
		CILo: clip01(tht + shift - half), CIHi: clip01(tht + shift + half), Level: 1 - alpha,
	}, nil
}

func clip01(x float64) float64 { return math.Max(0, math.Min(1, x)) }
