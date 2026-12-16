// Package rollout drives a policy.Rollout through its steps.
//
// Evaluate is a pure, deterministic state machine: given the rollout, its
// persisted State, the Evidence gathered for the live step and the time, it
// decides advance | hold | rollback | pause | complete. It never acts. The
// controller acts on decisions asymmetrically, like internal/promote:
// rollback and pause happen automatically; advance and complete only ever
// open a PR (Plan) that a human merges. Nothing here merges.
package rollout

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/dshakes/halos/internal/eval"
	"github.com/dshakes/halos/internal/policy"
	"github.com/dshakes/halos/internal/promote"
	"github.com/dshakes/halos/internal/stats"
)

// Action is what should happen to a rollout now.
type Action string

const (
	Advance  Action = "advance"  // propose the next step (PR)
	Hold     Action = "hold"     // stay; gates pending
	Rollback Action = "rollback" // a gate breached and onFailure is rollback
	Pause    Action = "pause"    // a gate breached and onFailure is pause
	Complete Action = "complete" // last step passed: propose GA (PR)
)

// Gate statuses.
const (
	GatePass    = "pass"
	GateFail    = "fail"
	GatePending = "pending"
)

// GateResult is one gate's outcome, with value vs threshold for humans.
type GateResult struct {
	Gate      string `json:"gate"` // bake | samples | guardrail:<metric> | scorecard | approval
	Status    string `json:"status"`
	Value     string `json:"value,omitempty"`
	Threshold string `json:"threshold,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Decision is Evaluate's output.
type Decision struct {
	Action  Action       `json:"action"`
	Step    int          `json:"step"` // live step index, -1 = not started
	Next    int          `json:"next"` // step an advance proposes, else -1
	Reasons []string     `json:"reasons"`
	Gates   []GateResult `json:"gates"`
	// AwaitingApproval: everything but the approval gate passed.
	AwaitingApproval bool `json:"awaitingApproval,omitempty"`
	// Source is the evidence source of a breach: promote.SourceGateway,
	// promote.SourceCLI or "scorecard". Only gateway evidence may auto-kill.
	Source string `json:"source,omitempty"`
	// Frozen is the change freeze holding an advance or completion (ADR-0030);
	// rollback and pause are never held.
	Frozen string `json:"frozen,omitempty"`
	// Quorum is the approval quorum the advance needs, when a governance rule
	// covers it.
	Quorum *policy.QuorumResult `json:"quorum,omitempty"`
}

// Evidence is what the live step's gates are judged on.
type Evidence struct {
	// Report is the backing experiment evaluated with the step's guardrails
	// and minSamples (see GateExperiment); nil = no metric evidence.
	Report *promote.Report `json:"report,omitempty"`
	// Scorecard is the step's eval scorecard; nil with ScorecardErr = unreadable.
	Scorecard    *eval.Scorecard `json:"-"`
	ScorecardErr string          `json:"scorecardError,omitempty"`
	// CacheReadRatio is the treatment arm's mean per-unit halo.cache_read_ratio
	// over the step; nil = no data (or the step has no minCacheReadRatio gate).
	CacheReadRatio *float64 `json:"cacheReadRatio,omitempty"`
	// CacheReadRatioSource is that ratio's own evidence source. It is CLI
	// telemetry, so it must never borrow the primary metric's source.
	CacheReadRatioSource string `json:"cacheReadRatioSource,omitempty"`
	// Approved: a human is advancing this step by hand (`halo rollout advance`).
	// It does not satisfy an approval quorum (Quorum).
	Approved bool `json:"approved,omitempty"`
	// Freeze is the change freeze covering the advance; nil = not frozen.
	Freeze *policy.FreezeStatus `json:"freeze,omitempty"`
	// Quorum is the approval quorum covering the advance (ADR-0030); nil = no
	// governance rule covers it. It replaces the approval gate.
	Quorum *policy.QuorumResult `json:"quorum,omitempty"`
}

// Evaluate decides what to do with r now. It is pure: same inputs, same output.
// r must be resolved with Effective so the backing experiment's guardrails
// count.
//
// Order: (1) policy status and controller halts hold; (2) not started ->
// advance to step 0; (3) a failed guardrail or scorecard -> the step's
// onFailure, at any time; (4) bake, samples, guardrails, scorecard and
// approval (or the approval quorum) must all pass, else hold; (5) a change
// freeze holds; (6) advance, or complete after the last.
func Evaluate(r *policy.Rollout, st State, ev Evidence, now time.Time) Decision {
	d := Decision{Step: st.Step, Next: -1, Reasons: []string{}, Gates: []GateResult{}, Quorum: ev.Quorum}
	if ev.Freeze != nil && ev.Freeze.Frozen {
		// Reported whatever the gates say: a human advance (CLI, MCP) is
		// refused on it even while other gates are pending.
		d.Frozen = ev.Freeze.String()
	}
	hold := func(format string, a ...any) Decision {
		d.Action = Hold
		d.Reasons = append(d.Reasons, fmt.Sprintf(format, a...))
		return d
	}
	// frozen holds a forward move; it never holds a rollback or pause.
	frozen := func() bool {
		if ev.Freeze == nil || !ev.Freeze.Frozen {
			return false
		}
		d.Frozen = ev.Freeze.String()
		hold("%s", d.Frozen)
		return true
	}
	if s := r.EffectiveStatus(); s != policy.RolloutActive {
		return hold("rollout is %s", s)
	}
	if st.Halted != "" {
		return hold("halted by %s at step %q; waiting for its PR to merge", st.Halted, st.StepName)
	}
	if st.Step < 0 || st.Step >= len(r.Steps) {
		if len(r.Steps) == 0 {
			return hold("rollout has no steps")
		}
		if q := ev.Quorum; q != nil && !q.Met {
			d.Gates = append(d.Gates, quorumGate(q))
			d.AwaitingApproval = true
			return hold("approval: %s", q.String())
		}
		if frozen() {
			return d
		}
		d.Action, d.Next = Advance, 0
		d.Reasons = append(d.Reasons, "not started: propose step "+r.Steps[0].Name)
		return d
	}
	s := r.Steps[st.Step]
	d.Gates = gates(s, st, ev, now)

	// (3) breaches act immediately, before bake or samples.
	for _, g := range d.Gates {
		if g.Status != GateFail {
			continue
		}
		d.Reasons = append(d.Reasons, fmt.Sprintf("%s failed: %s (threshold %s)", g.Gate, g.Value, g.Threshold))
		if d.Source == "" {
			d.Source = "scorecard"
			switch {
			case g.Gate == "cache_read_ratio":
				// Empty would read as "no source yet"; CLI is the safe label
				// (only gateway evidence may trip the kill switch).
				d.Source = cmp.Or(ev.CacheReadRatioSource, promote.SourceCLI)
			case g.Gate != "scorecard" && ev.Report != nil:
				d.Source = guardrailSource(ev.Report, g.Gate)
			}
		}
	}
	if len(d.Reasons) > 0 {
		d.Frozen = "" // a freeze never holds the way back
		d.Action = Rollback
		if s.FailureAction() == "pause" {
			d.Action = Pause
		}
		return d
	}

	// (4) everything must pass.
	pending := 0
	for _, g := range d.Gates {
		if g.Status == GatePending {
			pending++
			d.Reasons = append(d.Reasons, g.Gate+": "+g.Detail)
		}
	}
	if pending > 0 {
		last := d.Gates[len(d.Gates)-1]
		d.AwaitingApproval = pending == 1 && last.Gate == "approval" && last.Status == GatePending
		d.Action = Hold
		return d
	}
	if frozen() {
		return d
	}
	if st.Step == len(r.Steps)-1 {
		d.Action = Complete
		d.Reasons = append(d.Reasons, "all gates passed on the last step: propose completion")
		return d
	}
	d.Action, d.Next = Advance, st.Step+1
	d.Reasons = append(d.Reasons, "all gates passed: propose step "+r.Steps[d.Next].Name)
	return d
}

func guardrailSource(rep *promote.Report, gate string) string {
	for _, g := range rep.Guardrails {
		if "guardrail:"+g.Metric == gate {
			return g.Source
		}
	}
	return rep.Source
}

// gates evaluates the step's gates in a fixed order; approval is always last.
func gates(s policy.RolloutStep, st State, ev Evidence, now time.Time) []GateResult {
	var out []GateResult
	bake, _ := s.BakeDuration() // validated
	if bake > 0 {
		g := GateResult{Gate: "bake", Threshold: Days(bake)}
		switch {
		case st.EnteredAt.IsZero():
			g.Status, g.Value, g.Detail = GatePending, "unknown", "step entry time unknown (no controller state)"
		case now.Sub(st.EnteredAt) < bake:
			el := now.Sub(st.EnteredAt)
			g.Status, g.Value, g.Detail = GatePending, Days(el), fmt.Sprintf("baking, %s left", Days(bake-el))
		default:
			g.Status, g.Value = GatePass, Days(now.Sub(st.EnteredAt))
		}
		out = append(out, g)
	}
	rep := ev.Report
	if s.MinSamples > 0 {
		g := GateResult{Gate: "samples", Threshold: fmt.Sprintf(">= %d per arm", s.MinSamples)}
		switch {
		case rep == nil:
			g.Status, g.Value, g.Detail = GatePending, "unknown", "no metric evidence"
		case min(rep.NControl, rep.NTreatment) < s.MinSamples:
			g.Status, g.Value = GatePending, fmt.Sprintf("%d/%d", rep.NControl, rep.NTreatment)
			g.Detail = fmt.Sprintf("%s of %d per arm", g.Value, s.MinSamples)
		default:
			g.Status, g.Value = GatePass, fmt.Sprintf("%d/%d", rep.NControl, rep.NTreatment)
		}
		out = append(out, g)
	}
	for _, m := range s.Gates.Guardrails {
		g := GateResult{Gate: "guardrail:" + m.Metric, Threshold: fmt.Sprintf("regression <= %.1f%%", 100*m.MaxRegression), Status: GatePending, Value: "unknown", Detail: "no metric evidence"}
		if rep != nil {
			g.Detail = "not evaluated"
			for _, r := range rep.Guardrails {
				if r.Metric != m.Metric {
					continue
				}
				g.Value = fmt.Sprintf("%+.1f%% [%+.1f%%, %+.1f%%]", 100*r.Result.Regression, 100*r.Result.Lower, 100*r.Result.Upper)
				switch r.Result.Status {
				case stats.Pass:
					g.Status, g.Detail = GatePass, ""
				case stats.Fail:
					g.Status, g.Detail = GateFail, "regression significantly above the limit"
				default:
					g.Detail = fmt.Sprintf("inconclusive, upper bound %+.1f%% vs limit %.1f%%", 100*r.Result.Upper, 100*m.MaxRegression)
				}
			}
		}
		out = append(out, g)
	}
	// The experiment loop rolls back on a significantly worse primary metric;
	// an owned experiment must not lose that.
	if rep != nil && rep.Verdict == promote.Rollback && !slices.ContainsFunc(rep.Guardrails, func(g promote.GuardrailReport) bool { return g.Result.Status == stats.Fail }) {
		out = append(out, GateResult{Gate: "primary", Status: GateFail, Value: rep.Reason, Threshold: "not significantly worse"})
	}
	if sc := s.Gates.Scorecard; sc != nil {
		out = append(out, scorecardGate(sc, ev))
	}
	if min := s.Gates.MinCacheReadRatio; min > 0 {
		out = append(out, cacheRatioGate(min, ev.CacheReadRatio))
	}
	switch {
	case ev.Quorum != nil: // a governance rule covers this advance: only its quorum approves it
		out = append(out, quorumGate(ev.Quorum))
	case s.Gates.Approval:
		g := GateResult{Gate: "approval", Threshold: "human advance", Status: GatePending, Value: "none", Detail: "awaiting a human (halo rollout advance)"}
		if ev.Approved {
			g.Status, g.Value, g.Detail = GatePass, "approved", ""
		}
		out = append(out, g)
	}
	return out
}

// quorumGate is the approval gate of a governance quorum (ADR-0030).
func quorumGate(q *policy.QuorumResult) GateResult {
	g := GateResult{Gate: "approval", Status: GatePending, Detail: "awaiting approvals (halo rollout approve): " + q.String()}
	var have, need []string
	for _, r := range q.Rules {
		have = append(have, fmt.Sprint(r.Have))
		need = append(need, fmt.Sprint(r.Need))
	}
	g.Value, g.Threshold = strings.Join(have, "+")+" approvals", strings.Join(need, "+")+" (quorum)"
	if q.Met {
		g.Status, g.Detail = GatePass, ""
	}
	return g
}

func cacheRatioGate(min float64, got *float64) GateResult {
	g := GateResult{Gate: "cache_read_ratio", Threshold: fmt.Sprintf(">= %.1f%%", 100*min), Status: GatePending, Value: "unknown", Detail: "no cache-read evidence"}
	if got == nil {
		return g
	}
	g.Value = fmt.Sprintf("%.1f%%", 100**got)
	g.Status, g.Detail = GatePass, ""
	if *got < min {
		g.Status = GateFail
	}
	return g
}

// holdUnlessFailed turns a passing gate pending with detail; a failed one keeps
// its failure.
func holdUnlessFailed(g *GateResult, detail string) {
	if g.Status == GatePass {
		g.Status, g.Detail = GatePending, detail
	}
}

// nonInferiorityCheck applies the gate's pre-declared margin on a confidence
// bound. Inferior fails; inconclusive never passes.
func nonInferiorityCheck(g *GateResult, sc *policy.ScorecardGate, card *eval.Scorecard) {
	ni, err := card.NonInferiority(sc.Variant, *sc.NonInferiorityMargin, sc.NIAlpha())
	if err != nil {
		holdUnlessFailed(g, "non-inferiority not computable: "+err.Error())
		return
	}
	s := fmt.Sprintf("non-inferiority %s: delta %+.1fpp, %.0f%% interval %+.1f to %+.1fpp vs margin -%.1fpp (%s, %d tasks)",
		strings.ReplaceAll(ni.Verdict, "_", "-"), 100*ni.Delta, 100*(1-2*ni.Alpha), 100*ni.CILo, 100*ni.CIHi, 100*ni.Margin, ni.Method, ni.Tasks)
	if ni.Warning != "" {
		s += "; warning: " + ni.Warning
	}
	g.Value += ", " + s
	switch ni.Verdict {
	case stats.Inferior:
		g.Status, g.Detail = GateFail, s
	case stats.NIInconclusive:
		holdUnlessFailed(g, s+": not enough evidence to pass")
	}
}

// costOfPassCheck fails the gate when the variant's cost-of-pass is
// confidently over limit times the control's; an interval that straddles the
// limit, or no estimate at all, keeps it pending.
func costOfPassCheck(g *GateResult, limit float64, c eval.Comparison) {
	r := c.CostOfPassRatio
	if r == nil {
		note := c.CostOfPassRatioNote
		if note == "" {
			note = "the scorecard has no cost-of-pass ratio (rebuild it with a newer halo)"
		}
		holdUnlessFailed(g, "cost-of-pass ratio: "+note)
		return
	}
	est := ""
	if r.Estimated {
		est = ", estimated cost"
	}
	s := fmt.Sprintf("cost-of-pass %.2fx control (%.0f%% CI %.2f to %.2f, %d tasks%s) vs limit %.2fx", r.Ratio, 100*r.Level, r.CILo, r.CIHi, r.Tasks, est, limit)
	if r.Warning != "" {
		s += "; warning: " + r.Warning
	}
	g.Value += ", " + s
	switch {
	case r.CILo > limit:
		g.Status, g.Detail = GateFail, s+": confidently over the limit"
	case r.CIHi > limit:
		holdUnlessFailed(g, s+": interval straddles the limit; inconclusive")
	case r.Tasks < stats.CostOfPassMinTasks:
		holdUnlessFailed(g, fmt.Sprintf("%s: only %d tasks; the interval's upper bound is too optimistic below %d to pass a gate", s, r.Tasks, stats.CostOfPassMinTasks))
	}
}

func scorecardGate(sc *policy.ScorecardGate, ev Evidence) GateResult {
	g := GateResult{Gate: "scorecard", Status: GatePending}
	var th []string
	if sc.MinPass1 > 0 {
		th = append(th, fmt.Sprintf("pass@1 >= %.1f%%", 100*sc.MinPass1))
	}
	if sc.NonInferiorityMargin != nil {
		th = append(th, fmt.Sprintf("non-inferior within %.1fpp (alpha %g)", 100**sc.NonInferiorityMargin, sc.NIAlpha()))
	} else {
		th = append(th, fmt.Sprintf("delta >= %+.1fpp", -100*sc.MaxRegression))
	}
	if sc.MaxCostOfPassRatio > 0 {
		th = append(th, fmt.Sprintf("cost-of-pass <= %.2fx control", sc.MaxCostOfPassRatio))
	}
	g.Threshold = strings.Join(th, ", ")
	if ev.Scorecard == nil {
		g.Value, g.Detail = "missing", "scorecard "+sc.File+" not available"
		if ev.ScorecardErr != "" {
			g.Detail = ev.ScorecardErr
		}
		return g
	}
	var pass1 *float64
	for _, v := range ev.Scorecard.Variants {
		if v.Name == sc.Variant {
			pass1 = &v.Pass1
		}
	}
	if pass1 == nil {
		g.Value, g.Detail = "missing", fmt.Sprintf("variant %q not in scorecard %s", sc.Variant, sc.File)
		return g
	}
	g.Value = fmt.Sprintf("pass@1 %.1f%%", 100**pass1)
	g.Status = GatePass
	if sc.MinPass1 > 0 && *pass1 < sc.MinPass1 {
		g.Status = GateFail
	}
	for _, c := range ev.Scorecard.Comparisons {
		if c.Variant != sc.Variant {
			continue
		}
		g.Value += fmt.Sprintf(", delta %+.1fpp vs %s (%s)", 100*c.Delta, c.Control, c.Verdict)
		if sc.NonInferiorityMargin != nil {
			nonInferiorityCheck(&g, sc, ev.Scorecard)
		} else if c.Verdict == eval.VerdictWorse || c.Delta < -sc.MaxRegression {
			g.Status = GateFail
		}
		if sc.MaxCostOfPassRatio > 0 {
			costOfPassCheck(&g, sc.MaxCostOfPassRatio, c)
		}
		// Scorecards from newer builds carry a non-inferiority gate per
		// comparison; older ones have none and rely on the checks above.
		if c.Gate == nil {
			continue
		}
		verdict := c.Gate.Verdict
		if sc.NonInferiorityMargin != nil && c.Gate.VerdictExPassRate != "" {
			// The step's pre-declared margin decides the pass rate (above); the eval
			// gate still counts for everything else (cost limits, regressed tasks,
			// grader errors).
			verdict = c.Gate.VerdictExPassRate
		}
		g.Value += ", eval gate " + verdict
		switch verdict {
		case eval.GateBlock:
			g.Status = GateFail
		case eval.GateHold:
			if g.Status == GatePass {
				g.Status, g.Detail = GatePending, "eval gate hold: "+strings.Join(c.Gate.Reasons, "; ")
			}
		}
	}
	return g
}
