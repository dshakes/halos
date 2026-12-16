---
title: Evals and the measure loop
description: Offline replay evals with pass@k and pass^k, a pinned LLM judge, the harness × model × provider matrix, flake detection, a ship/hold/block gate, and online grading of shadow traffic.
---

Evals answer one question before a change reaches a ring: **is the candidate at least as good as what runs today?** `halo eval run` replays real tasks in containers, grades each trial, and returns a verdict: **ship**, **hold** or **block**. `halo eval online` keeps asking that question after rollout by grading shadow pairs.

<img class="diagram dark:sl-hidden" src="/halos/diagrams/measure-loop-light.svg" alt="A change is evaluated offline, exposed to a ring, measured through OTEL in ClickHouse and judged by mSPRT. A pass opens a promotion PR a human merges; a breach rolls back automatically and fires the signed kill switch." width="880" />
<img class="diagram light:sl-hidden" src="/halos/diagrams/measure-loop-dark.svg" alt="A change is evaluated offline, exposed to a ring, measured through OTEL in ClickHouse and judged by mSPRT. A pass opens a promotion PR a human merges; a breach rolls back automatically and fires the signed kill switch." width="880" />

## What gets measured

- **pass@1, pass@k, pass^k.** Each task runs `repeats` times. pass@k is the unbiased per-task chance that *any* of k trials passes, so it measures capability. pass^k is the chance that *all* k pass, so it measures reliability. Both are averaged over tasks.
- **Cost, tokens, wall time, tool calls, turns**, per task, as the harness reports them. Tokens are split into input, cached input and output.
- **Graders** run on every trial: the task's own check, plus suite-wide `diff` limits and `judge` rubrics.

## The judge

A pinned model (exact id, no `latest` aliases) reached through your gateway at temperature 0. It grades against a versioned rubric (`id@version` is recorded in the scorecard). The reply must be one strict JSON object with a score for every criterion and a non-empty rationale. Anything else is a **grader error**: never a pass, and it forces the gate to **hold**. Verdicts are cached by rubric, model and input hash, so reruns don't pay twice.

## Efficiency metrics

Every scorecard has an **Efficiency** table per variant:

| Metric | Definition | Why it matters |
|---|---|---|
| Cost/task | Mean dollar cost per trial | What a run costs |
| **Cost-of-pass** | Total cost over all attempts / passing attempts | Expected spend per *solved* task ([Erol et al., 2025](https://arxiv.org/abs/2504.13359)). A candidate that is cheaper per run but solves less can cost more per solve. Reported with a 95% interval and, against the control, as a ratio with its own interval |
| Turns/task (p50/p95) | Model round trips per trial | Agent loop length; long tails show up in p95 |
| Cost/turn, tokens/turn | Total cost (tokens) / total turns | Whether the price of each step moved, separately from the number of steps |
| Output share | Output / (input + output) tokens | Output tokens are priced several times higher than input |
| Cache hit | Cached input / all input tokens | Prompt-cache effectiveness; a CLI upgrade that breaks caching shows up here first |

What each harness reports:

| | Cost | Turns | Token split |
|---|---|---|---|
| Claude Code | ✅ `total_cost_usd` | ✅ `num_turns` | ✅ incl. cache reads |
| Codex | estimate from `pricing` | ❌ (`codex exec` emits one turn per prompt, not per model call) | ✅ incl. cached input |
| Gemini CLI | estimate from `pricing` | ✅ API requests | ✅ incl. cached, thoughts count as output |

A missing figure shows as `-`, never as 0. For Codex and Gemini, add a `pricing` table (USD per million tokens, keyed by the variant's `model`) and cost is estimated from the token split, marked `~` in the report and `costEstimated` in the JSON. Claude Code cost is never estimated, even when it reports $0.

```yaml
pricing:
  gpt-5:          {input: 1.25, output: 10.00, cached_input: 0.125}
  gemini-2.5-pro: {input: 1.25, output: 10.00, cached_input: 0.31}
```

Prices change; keep the table in your policy repo next to the suite and review it like code.

**Cost-of-pass intervals.** `costOfPassCI` is a percentile bootstrap of the ratio of sums, resampling whole **tasks**: the attempts of one task are correlated, so the task is the unit. Each comparison carries `costOfPassRatio` (variant / control, paired by task over the tasks both ran) with its interval; 1.2 means a solved task costs 20% more. When a variant has no passing attempts, or the harness reports no cost, the value is undefined: `costOfPassUSD` is absent and `costOfPassNote` says why, never 0 or infinity. An interval built on cost from the `pricing` table carries `estimated: true`. The interval is a plain percentile bootstrap, and on skewed costs its upper bound is optimistic. Measured with simulated skewed costs and correlated attempts (2000 runs, seed 7): when the true ratio equals a limit, the chance the paired ratio interval's upper bound lies at or under it (a gate passing wrongly; nominal 2.5%) is 4.6-6.5% at 20 tasks, 2.9-4.7% at 50, 2.6-3.6% at 100, 2.9-5.4% at 200 and 2.5-4.4% at 400, across four scenarios; the single-run interval for one variant is worse (6-11% at 50). A BCa interval was tried and was no better for the ratio, so it is not used. Below 200 tasks the result carries a `warning` giving these figures, and a `maxCostOfPassRatio` gate stays pending instead of passing. Even at 200 tasks the gate's false-pass rate is up to about 5%, not 2.5%.

```json
"costOfPassUSD": 0.31, "costOfPassCI": {"ciLo": 0.22, "ciHi": 0.45, "level": 0.95, "tasks": 60, "method": "percentile bootstrap over tasks ..."},
"costOfPassRatio": {"ratio": 1.24, "ciLo": 1.05, "ciHi": 1.46, "baselineUSD": 0.25, "tasks": 60}
```

A rollout step can gate on it with `maxCostOfPassRatio` and on the pass rate with `nonInferiorityMargin`; see [rollouts](/halos/concepts/rollouts/).

## The gate: ship, hold, block

The candidate is compared with the control **paired by task**, using bootstrap 95% CIs on the delta of pass rate, cost, cost-of-pass, tokens, turns, cost per turn, tokens per turn, wall time and tool calls. Per-turn and per-pass figures are ratios of sums over tasks of each task's mean (with equal repeats per task, exactly total cost / total turns), bootstrapped as ratios over resampled tasks, not averages of per-task ratios, which would over-weight tasks with few turns.

Every limit except `max_pass_drop` is relative to the baseline (0.2 = +20%) and only gated when set:

| Limit | Gates |
|---|---|
| `max_cost_increase` | Cost per task |
| `max_cost_of_pass_increase` | Cost per solved task. Holds when too few tasks are solved to estimate it |
| `max_tokens_increase` | Tokens per task |
| `max_turns_increase` | Turns per task |
| `max_cost_per_turn_increase` | Cost per turn |
| `max_wall_increase` | Wall time per task |
| `max_tool_calls_increase` | Tool calls per task |

A limit on a figure the harness does not report (turns on Codex, cost on Codex or Gemini without `pricing`) is listed as not gated in the reasons instead of passing silently.

| Verdict | When |
|---|---|
| **ship** | Pass-rate CI lower bound ≥ −`max_pass_drop`, no regressed task over the limit, every set cost/latency limit inside its CI |
| **hold** | Inconclusive: a CI straddles a margin, too few non-flaky tasks (`min_tasks`), or any grader error |
| **block** | Pass rate significantly worse, more regressed tasks than `max_regressed_tasks`, or a cost/latency limit confidently exceeded |

**Flake detection.** A task whose *baseline* passes some trials and fails others is flagged flaky and left out of every gated statistic, with the reason in the scorecard. A task that flips on unchanged code can't attribute a flip to the candidate.

## Example suite

```yaml
# evals/suites/upgrade-gate.yaml (excerpt)
name: upgrade-gate
tasks: [fix-failing-go-test, add-cli-flag, refactor-rename]
control: current
repeats: 5          # trials per task
k: 3                # pass@3 and pass^3
gate:
  max_pass_drop: 0.05          # ship needs the pass-rate CI lower bound >= -5 pp
  task_regression: 0.5         # a task losing >= 50 pp has regressed...
  max_regressed_tasks: 0       # ...and any regressed task blocks
  max_cost_increase: 0.20      # relative to baseline; only gated when set
  max_cost_of_pass_increase: 0.20
  max_turns_increase: 0.25
  min_tasks: 2                 # fewer non-flaky tasks -> hold
judge: {url: https://ai.acme.example, wire: anthropic-messages, model: claude-sonnet-5-5, api_key_env: HALO_EVAL_GATEWAY_TOKEN}
variants:
  - {name: current,   harness: claude, version: "2.1.312", model: sonnet}
  - {name: candidate, harness: claude, version: "2.1.330", model: sonnet}
matrix:
  baseline: claude@2.1.312/sonnet/orchestrator
  harnesses:
    - {harness: claude, version: "2.1.312", models: [sonnet]}
    - {harness: codex,  version: "0.100.0", models: [codex-default]}
    - {harness: gemini, version: "0.35.0",  models: [gemini-default]}
  providers:
    - {name: orchestrator}
    - {name: anthropic-direct, aliases: {sonnet: sonnet-direct}}
```

## Calibrating the judge

A judge has error rates of its own, so its raw pass rate is biased: a judge that passes 20% of the changes humans reject inflates every rate it reports. `halo eval calibrate` corrects the rate from a small human-labelled subset:

```console
$ halo eval calibrate --scorecard scorecard.json --labels human.jsonl --out scorecard.json
```

`human.jsonl` has one line per judged trial, keyed the way the scorecard keys trials: `{"task": "add-cli-flag", "variant": "candidate", "repeat": 0, "pass": true, "rubric": "code-change-quality@3"}`. `rubric` (`id@version`) is required on every line: it is the rubric version the human judged against, and the file is refused without it, because a label with no version could have been made under an older one. From the labelled trials it estimates the judge's sensitivity `se` = P(judge pass | human pass) on `m1` human-pass items and specificity `sp` = P(judge fail | human fail) on `m0` human-fail items, then corrects each variant's judged pass rate `p` over its `n` judged trials (Rogan-Gladen):

```
corrected = (p + sp - 1) / (se + sp - 1)     clipped to [0, 1]
```

The interval is the Agresti-Coull-adjusted delta-method interval of arXiv [2511.21140](https://arxiv.org/abs/2511.21140) (sections 4.1 and 4.2), which carries both the test-set and the label-set uncertainty. `judgeCalibration` on each variant holds `rubric`, `raw`, `corrected`, `ciLo`, `ciHi`, `se`, `sp`, `m1`, `m0`, `n`; the raw rate, `pass1` and `judgeScore` are never overwritten.

It refuses, with the reason, when `se + sp <= 1` (the judge is no better than chance), when either `m1` or `m0` is under 10, when a label names a trial that is not in the scorecard or has no judge verdict (trials graded only by command, file or diff graders are not judge verdicts), when a label was made under another rubric, and for trials judged under another version of the rubric: a calibration is valid only for the `id@version` it was measured on, which `judgeCalibration.rubric` records. Error rates are pooled over the labelled variants and assumed equal across variants (a warning says so for a variant with no labels of its own), and repeated trials of a task are treated as independent, which narrows the interval. Label across tasks, and across the variants you compare.

## The matrix

`--matrix` expands the suite into cells named `<harness>@<version>/<model>/<provider>` and gates every cell against the baseline cell. Providers are gateway model aliases, so the CLI side stays provider-agnostic: the gateway routes each alias to its upstream.

```console
VARIANT                                 PASS@1  PASS@2  PASS^2    $/TASK    $/PASS  TURNS      P50  TOOLS  VERDICT
claude@2.1.312/sonnet/anthropic            89%    100%     78%    $0.200    $0.225      -    36.0s   13.0  baseline
claude@2.1.312/sonnet/bedrock              89%    100%     78%    $0.210    $0.236      -    36.0s   13.0  ship
codex@0.100.0/gpt-5/anthropic              67%     67%     67%    $0.350    $0.525      -    36.0s   13.0  block
gemini@0.35.0/gemini-2.5-pro/anthropic    100%    100%    100%    $0.120    $0.120      -    72.0s   13.0  ship
gate: BLOCK
```

The numbers come from the matrix test fixture (`internal/eval/matrix_test.go`); the table is the terminal rendering the golden test pins (the fixture records no turns, hence `-`), not the golden Markdown PR-comment report (`internal/eval/testdata/golden/matrix.md`) and not the output of `upgrade-gate.yaml`, whose cells are named after its own providers and models. You produce the real thing with `halo eval run evals/suites/upgrade-gate.yaml --matrix --report report.md --fail-on block`. A live run needs Docker and the harness images in `evals/images/`. `--report` writes a Markdown scorecard ready for a PR comment. `--fail-on block|hold` exits 3, which makes it a CI gate. Trials run with no network egress by default.

## The online loop

```console
$ halo eval online --pairs /var/lib/halo-shadow/pairs.jsonl --pair-key-file key.b64 \
    --rubric evals/rubrics/code-change-quality.yaml \
    --judge-url https://ai.acme.example --judge-model claude-sonnet-5-5 \
    --history scorecards.jsonl --otlp https://otel.acme.example:4320 --otlp-token-file eval-token
```

This samples [halo-shadow](/halos/concepts/shadow-traffic/) pairs per experiment (a seeded shuffle, so reruns grade the same pairs) and judges both sides. For each experiment it reports the candidate − control score delta with a bootstrap CI, plus a win rate. Results go to the scorecard history (already-graded pairs are skipped) and are emitted as `halo.eval.*` metrics to the collector's dedicated eval receiver (`halo telemetry collector-config --eval-receiver`, port 4320, bearer token from `HALO_OTLP_EVAL_TOKEN` via `--otlp-token-file`). They are stamped `halo.source=eval`. `halo.eval.judge.score` is a registered metric (higher is better) that shadow experiments and dark-launch rollout steps can use as a primary metric or guardrail: `halo exp analyze` and the [controller](/halos/concepts/experiments/) read it from `source=eval` rows, and a breach opens a pause or rollback PR. Eval evidence never trips the kill switch; only gateway-measured evidence does. Pairs where either side errored are not judged: that is a reliability signal, not a quality one, so it is read separately. Over every pair, errored ones included, the run also reports each arm's error rate (non-200 or failed replies, which is where refusals and overloads show up), mean latency and mean output tokens, printed below the score table and emitted as `halo.eval.shadow.error_rate`, `halo.eval.shadow.latency_ms` and `halo.eval.shadow.output_tokens` per `halo.variant`. That is the latency, refusal and cost comparison [ADR-0004](/halos/adr/0004-shadow-single-turn-only/) promises; format regressions are the rubric's job. It also reads every pair at the **step level** without a judge: each arm's next action on the real prefix, agreement with the control, **fidelity** to the action production actually took (the control's fidelity is the noise floor), invalid tool calls, premature stops and divergence by depth. All intervals resample sessions, not pairs. With `turns: all` this covers every step of real multi-turn sessions, including the steps that answer terminal output. See [shadow traffic](/halos/concepts/shadow-traffic/#reading-a-multi-turn-shadow) and [ADR-0014](/halos/adr/0014-step-level-multi-turn-shadow/).

Related: [writing evals](/halos/guides/writing-evals/), [reliable upgrades](/halos/guides/reliable-upgrades/), [evidence plane](/halos/concepts/evidence-plane/), [metrics reference](/halos/reference/metrics/).
