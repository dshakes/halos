# Eval scorecard: matrix-fixture

Control: `claude@2.1.312/sonnet/anthropic`

**Gate: BLOCK**

| Variant | Trials | pass@1 (95% CI) | pass@2 | pass^2 | Cost/task | Wall p50 | Wall p95 | Tool calls | Tool errors | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| claude@2.1.312/sonnet/anthropic | 9 | 88.9% (66.7-100.0) | 100.0% | 77.8% | $0.2000 | 36.0s | 42.0s | 117 | 0 | 0 |
| claude@2.1.312/sonnet/bedrock | 9 | 88.9% (66.7-100.0) | 100.0% | 77.8% | $0.2100 | 36.0s | 42.0s | 117 | 0 | 0 |
| codex@0.100.0/gpt-5/anthropic | 9 | 66.7% (33.3-100.0) | 66.7% | 66.7% | $0.3500 | 36.0s | 42.0s | 117 | 0 | 0 |
| gemini@0.35.0/gemini-2.5-pro/anthropic | 9 | 100.0% (100.0-100.0) | 100.0% | 100.0% | $0.1200 | 72.0s | 84.0s | 117 | 0 | 0 |

## Efficiency

| Variant | Cost/task | Cost-of-pass | Turns/task (p50/p95) | Cost/turn | Tokens/task | Tokens/turn | Output share | Cache hit |
|---|---|---|---|---|---|---|---|---|
| claude@2.1.312/sonnet/anthropic | $0.2000 | $0.2250 ($0.2000-$0.3000) | - | - | 21000 | - | - | - |
| claude@2.1.312/sonnet/bedrock | $0.2100 | $0.2362 ($0.2100-$0.3150) | - | - | 21000 | - | - | - |
| codex@0.100.0/gpt-5/anthropic | $0.3500 | $0.5250 ($0.3500-$1.0500) | - | - | 21000 | - | - | - |
| gemini@0.35.0/gemini-2.5-pro/anthropic | $0.1200 | $0.1200 ($0.1200-$0.1200) | - | - | 21000 | - | - | - |

Cost-of-pass is total cost / solved trials: the expected spend per solved task. "-": the harness does not report it; "~": estimated from the suite's `pricing` table.

## Paired comparison vs control

| Variant | Tasks | Delta pass rate (95% CI) | Verdict |
|---|---|---|---|
| claude@2.1.312/sonnet/bedrock | 3 | +0.0 pp (+0.0 to +0.0) | no_significant_difference |
| codex@0.100.0/gpt-5/anthropic | 3 | -22.2 pp (-100.0 to +33.3) | no_significant_difference |
| gemini@0.35.0/gemini-2.5-pro/anthropic | 3 | +11.1 pp (+0.0 to +33.3) | no_significant_difference |

## claude@2.1.312/sonnet/bedrock vs claude@2.1.312/sonnet/anthropic: SHIP

- non-inferior on 2 tasks: pass rate +0.0 pp (95% CI +0.0 to +0.0)

| Metric | Baseline | Delta (95% CI) |
|---|---|---|
| pass_rate | 100.0% | +0.0 pp (+0.0 to +0.0) |
| cost_usd | 0.2000 | +0.0100 (+0.0100 to +0.0100) |
| cost_of_pass | 0.2000 | +0.0100 (+0.0100 to +0.0100) |
| tokens | 20500 | +0 (+0 to +0) |
| wall_ms | 33500 | +0 (+0 to +0) |
| tool_calls | 12.5 | +0.0 (+0.0 to +0.0) |

Cost-of-pass vs control: 1.05x (95% CI 1.05 to 1.05) over 3 tasks. Warning: rests on 3 tasks; below 200 the percentile bootstrap upper bound is optimistic on skewed costs (measured chance of a bound at or under the truth: 3-6% at 50-100 tasks, up to 13% at 20, nominal 2.5%), so a cost-of-pass gate stays pending.

Deltas are paired by task over non-flaky tasks (95% bootstrap CI), so a baseline here can differ from the efficiency table.

Flaky tasks (excluded from the gate):

- `rename`: baseline passed 2/3 trials

## codex@0.100.0/gpt-5/anthropic vs claude@2.1.312/sonnet/anthropic: BLOCK

- pass rate CI lower bound -100.0 pp is below the -10.0 pp margin; inconclusive
- 1 tasks regressed (max 0)
- cost_usd up +75% (CI +75% to +75%), limit +25%

| Metric | Baseline | Delta (95% CI) |
|---|---|---|
| pass_rate | 100.0% | -50.0 pp (-100.0 to +0.0) |
| cost_usd | 0.2000 | +0.1500 (+0.1500 to +0.1500) |
| tokens | 20500 | +0 (+0 to +0) |
| wall_ms | 33500 | +0 (+0 to +0) |
| tool_calls | 12.5 | +0.0 (+0.0 to +0.0) |

Cost-of-pass vs control: 2.33x (95% CI 1.17 to 5.25) over 3 tasks. Warning: rests on 3 tasks; below 200 the percentile bootstrap upper bound is optimistic on skewed costs (measured chance of a bound at or under the truth: 3-6% at 50-100 tasks, up to 13% at 20, nominal 2.5%), so a cost-of-pass gate stays pending.

Deltas are paired by task over non-flaky tasks (95% bootstrap CI), so a baseline here can differ from the efficiency table.

Regressed tasks:

- `flag`: 100% -> 0%

Flaky tasks (excluded from the gate):

- `rename`: baseline passed 2/3 trials

## gemini@0.35.0/gemini-2.5-pro/anthropic vs claude@2.1.312/sonnet/anthropic: SHIP

- non-inferior on 2 tasks: pass rate +0.0 pp (95% CI +0.0 to +0.0)

| Metric | Baseline | Delta (95% CI) |
|---|---|---|
| pass_rate | 100.0% | +0.0 pp (+0.0 to +0.0) |
| cost_usd | 0.2000 | -0.0800 (-0.0800 to -0.0800) |
| cost_of_pass | 0.2000 | -0.0800 (-0.0800 to -0.0800) |
| tokens | 20500 | +0 (+0 to +0) |
| wall_ms | 33500 | +33500 (+31000 to +36000) |
| tool_calls | 12.5 | +0.0 (+0.0 to +0.0) |

Cost-of-pass vs control: 0.53x (95% CI 0.40 to 0.60) over 3 tasks. Warning: rests on 3 tasks; below 200 the percentile bootstrap upper bound is optimistic on skewed costs (measured chance of a bound at or under the truth: 3-6% at 50-100 tasks, up to 13% at 20, nominal 2.5%), so a cost-of-pass gate stays pending.

Deltas are paired by task over non-flaky tasks (95% bootstrap CI), so a baseline here can differ from the efficiency table.

Flaky tasks (excluded from the gate):

- `rename`: baseline passed 2/3 trials

<!-- terminal table -->
```
VARIANT                                 PASS@1  PASS@2  PASS^2    $/TASK    $/PASS  TURNS      P50  TOOLS  VERDICT
claude@2.1.312/sonnet/anthropic            89%    100%     78%    $0.200    $0.225      -    36.0s   13.0  baseline
claude@2.1.312/sonnet/bedrock              89%    100%     78%    $0.210    $0.236      -    36.0s   13.0  ship
codex@0.100.0/gpt-5/anthropic              67%     67%     67%    $0.350    $0.525      -    36.0s   13.0  block
gemini@0.35.0/gemini-2.5-pro/anthropic    100%    100%    100%    $0.120    $0.120      -    72.0s   13.0  ship
gate: BLOCK
```
