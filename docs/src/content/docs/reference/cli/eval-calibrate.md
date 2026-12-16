---
title: "halo eval calibrate"
description: "Correct a scorecard's judged pass rate for the judge's own error rates, from human labels"
---

Correct a scorecard's judged pass rate for the judge's own error rates, from human labels

Reads a scorecard and a JSONL file of human verdicts on judged trials (one object per line: {"task": ..., "variant": ..., "repeat": N, "pass": true|false, "rubric": "id@version"}: the keys the scorecard's trials carry plus the rubric version the human judged against, which is required). From the labelled trials it estimates the judge's sensitivity (P(judge pass | human pass)) and specificity (P(judge fail | human fail)) and reports each variant's judged pass rate corrected by Rogan-Gladen with an interval (arXiv 2511.21140). It refuses when sensitivity + specificity &lt;= 1, with fewer than 10 labels of either kind, when a label names a trial that is not in the scorecard or has no judge verdict, and for trials judged under another rubric version. The raw rate is never overwritten; --out writes the scorecard with the calibration added.

## Usage

```console
halo eval calibrate [flags]
```

## Flags

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| `--labels` |  | string |  | human verdicts, JSONL keyed by task, variant and repeat (required) |
| `--out` |  | string |  | also write the scorecard with the calibration added to this file (may be the input) |
| `--rubric` |  | string |  | rubric id@version to calibrate (default: the scorecard's only rubric) |
| `--scorecard` |  | string |  | scorecard JSON from `halo eval run --scorecard` (required) |

## Global flags

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| `--output` |  | string | text | output format: text\|json |

## Parent

[`halo eval`](/halos/reference/cli/eval/)
