# Backsight

**Detection backtesting for ClickHouse.**

Backsight compiles [Sigma](https://github.com/SigmaHQ/sigma) rules into ClickHouse SQL,
replays them over labeled telemetry, and scores each rule on precision, recall, and
query cost. The goal is to make detections testable like software: change a rule,
run the suite, and see whether it got better or just noisier.

> **Research question:** can we measure detection quality — false positives, coverage,
> and cost — *before* a rule reaches production?

## Why this exists

A SIEM tells you what fired today. Backsight tells you what a rule *would have* fired
over a historical dataset, how many of those alerts were real, which malicious events
it missed, and how long ClickHouse took to answer. That turns detection engineering
into an experiment you can reproduce instead of a guessing game.

## Quick start

```bash
# 1. Start ClickHouse (HTTP on :8123)
make ch-up

# 2. Install the project (uv manages Python 3.12 + deps)
uv sync

# 3. Load deterministic synthetic telemetry and backtest the bundled rules
uv run backsight demo
```

The demo inserts ~5,300 events, including 260 labeled malicious events across six
MITRE techniques, then runs seven Sigma rules:

| Rule | What it shows |
|------|---------------|
| Encoded PowerShell | high-signal rule: precision 1.0 |
| Any PowerShell (broad) | same recall, but false positives from benign admin use |
| LSASS dump via ProcDump | credential access |
| certutil download | command-and-control staging |
| Long DNS label | regex-based exfiltration heuristic |
| IAM CreateAccessKey | cloud persistence with a benign filter |
| Failed logon burst | aggregation (`count() by user`) with a 5m timeframe |

Expected output:

```text
✓ loaded 5,296 synthetic events (260 labeled malicious) into backsight.events

  Rule                                   Hits    TP    FP      P      R     ms
  ──────────────────────────────────────────────────────────────────────────
  HIGH Failed Logon Burst per User         80    80     0   1.00   1.00   21.3
  HIGH IAM Access Key Created by Non-…     30    30     0   1.00   1.00    8.8
  HIGH Long DNS Label (Possible Exfil…     60    60     0   1.00   1.00    9.4
  HIGH Certutil URL Cache Download         25    25     0   1.00   1.00    9.7
  HIGH Encoded PowerShell Command          40    40     0   1.00   1.00   10.5
  CRIT LSASS Memory Dump via ProcDump      25    25     0   1.00   1.00    9.9
  LOW Any PowerShell Execution (broad…     92    40    52   0.43   1.00    9.7

7 rules evaluated, 352 unique events matched (300 TP / 52 FP);
mean precision 0.92, mean recall 1.00.
```

The last row is the point: the broad rule has perfect recall but 52 false positives
from benign PowerShell use. That is the trade-off the harness is built to expose.

## How it works

```
Sigma YAML ──► compiler ──► ClickHouse SQL ──► ClickHouse ──► metrics
                  │              │                  │
             field mapping   condition AST     labeled events
             logsource map   + aggregations    (label, technique)
```

1. **Compile.** Each selection becomes a boolean expression; the Sigma condition is
   parsed into an AST (`and`/`or`/`not`, `1 of them`, `all of selection*`, `N of ...`).
2. **Map.** Sigma fields (`Image`, `CommandLine`, `eventName`) map to normalized
   columns (`process_path`, `command_line`, `api_action`). Logsources map to an
   `event_type` filter.
3. **Run.** The compiled query returns matching `event_id`s. A wrapper joins those
   IDs back to `events` and counts true/false positives.
4. **Score.** Recall is measured against labeled events whose `technique` matches the
   rule's `attack.tXXXX` tags (falling back to its logsource). Precision is
   `TP / (TP + FP)`.

### Sigma features supported

- Selections as mappings or lists of mappings
- `and` / `or` / `not`, parentheses
- `1 of them`, `all of them`, `any of them`, `1 of selection*`, `2 of filter*`
- Value modifiers: `contains`, `startswith`, `endswith`, `re`, `cidr`, `exists`,
  `gt`, `gte`, `lt`, `lte`, `fieldref`, `cased`, `base64`, `all`, `windash`
- Wildcards (`*`, `?`) in unmodified string values
- Aggregations: `count()`, `sum()`, `avg()`, `min()`, `max()`, with `by` and
  `timeframe` (`30s`, `5m`, `1h`, `1d`)
- Multi-document YAML rule files

Not yet implemented: `base64offset`, `utf16`/`wide`, `expand`, `| near`, and
correlation rules. These raise an explicit `UnsupportedFeature` instead of producing
a silently wrong query.

## CLI

```bash
backsight init                 # create database + events table
backsight load --truncate     # deterministic labeled telemetry
backsight load --source x.ndjson --truncate
backsight compile --rules ./sigma/rules   # print (or --out) ClickHouse SQL
backsight run --rules ./sigma/rules --json results/run.json
backsight demo                 # load synthetic data + run bundled rules
backsight status               # event, label, and scenario counts
```

Connection defaults come from `BACKSIGHT_CH_{HOST,PORT,USER,PASSWORD,DATABASE}`
(`localhost:8123`, user `default`, database `backsight`).

## Using real data

Backsight expects a normalized, newline-delimited JSON file with the columns in
[`src/backsight/schema.py`](src/backsight/schema.py). The important fields are
`ts`, `event_id`, `event_type`, `label` (1 = malicious ground truth), and
`technique` (`T1059.001`, …). Missing strings default to `""`.

If you have the Splunk `attack_data` repository, a future adapter can flatten its
Sysmon/CloudTrail datasets into this schema; for now, any ETL that emits this JSONL
works. The schema is deliberately one wide table so field mapping stays explicit.

## Project layout

```
src/backsight/
  compiler.py      Sigma → ClickHouse SQL
  condition.py     condition tokenizer + parser
  mappings.py      field/logsource mapping
  schema.py        normalized event columns
  schema.sql       ClickHouse DDL (MergeTree, codecs, token bloom indexes)
  generator.py     deterministic labeled synthetic data
  loader.py        JSONL loader
  runner.py        query + score
  scoring.py       precision / recall / F1
  report.py        rich tables + JSON output
  cli.py           argparse CLI
  rules/           bundled demo rules
tests/             compiler, parser, scoring, generator, loader
```

ClickHouse choices worth noting: `MergeTree` ordered by
`(event_type, ts, event_id)`, adaptive `ZSTD`/`DoubleDelta` codecs, `LowCardinality`
for dimensions, and `tokenbf_v1` skip indexes on `command_line` and `dns_query`.

## Development

```bash
make test     # uv run pytest
make lint     # uv run ruff check .
make fmt      # uv run ruff format .
make ch-down  # stop ClickHouse
make pdf      # rebuild docs/backsight-guide.pdf
```

A longer technical guide covering the code architecture and runtime behaviour is in
[`docs/backsight-guide.pdf`](docs/backsight-guide.pdf). Its source is
[`docs/guide.html`](docs/guide.html); `docs/render_pdf.py` renders it with the system
Chrome via Playwright and adds PDF bookmarks.

The ClickHouse-backed end-to-end test is opt-in:

```bash
make integration   # BACKSIGHT_INTEGRATION=1 uv run pytest tests/test_integration.py
```

## Roadmap

- Load Mordor / `attack_data` / BOTS directly with a dataset adapter
- Capture `read_rows` and memory from `system.query_log` for real cost metrics
- Detect rules whose query plans scan far more data than their peers
- Temporal correlation (`| near`) and Sigma correlation rules
- Rule-version diffs: "this edit added 4,200 false positives"
- A minimal dashboard over `rule_runs` for tracking regressions
