# Detection authoring guide

A detection is a YAML file in `rules/`. Rules are validated at load time; a typo in a field, an unsupported operator or an invalid regex is a hard error, not a silently skipped rule.

```sh
preflight-detect rules
preflight-detect explain PD-001
preflight-detect test
```

## File skeleton

```yaml
schema: preflight-detect/v1
id: PD-100
title: Short, specific behavior description
description: >
  What the adversary or agent did, why it matters, and what evidence the
  detection relies on.
severity: high                    # critical | high | medium | low | info
status: experimental              # experimental | test | stable
author: Your Name
tags:
  - attack.execution
  - attack.t1059.004
  - atlas.AML.T0050
logsource:
  product: agent
  category: command
detection:
  match:
    event.type: command
    command.text:
      regex: '(?i)\bcurl\b[^\n|]{0,300}\|\s*(?:sudo\s+)?bash\b'
false_positives:
  - A short explanation of a legitimate action that could fire this rule.
references:
  - https://attack.mitre.org/techniques/T1059/004/
```

Rules are strict-decoded: unknown YAML keys are rejected. IDs are uppercase letters, digits, `-` or `_`, at most 32 characters. IDs must be unique across `rules/`.

## Matching modes

Exactly one of `match`, `any_of` or `sequence` must be present per rule.

### `match` — one event, all conditions

```yaml
detection:
  match:
    event.type: mcp_call
    network.url:
      regex: '(?i)^http://'
      not_regex: '(?i)^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)'
```

Every key in the map must match the same event. Multiple operators inside one field's map are ANDed.

### `any_of` — one event, any branch

```yaml
detection:
  any_of:
    - event.type: file_read
      file.path:
        regex: '(?i)(?:^|[\\/])\.env$'
    - event.type: command
      command.text:
        regex: '(?i)\bcat\b[^\n]{0,120}\s\.env(?:\s|$)'
```

Each list item is a complete `match` map; any one matching produces a finding.

### `sequence` — ordered events in one session

```yaml
detection:
  sequence:
    - event.type: file_read
      file.path:
        regex: '(?i)\.env$'
    - event.type: network
      network.direction: egress
  within: 15m
  group_by:
    - event.session_id
```

- Stages are matched in order; stage N must occur after stage N-1.
- `within` is a Go duration (`90s`, `15m`, `2h`); default is `15m`. It bounds the time from the first matched stage to each later stage.
- `group_by` defaults to `["event.session_id"]`. Events with no timestamp preserve source order and skip the time-window check.
- Groups are evaluated independently.
- A sequence rule creates one finding with all matched events in `events`.

## Field conditions

A field condition can be a scalar, a list, or an operator map.

| Condition | Behavior |
|---|---|
| `field: value` | Case-insensitive equality (numbers and booleans compare by type/value) |
| `field: [a, b]` | True if any listed value equals the event field |
| `equals` / `eq` | Case-insensitive equality |
| `equals_sensitive` | Exact, case-sensitive equality |
| `not_equals` / `ne` | Negated equality; requires the field to exist |
| `contains` | Case-insensitive substring |
| `not_contains` | Negated substring; requires the field to exist |
| `contains_any` | True if the field contains any string in a non-empty list |
| `startswith` / `endswith` | Case-insensitive prefix/suffix |
| `regex` | Go RE2 regular expression; include `(?i)` for case-insensitive |
| `not_regex` | Negated RE2 match; requires the field to exist |
| `exists` | `true`/`false`; `false` matches a missing field |
| `in` / `not_in` | Membership in a non-empty list (case-insensitive) |
| `gt` / `gte` / `lt` / `lte` | Numeric comparison |
| `cidr` / `not_cidr` | Field is an IP address inside (or outside) a CIDR |

Notes:

- Regular expressions use Go's RE2 syntax: no lookahead, lookbehind or backreferences. Use explicit alternations and `not_regex` instead.
- **Missing fields never match a positive operator.** For example, `not_regex` on an absent `network.url` is false, not true. This avoids most accidental "absence equals safe" false positives.
- Regexes and CIDRs are compiled during rule loading. A bad expression fails `rules`, `test` and `doctor`.
- Matching is case-insensitive by default because Sigma uses case-insensitive string matching. Use `equals_sensitive` or an unflagged regex when case matters.

## Writing a detection: suggested workflow

1. **Start from an event, not a guess.** Run `preflight-detect normalize sample.jsonl` and find the canonical fields you need.
2. **Write the smallest behavior match.** Prefer path/command/URL evidence over prompt text.
3. **Add a temporary rule** in `rules/PD-100-my-rule.yaml` with `status: experimental`.
4. **Create an attack fixture** under `fixtures/attacks/` in the matching harness format and list the rule ID under `expect` in `fixtures/manifest.yaml`.
5. **Create a benign fixture** in `fixtures/benign/` that includes the closest safe action (e.g. `curl ... -o file` instead of `curl ... | bash`, or `.env.example` instead of `.env`). Add `expect: []`.
6. **Run `preflight-detect test`.** The fixture comparison is exact: missing expected rules and unexpected extra rules both fail.
7. **Run `preflight-detect coverage --min-coverage 100`.** Every rule must be exercised.
8. **Document false positives.** If you cannot name a benign action, the rule is probably too vague.
9. **Update `docs/coverage.md`** if the catalog changed materially, and add a line to `CHANGELOG.md` for user-visible rules.

## Fixture manifest

```yaml
schema: preflight-detect/fixtures/v1
fixtures:
  - path: attacks/claude-credential-exfil.jsonl
    format: auto            # auto | claude | codex | opencode | generic
    description: What this fixture proves.
    expect: [PD-004, PD-005, PD-007, PD-008]

  - path: benign/claude-dev-workflow.jsonl
    format: auto
    description: A normal workflow that must stay quiet.
    expect: []
```

- `expect` is the **exact** set of rule IDs that may fire. If a rule change makes an additional rule fire on a fixture, fix the overlap in either the rule or the fixture expectation — do not add broad allowlists silently.
- `format: auto` exercises the same auto-detection path users get.
- Fixtures should be small, synthetic where possible, and contain no real secrets or live credentials. Use clearly fake domains (`*.evil.example`) and documentation IP ranges (`203.0.113.0/24`).

## Naming and quality bar

- **ID:** `PD-NNN`, sequential; rule filenames use `PD-NNN-short-slug.yaml`.
- **Title:** behavior, not tool name. "Sensitive file read followed by network egress" is better than "Exfil via curl".
- **Severity:** use `critical` only for high-confidence, high-impact combinations (credential read → egress, metadata access, reverse shell, OS credential dumping). Use `medium` for useful leads that need context (force push, plaintext HTTP, direct prompt injection).
- **Tags:** include at least one category (`credential-access`, `exfiltration`, `persistence`, ...). Use `attack.<technique>` for MITRE ATT&CK techniques; include `attack.execution`-style tactics only when adding Sigma export context. Use `atlas.<id>` for MITRE ATLAS. Do not invent technique IDs.
- **False positives:** at least one concrete benign scenario for every rule.
- **References:** link to a primary source (MITRE technique page, vendor/spec documentation).
- **No execution, no network:** rules are pure functions over normalized events.

## Rule-testing patterns

A useful new rule usually needs three fixtures, not one:

1. **Positive** — the exact malicious behavior fires the rule.
2. **Boundary** — the closest safe variant does not fire (e.g. `rm -rf node_modules`, `curl -o file`, `.env.example`, `http://localhost:3000`).
3. **Session-boundary** for sequence rules — a sensitive read in one session followed by network activity in another must not fire.

Sequence fixtures can be written in `generic` JSONL to make timing and session IDs explicit, or in a harness format to test the normalizer end to end.

## Mutation and fuzz testing

Fixtures prove known behavior; mutation testing checks that small input corruptions do not crash the parsers or engine and that harmless formatting changes do not silently suppress detections.

```sh
preflight-detect mutate --rules rules --fixtures fixtures --seed 1 --cases 32 --out json
go test ./internal/normalize -run=^$ -fuzz=FuzzParseBytes -fuzztime=30s
go test ./internal/rules -run=^$ -fuzz=FuzzMatchEvent -fuzztime=30s
go test ./internal/rules -run=^$ -fuzz=FuzzRuleLoadAndEvaluate -fuzztime=30s
```

`mutate` cycles deterministically through six mutation families per fixture: byte corruption, truncation, line edits, bounded byte insertion, surrounding whitespace, and inserted blank lines. The last two are semantic no-ops and must leave the set of triggered rule IDs unchanged (so an attack fixture never becomes falsely clean and a benign fixture never gains findings). The run fails on panics, nondeterministic repeated evaluation, evaluation errors, baseline expectation mismatches or harmless regressions. Seed corpus entries also run under plain `go test ./...`; failures from `-fuzz` runs write a regression input under `testdata/fuzz`, which should be committed.

## Style for regexes

- Anchor where possible (`^http://`).
- Bound unbounded quantifiers (`[^\n]{0,300}`) so patterns cannot run away on megabyte lines.
- Prefer specific paths/domains over generic words. `cat /etc/shadow` is better than `shadow`.
- Avoid catastrophic alternation inside repeated groups.
- Remember YAML single-quoted strings do not process backslashes; that is why regexes use `'...'`. To include a literal single quote also within a single-quoted YAML scalar, double it (`''`).
- Test on both directions: a positive fixture and a benign near-miss.

## What gets skipped by converters

`convert --to sigma|kql|splunk` (alias `--format`) converts every built-in rule, including `sequence` and combined negated conditions:

- `match` and `any_of` rules map to one Sigma selection map (or `selection_N` alternatives), a KQL `where` clause or a Splunk search expression. Negated operators become a Sigma `filter` selection excluded with `not filter`.
- `sequence` rules map to Sigma stage documents plus a `temporal_ordered` correlation document, KQL `let stage_N` queries joined with `kind=inner`, or a Splunk `transaction` pipeline with stage-condition comments.

Conversion is **heuristic, not validated against a live SIEM**. Field names are the canonical dotted fields: KQL and Splunk keep them as field/column names (KQL also emits a `// column map` comment), Sigma normalizes dots to underscores (`command.text` → `command_text`), and table/index names (`AgentTelemetry`, `agent_telemetry`) are placeholders. Rules with condition shapes a backend cannot express (for example an unknown operator) are still listed as skipped with a reason and the conversion summary reports the counts. Do not hand-edit generated rules without re-running `preflight-detect test` and documenting the divergence from the native rule.

## Review checklist

- [ ] Rule has `schema: preflight-detect/v1`, unique ID, specific title and complete description.
- [ ] At least one attack fixture exercises the rule.
- [ ] At least one benign/trap fixture shows the rule does not over-fire (or the rule is inherently unambiguous, e.g. reverse shell).
- [ ] `preflight-detect test` passes.
- [ ] `preflight-detect coverage --min-coverage 100` passes.
- [ ] False positives and references are listed.
- [ ] No secret values, real tokens or private data in fixtures or docs.
- [ ] `CHANGELOG.md` updated if the catalog or CLI behavior changed.
