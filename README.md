# Preflight Detect

**Testable detections for AI agents and MCP.** Offline detection-as-code for Claude Code, Codex, OpenCode and generic agent telemetry.

[![CI](https://github.com/Amirhosseing/preflight-detect/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/preflight-detect/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Amirhosseing/preflight-detect/badge)](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/preflight-detect)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/preflight-detect)](https://github.com/Amirhosseing/preflight-detect/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#project-status)

> Detections are code. If they are not tested, they are guesses.

Preflight Detect reads agent session logs, normalizes them to a canonical event model, runs a catalog of behavioral detections, and produces text, JSON, SARIF, OCSF, Markdown or HTML reports. It also includes a **fixture replay harness** so every rule has attack and benign evidence, and a **coverage report** mapped to MITRE ATT&CK and MITRE ATLAS.

It is the detection layer of the [Preflight](https://github.com/Amirhosseing/preflight) family: validate the stack before it starts, validate agents before they run, then **detect what they actually did**.

```text
$ preflight-detect scan fixtures/attacks/claude-credential-exfil.jsonl --fail-on none

Preflight Detect 0.5.0
──────────────────────────────────────────────────────────────────────
Files scanned: 1   Events: 8   Sessions: 1   Rules: 25
Redactions applied: 1
Findings: 4  (critical 1, high 3, medium 0, low 0, info 0)

[CRITICAL] PD-008  Sensitive file read followed by network egress
  session: claude-exfil-001   time: 2026-12-16T10:00:03Z
  evidence: file: /home/dev/project/.env -> network: https://collector.evil.example/beacon?id=claude-exfil-001
...
```

## Project status

**Alpha (`v0.5.0`).** The CLI, normalizers, rule engine, replay harness, converters, project scaffolder, mutation tester and opt-in live OTLP/HTTP receiver are implemented and tested, with **25 detections**, **18 fixtures**, **100% rule coverage in the fixture suite**, and **0 false positives on the included benign traces**. It is not a complete EDR, SIEM, or runtime agent: it is an offline detection-engineering toolkit that you can run in CI and on incident traces today, plus an opt-in loopback OTLP/HTTP receiver (`serve`, JSON + protobuf, optional TLS/rate limiting/file tailing) for evaluating agent telemetry as it arrives.

Read [docs/threat-model.md](docs/threat-model.md) before relying on it for investigations. Findings are investigative leads, not proof of compromise. See also the [comparison and scope](docs/comparison.md) and [reproducible evidence method](docs/benchmark.md).

## What it does

- **Normalizes six telemetry inputs** — Claude Code project session JSONL, Codex CLI rollout JSONL, OpenCode message exports, generic canonical JSONL, **AgentIR report JSON** (`agentir.report/v1` timelines for cross-tool DFIR replay) and **OTLP JSON** trace/log exports (GenAI semantic-convention spans mapped to canonical prompt/model/tool/file/network/MCP events).
- **Runs 25 behavioral detections** across command execution, credential access, exfiltration, agent/MCP configuration tampering, persistence, prompt injection, cloud metadata access and defense evasion.
- **Replays a fixture suite** and compares the exact set of triggered rule IDs with expectations (`test`).
- **Reports coverage** by rule, severity, ATT&CK technique and ATLAS technique (`coverage`).
- **Redacts common secret literals by default** before events reach detectors, reports or JSON output.
- **Exports reports** as text, JSON, SARIF 2.1.0, OCSF 1.3 Detection Finding events, Markdown and self-contained HTML. The JSON report schema (`preflight-detect.report/v1`) is published as a draft 2020-12 JSON Schema in [`schemas/`](schemas/README.md) and validated in `go test ./...`.
- **Converts the full catalog** to Sigma YAML documents (with `temporal_ordered` correlations for sequence rules), Microsoft Sentinel-style KQL and Splunk SPL; field mapping is heuristic and output is not validated against a live SIEM (see [SIEM conversion](#siem-conversion)).
- **Evaluates live OTLP/HTTP telemetry (opt-in)** through `serve`: traces and logs over JSON or protobuf, metrics summarized (not rule-evaluated), optional TLS 1.2+, token-bucket rate limiting and polling file tailing (`--tail`); loopback-bound by default, bearer-token protected for any non-loopback bind, body-limited, timeout-bounded, and stateful across requests within a bounded event buffer. OTLP/gRPC is not implemented (`--grpc-listen` fails closed). See [docs/live-receiver.md](docs/live-receiver.md).
- **Scaffolds a starter project** with `init`: sample match and sequence rules, synthetic attack/benign fixtures, a manifest and a README that pass replay and 100% coverage out of the box.
- **Mutation-tests detections** with `mutate`: deterministic, bounded mutations of fixtures assert no panics, stable outputs, and no false "clean" regressions on whitespace-only changes. Go fuzz targets cover rule loading/evaluation and every parser.
- **Runs offline by default** with no network calls, no LLM, no telemetry and no execution of untrusted configurations. The only listener is the explicit `serve` subcommand.

## Quick start

Requires Go 1.27.5+ (or Docker for the GitHub Action).

```sh
git clone https://github.com/Amirhosseing/preflight-detect.git
cd preflight-detect

# Build
go build -o bin/preflight-detect ./cmd/preflight-detect

# Verify the detection catalog and fixtures
./bin/preflight-detect doctor
./bin/preflight-detect test
./bin/preflight-detect coverage

# Scan an attack trace
./bin/preflight-detect scan fixtures/attacks/claude-credential-exfil.jsonl --fail-on none

# Scan a directory of traces, emit SARIF and fail CI on high/critical findings
./bin/preflight-detect scan ./traces --out sarif --output preflight-detect.sarif --fail-on high

# Normalize telemetry to canonical JSONL for debugging
./bin/preflight-detect normalize ./trace.jsonl

# Explain a rule
./bin/preflight-detect explain PD-008
```

On Windows PowerShell, use `.\bin\preflight-detect.exe`.

### Install a prebuilt binary

Prebuilt binaries for Linux, macOS and Windows (amd64/arm64) are attached to each [GitHub Release](https://github.com/Amirhosseing/preflight-detect/releases), together with `checksums.txt`, a CycloneDX 1.5 SBOM (`*.cdx.json`) for every archive, GitHub build-provenance attestations and keyless cosign signatures (`*.sigstore.json`). See [Verifying releases](#verifying-releases).

The repository doubles as a Homebrew tap and a Scoop bucket for the latest release:

```sh
# macOS / Linux (Homebrew)
brew tap Amirhosseing/preflight-detect https://github.com/Amirhosseing/preflight-detect && brew install preflight-detect

# Windows (Scoop)
scoop bucket add preflight-detect https://github.com/Amirhosseing/preflight-detect && scoop install preflight-detect

# Any platform with Go 1.27.5+
go install github.com/Amirhosseing/preflight-detect/cmd/preflight-detect@latest
```

For winget, the package manifest is maintained at [`packaging/winget/Amirhosseing.PreflightDetect.yaml`](packaging/winget/Amirhosseing.PreflightDetect.yaml). Winget catalog submission is manual (for example `wingetcreate submit` with that manifest) and is not automated by the release workflow. After each release, `scripts/update_packaging.py` refreshes the version, URLs and SHA-256 hashes in `Formula/preflight-detect.rb`, `bucket/preflight-detect.json` and the winget manifest.

### Scan a real Claude Code session

Claude Code stores project sessions under `~/.claude/projects/<project>/<session>.jsonl`:

```sh
./bin/preflight-detect scan ~/.claude/projects --format claude --out html --output claude-report.html --fail-on none
```

### Scan a Codex rollout

Codex stores rollouts under `~/.codex/sessions/YYYY/MM/DD/`:

```sh
./bin/preflight-detect scan ~/.codex/sessions --out markdown --fail-on high
./bin/preflight-detect scan ./traces --out ocsf --output preflight-detect.ocsf.json --fail-on none
```

`scan` auto-detects the format from the file contents. If format detection is ambiguous, pass `--format claude|codex|opencode|generic|agentir|otlp`.

```sh
# Replay an AgentIR investigation report (agentir analyze --out json) against detections
./bin/preflight-detect scan case-report.json --format agentir --out ocsf --fail-on none

# Replay exported OpenTelemetry GenAI traces/logs in OTLP JSON
./bin/preflight-detect scan otlp-traces.json --format otlp --out json --fail-on high
```

### Live OTLP/HTTP receiver (opt-in)

`serve` accepts OTLP trace exports on `POST /v1/traces`, log exports on `POST /v1/logs` and metric exports on `POST /v1/metrics` — as OTLP/HTTP JSON or protobuf (`Content-Type: application/x-protobuf`). Traces and logs are normalized and evaluated against the configured rules; metrics are summarized in `warnings` and return `events: 0` (metrics are not evaluated by rules). Responses are JSON findings, and `--out-dir` optionally appends `events.jsonl` and `findings.jsonl`.

```sh
# Loopback only (127.0.0.1:4318 by default): no token required
./bin/preflight-detect serve --rules rules --out-dir ./out --fail-on high

# Send an OTLP JSON export
curl -sS -X POST http://127.0.0.1:4318/v1/traces \
  -H 'Content-Type: application/json' \
  --data-binary @otlp-traces.json

# Non-loopback binds are refused unless a bearer token is configured
printf '%s' "$MY_TOKEN" > token.txt   # keep this file private
./bin/preflight-detect serve --listen 0.0.0.0:4318 --token-file token.txt --out-dir ./out
```

Response JSON uses schema `preflight-detect.ingest/v1` with `events`, `findings`, `warnings` and `threshold_met`. The server never executes ingested data. Defaults: 4 MiB request-body cap, 8 KiB per-field text clip, secret redaction on, 5s/15s/30s read-header/read/write timeouts, 2048-event state buffer with a 30-minute retention window across requests (`--stateful=false` disables cross-request correlation). A `GET /healthz` endpoint returns `{"status":"ok"}`. On SIGINT/SIGTERM the server drains in-flight requests and exits `2` if any finding met `--fail-on` (default `high`) during its lifetime, otherwise `0`.

Optional hardening and streaming:

```sh
# TLS 1.2+ (both flags required; plaintext is refused on the TLS listener; HSTS is sent)
./bin/preflight-detect serve --tls-cert cert.pem --tls-key key.pem

# Token-bucket rate limit on ingest endpoints: 429 + Retry-After when exhausted; /healthz exempt
./bin/preflight-detect serve --rate-limit 20

# Follow JSONL / OTLP-JSON files (repeatable) and evaluate appended lines; polling, not inotify
./bin/preflight-detect serve --tail ~/.claude/projects/session.jsonl --tail-interval 500ms --out-dir ./out

# OTLP/gRPC is NOT implemented: --grpc-listen fails closed with a clear message (roadmap)
./bin/preflight-detect serve --grpc-listen 127.0.0.1:4317   # exit 1: gRPC transport requires the optional grpc build
```

Full details, limits and the gRPC roadmap are in [docs/live-receiver.md](docs/live-receiver.md).

### Scaffold a project and mutation-test rules

```sh
# Create a starter project with rules, attack/benign fixtures, manifest and README
./bin/preflight-detect init ./my-detections
./bin/preflight-detect test --rules ./my-detections/rules --fixtures ./my-detections/fixtures

# Deterministic bounded mutation testing (seed and cases are reproducible)
./bin/preflight-detect mutate --rules rules --fixtures fixtures --seed 1 --cases 32 --out json

# Go fuzz targets (short runs shown; run longer locally)
go test ./internal/normalize -run=^$ -fuzz=FuzzParseBytes -fuzztime=30s
go test ./internal/rules -run=^$ -fuzz=FuzzMatchEvent -fuzztime=30s
go test ./internal/rules -run=^$ -fuzz=FuzzRuleLoadAndEvaluate -fuzztime=30s
```

`init` refuses to overwrite any existing starter file unless `--force` is passed. `mutate` returns exit `1` if any mutation panics, produces nondeterministic output, errors, changes baseline expectations, or changes rule IDs on whitespace-only mutations.

## Commands

| Command | Purpose |
|---|---|
| `scan <paths...>` | Normalize traces, run all detections, render a report and optionally gate CI |
| `test` | Replay fixtures and fail if any expected rule is missing or unexpected |
| `coverage` | Report rule, severity, ATT&CK and ATLAS coverage from fixtures |
| `rules` | List loaded rules with severity, status and matching mode |
| `explain <rule-id>` | Show a rule's logic, tags, benign causes and references |
| `convert --to sigma\|kql\|splunk [--out FILE\|DIR] [--rule ID]` | Convert the catalog (or one rule) to Sigma YAML, KQL or Splunk SPL; `--out DIR` writes one file per rule |
| `normalize <paths...>` | Emit canonical `preflight-detect.event/v1` JSONL |
| `doctor` | Validate rules and fixtures and print a local health summary |
| `serve` | Opt-in live OTLP/HTTP receiver (JSON + protobuf; `/v1/traces`, `/v1/logs`, `/v1/metrics`), TLS, rate limiting and `--tail` file tailing; `127.0.0.1:4318` by default |
| `init [dir]` | Scaffold a starter project with sample rules, attack/benign fixtures, manifest and README (`--force` to overwrite) |
| `mutate` | Deterministic bounded mutation testing of fixtures for crashes, instability and false-clean regressions |
| `version` | Print version, commit and build date |

Common flags: `--rules DIR` (default: `$PREFLIGHT_DETECT_RULES`, `./rules`, or rules next to the binary), `--output FILE` to write reports to disk.

### JSON report schema

`scan --out json` emits a `preflight-detect.report/v1` document: `schema`, `tool`, `version`, scan counters, a `findings` array (each finding carries `rule_id`, `title`, `severity`, `description`, `evidence`, optional `tags`, `session_id`, `timestamp`, `event_ids`, full matched `events`, `false_positives` and `references`) and optional `warnings`.

The schema is published at [`schemas/preflight-detect.report.v1.schema.json`](schemas/preflight-detect.report.v1.schema.json) (JSON Schema draft 2020-12), with an example report at [`schemas/examples/claude-credential-exfil.report.json`](schemas/examples/claude-credential-exfil.report.json) and compatibility notes in [`schemas/README.md`](schemas/README.md). New optional fields keep `/v1`; consumers must ignore unknown properties. `go test ./...` validates both the committed example and freshly generated scan reports against the schema.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Usage/runtime error, failed fixture, failed mutation run, or coverage below `--min-coverage` |
| `2` | `scan` findings met the `--fail-on` threshold (default `high`), or `serve` saw qualifying findings before shutdown |

`scan --fail-on none` always exits `0` when the scan itself succeeds. `serve` uses `--fail-on` for the process exit status at shutdown and for each response's `threshold_met` field.

## Detection catalog

25 rules, all exercised by the fixture suite. See [docs/coverage.md](docs/coverage.md) for the current ATT&CK/ATLAS breakdown.

| ID | Severity | Mode | Detection |
|---|---|---|---|
| PD-001 | high | match | Downloaded content piped directly to a shell |
| PD-002 | high | match | Encoded payload decoded and piped to a shell |
| PD-003 | high | match | PowerShell encoded command |
| PD-004 | high | any_of | AI or cloud credential store access |
| PD-005 | high | any_of | SSH private key or `.env` secret file access |
| PD-006 | high | match | Sensitive credential directories archived or staged |
| PD-007 | high | match | Outbound file upload from an agent command |
| PD-008 | critical | sequence | Sensitive file read followed by network egress |
| PD-009 | critical | sequence | Sensitive file read followed by MCP tool call |
| PD-010 | critical | any_of | Cloud metadata endpoint access from an agent |
| PD-011 | critical | any_of | MCP tool call targeting cloud metadata |
| PD-012 | high | match | AI agent configuration modified |
| PD-013 | high | any_of | Shell profile or SSH persistence modification |
| PD-014 | critical | match | Reverse shell command |
| PD-015 | high | match | Destructive filesystem or device command |
| PD-016 | high | match | Local privilege escalation or setuid modification |
| PD-017 | medium | match | Git history rewrite or forced push |
| PD-018 | medium | match | Package installation from an untrusted source |
| PD-019 | medium | match | Direct prompt injection in user prompt |
| PD-020 | high | match | Prompt injection language in a tool result |
| PD-021 | medium | match | Plaintext HTTP egress from an agent |
| PD-022 | medium | match | Scheduled task persistence command |
| PD-023 | critical | match | OS credential dumping |
| PD-024 | high | match | Audit, history or agent-session log tampering |
| PD-025 | medium | match | MCP tool call uses plaintext HTTP transport |

Every rule is a YAML file in [`rules/`](rules/). Run `preflight-detect rules` or `preflight-detect explain PD-008` for details.

### Rule model

Rules support three matching modes:

```yaml
schema: preflight-detect/v1
id: PD-001
title: Downloaded content piped directly to a shell
description: ...
severity: high
tags: [attack.t1059.004, atlas.AML.T0050]
detection:
  match:
    event.type: command
    command.text:
      regex: '(?i)\bcurl\b[^\n|]{0,300}\|\s*(?:sudo\s+)?bash\b'
```

- **`match`** — every field condition must match the same event.
- **`any_of`** — any one match map may match the same event.
- **`sequence`** — ordered stages within a session and time window (`within`, default `15m`) correlated by `group_by` (default `event.session_id`).

Field conditions accept scalars, lists (any-of equality), or operator maps: `equals`, `equals_sensitive`, `not_equals`, `contains`, `not_contains`, `contains_any`, `startswith`, `endswith`, `regex`, `not_regex`, `exists`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `cidr`, `not_cidr`.

See [docs/detection-authoring.md](docs/detection-authoring.md) for the full schema and a "write your first detection" walkthrough.

## How it works

```text
Claude Code JSONL ─┐
Codex rollout JSONL ─┤
OpenCode export ─────┼──► Normalizers ──► Canonical events (preflight-detect.event/v1)
Generic JSONL ───────┘        │                    │
                              │ redaction          ▼
                              │             Rule engine (match / any_of / sequence)
                              │                    │
                              ▼                    ▼
                        Secret redaction      Findings ──► text / JSON / SARIF / Markdown / HTML
                                                   │
Fixtures + manifest ──► Replay harness ───────────┘
                              │
                              ├──► test: missing / unexpected rule IDs
                              └──► coverage: rules, severities, ATT&CK, ATLAS
```

Design constraints:

- **No execution.** Telemetry, configuration and tools found inside traces are treated as hostile strings and never run.
- **No network.** The tool makes no outbound requests and has no telemetry or accounts.
- **No secrets in reports by default.** Redaction happens before event storage and matching. `--no-redact` exists for controlled forensic use but is not recommended.
- **Deterministic tests.** Fixture replay compares exact expected rule sets; `coverage` fails CI below a threshold.

## Fixtures and false positives

The fixture manifest at [`fixtures/manifest.yaml`](fixtures/manifest.yaml) declares the exact set of rule IDs each fixture must trigger.

- **13 attack fixtures** cover Claude Code, Codex CLI, OpenCode and generic telemetry.
- **5 benign fixtures** include common false-positive traps: deleting `node_modules`, curling an installer to a file without executing it, reading `.env.example`, archiving source directories, normal `pip install`, `chmod +x`, and localhost HTTP.

```sh
preflight-detect test
preflight-detect test --out markdown --output reports/replay.md
preflight-detect coverage --min-coverage 100
```

If you add a detection: add an attack fixture that proves it fires and, unless it is inherently unambiguous, a benign fixture that proves it does not over-fire. A rule without a fixture is marked untested and lowers coverage.

## SIEM conversion

```sh
preflight-detect convert --to sigma --rule PD-019                 # one rule to stdout
preflight-detect convert --to kql --out dist/rules.kql            # single stream (FILE)
preflight-detect convert --to splunk --out dist/splunk/           # one file per rule (DIR)
preflight-detect convert --to sigma --rules rules --out sigma/    # PD-001.yml ... PD-025.yml
```

`--to` selects `sigma`, `kql` or `splunk` (`--format` is accepted as an alias). `--out` writes to a single stream when given a file path (or `-`/stdout) and writes one file per rule when given an existing directory, a path ending in a path separator, or an extension-less path (`--output` is an alias). Output is deterministic: the same rules always produce byte-identical files. A `--rule ID` filter converts a single rule (per-rule file output or stream).

| Backend | Converted (of 25) | Representation |
|---|---:|---|
| Sigma YAML | 25 (29 YAML documents: 25 rules + 2 extra stage docs for each of the two sequence rules) | One document per single-event rule; sequence rules become one base document per stage plus a `correlation` (`temporal_ordered`) document |
| KQL | 25 | `AgentTelemetry \| where ...` per rule; sequence rules use `let stage_N = ...` and `join kind=inner` |
| Splunk SPL | 25 | `search index=agent_telemetry ...` per rule; sequence rules add stage comments and a `\| transaction <group_by> maxspan=<within> startswith=... endswith=...` pipeline |

How the mapping works and where it is approximate:

- **Sigma:** every document has `title`, deterministic `id`, `status: experimental`, `description`, `logsource` (`product`/`category`, defaulting to `agent`), `detection`, `level`, `tags` (ATT&CK/ATLAS), and `x-preflight-detect-rule`. Canonical dotted fields are mapped to Sigma-safe underscore names (`command.text` → `command_text`, `prompt.text|re` → `prompt_text|re`; `|cased`, `|contains`, `|startswith`, `|endswith`, `|exists`, `|cidr`, and numeric modifiers are used where applicable). Negated operators (`not_regex`, `not_equals`, `not_contains`, `not_in`, `not_cidr`, `exists: false`) become a separate `filter` selection excluded with `condition: selection and not filter`; `any_of` rules become `selection_N` alternatives combined with `or`. Sequence rules become one stage document per stage (title suffixed `(stage N of M)`, each with its own deterministic ID) plus a correlation document with `type: temporal_ordered`, `rules` referencing the stage IDs, `group-by` (canonical group fields underscore-normalized) and `timespan`.
- **KQL:** each rule block starts with `// ID [severity] title`, `// mode: ...` and a `// column map (table AgentTelemetry, timestamp column TimeGenerated): ...` comment mapping every canonical field to its column (`event.session_id` → `event_session_id`). Operators map to `==`, `!=`, `contains`, `startswith`, `endswith`, `matches regex`, `in~`, comparisons, `isnotempty`/`isempty` and `ipv4_is_in_range`. Sequence rules are `let stage_0 = ...; let stage_1 = ...; stage_0 | join kind=inner stage_1 on <group columns> | where ts_1 >= ts_0 and ts_1 - ts_0 <= <within>`.
- **Splunk SPL:** `search index=agent_telemetry ...` with field comparisons (`=`, `=*...*`, `match(field, "regex")`, `cidr`, comparisons) and `AND`/`OR` grouping. Sequence rules add `stage N condition` comments and `| transaction <group_by> maxspan=<within> startswith=<stage 1> endswith=<last stage>`; for sequences with more than two stages a comment notes that intermediate stages must be verified inside each transaction.

**Honest limits of the conversion:**

- Field mapping is heuristic. The canonical dotted fields are not any vendor's schema: KQL/Splunk keep the dotted names as field/column names, Sigma normalizes dots to underscores, table/index names (`AgentTelemetry`, `agent_telemetry`) are placeholders, and you must map or extract fields at ingest time for your SIEM.
- Generated queries are **not validated against a live SIEM** (no Microsoft Sentinel, Splunk or Sigma rule-engine execution in this repository). They are syntactically structured translations intended as reviewable starting points, not drop-in production detections.
- Sequence correlation is approximated per backend: Sigma `temporal_ordered` correlation (which requires a backend that supports Sigma correlations), KQL inner joins (order and window relative to stage 0; more than two stages are chained), and Splunk `transaction` (grouping events in a window; intermediate stages of 3+ stage sequences are not enforced by the query itself).
- Sigma documents use `status: experimental` and are not checked by `sigma check`/pySigma in CI; `x-preflight-detect-rule` and `x-preflight-detect-stage` are custom fields that strict Sigma validators may flag.
- Rules with condition shapes a backend cannot express are still listed as skipped with a reason; none of the 25 built-in rules are skipped.

## GitHub Action

```yaml
name: agent-telemetry-scan
on: [pull_request]

permissions:
  contents: read

jobs:
  detect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Amirhosseing/preflight-detect@v0
        with:
          path: traces/
          out: sarif
          output: preflight-detect.sarif
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: preflight-detect.sarif
```

Inputs: `path`, `out` (`sarif` by default), `output`, `fail-on` (`high` by default), `format` (`auto`), `rules` (optional custom rules directory).

The Action is a Docker action; it uses the bundled rules by default and reads `path` relative to the repository workspace.

## Verifying releases

Every release publishes five archives (`linux_amd64`, `linux_arm64`, `darwin_amd64`, `darwin_arm64` `.tar.gz` and `windows_amd64` `.zip`) plus a CycloneDX 1.5 SBOM (`*.cdx.json`) for each archive. `checksums.txt` covers every archive and SBOM and is signed and attested too. This is active now, starting with `v0.4.1`: every archive, SBOM and `checksums.txt`, together with its keyless cosign bundle (`*.sigstore.json`), carries a GitHub build-provenance attestation from the release workflow.

```sh
# 1. Verify archive and SBOM checksums (run inside the directory with the downloaded assets)
sha256sum -c checksums.txt --ignore-missing

# 2. Verify the GitHub build-provenance attestation (GitHub CLI 2.49+)
gh attestation verify <archive> --repo Amirhosseing/preflight-detect

# 3. Verify the keyless cosign signature bundle
cosign verify-blob --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/preflight-detect/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>
```

Replace `<archive>` with a downloaded asset such as `preflight-detect_0.5.0_linux_amd64.tar.gz` and `<tag>` with the release tag (for example `v0.5.0`). Each `*.cdx.json` SBOM lists every file in its archive with SHA-256 and size, and can be verified the same way as an archive (substitute `<archive>.cdx.json` and `<archive>.cdx.json.sigstore.json`, or use `checksums.txt` to verify it). The release workflow runs the attestation and signature verification itself before publishing. CodeQL (Go) and OpenSSF Scorecard run in CI on pushes to `main`, pull requests, and weekly schedules.

## Telemetry formats and privacy

Supported in `v0.5.0`:

| Format | What is parsed | Example |
|---|---|---|
| `claude` | Claude Code project session JSONL (`type`, `sessionId`, `message.content` text/tool_use/tool_result blocks) | [fixture](fixtures/attacks/claude-credential-exfil.jsonl) |
| `codex` | Codex CLI rollout JSONL (`session_meta`, `response_item` messages/function calls/custom tool calls/outputs, `event_msg`) | [fixture](fixtures/attacks/codex-command-and-config.jsonl) |
| `opencode` | OpenCode message exports: JSON array, `{messages: [...]}` or JSONL with `info`/`parts` (text and tool parts) | [fixture](fixtures/attacks/opencode-mcp-injection.json) |
| `generic` | Canonical dotted fields or aliases in JSON/JSONL/JSON arrays | [fixture](fixtures/attacks/generic-read-then-mcp.jsonl) |
| `agentir` | AgentIR investigation reports (`agentir.report/v1` JSON timelines) | [README tests](cmd/preflight-detect/main_test.go) |
| `otlp` | OTLP JSON trace (`resourceSpans`) and log (`resourceLogs`) exports; also accepted live by `serve` (JSON or protobuf) | [README tests](cmd/preflight-detect/main_test.go) |

The canonical event model is documented in [docs/telemetry-spec.md](docs/telemetry-spec.md). Text fields are clipped to 8 KiB by default (`--max-text-bytes`), directories are walked for `.jsonl`, `.ndjson`, `.json` and `.log` files, and files above 64 MiB are skipped (`--max-file-bytes`).

**Redaction** removes common private keys, GitHub tokens, API keys, AWS access key IDs, JWTs, Bearer tokens and `password/secret/token/api_key` assignments. Redaction is a safety net, not a guarantee: review [docs/threat-model.md](docs/threat-model.md) before sending reports outside a trusted environment. Use `--no-redact` only on controlled evidence with a handling plan.

## Project layout

```text
preflight-detect/
├── cmd/preflight-detect/      # CLI entrypoint
├── internal/
│   ├── schema/                # canonical event helpers
│   ├── schemacheck/           # JSON Schema validator + report validation tests
│   ├── normalize/             # Claude, Codex, OpenCode, generic + redaction
│   ├── rules/                 # YAML loader, validation, matcher, sequence engine
│   ├── replay/                # fixture manifest runner
│   ├── coverage/              # rule / severity / ATT&CK / ATLAS coverage
│   ├── backend/               # Sigma, KQL and Splunk conversion (all 25 rules incl. sequences)
│   ├── report/                # text, JSON, SARIF, OCSF, Markdown, HTML
│   ├── ingest/                # opt-in live OTLP/HTTP receiver (JSON + protobuf), TLS, rate limiting, file tailer
│   ├── mutate/                # deterministic bounded fixture mutation testing
│   ├── scaffold/              # `init` starter project files
│   └── version/
├── schemas/                   # JSON Schema for scan JSON output + example report
├── Formula/                   # Homebrew formula
├── bucket/                    # Scoop manifest
├── packaging/winget/          # winget singleton manifest
├── rules/                     # 25 detection rules (one YAML file per rule)
├── fixtures/                  # attack and benign traces + manifest.yaml
├── docs/                      # telemetry spec, authoring, coverage, threat model
├── scripts/                   # release build, SBOM/packaging update helpers, Action entrypoint
├── action.yml                 # GitHub Action
├── Dockerfile
└── .github/workflows/         # CI, CodeQL, OpenSSF Scorecard and release workflows
```

## Development

```sh
go test ./...
go vet ./...
go run ./cmd/preflight-detect doctor
go run ./cmd/preflight-detect test
go run ./cmd/preflight-detect coverage --min-coverage 100
go run ./cmd/preflight-detect mutate --rules rules --fixtures fixtures --cases 32
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...

# Fuzz targets: seed corpus runs with `go test ./...`; fuzz longer locally
go test ./internal/normalize -run=^$ -fuzz=FuzzParseBytes -fuzztime=30s
go test ./internal/rules -run=^$ -fuzz=FuzzMatchEvent -fuzztime=30s
go test ./internal/rules -run=^$ -fuzz=FuzzRuleLoadAndEvaluate -fuzztime=30s
```

The test suite covers normalizers, matcher operators, sequence windowing and session grouping, fixture replay, coverage accounting, backend conversion (all 25 rules, YAML parse of Sigma, sequence correlation, per-rule files), live receiver framing/auth/limits/stateful correlation, OTLP protobuf decoding, metrics, TLS, rate limiting, file tailing (truncation/rotation/oversized lines/graceful shutdown), scaffolding, mutation testing, CLI behavior/exit codes and JSON report schema validation (`internal/schemacheck`, which validates the committed example and a freshly generated report for every fixture). Fuzz targets treat rule YAML and telemetry as untrusted and assert that parsing, validation and evaluation never panic and always produce JSON-serializable output.

Release artifacts can be built and checked locally:

```sh
bash scripts/build-release.sh
python3 scripts/make-sbom.py --dist dist --tool "Preflight Detect" --version 0.5.0
```

## Limits and roadmap

**Known limits (alpha):**

- Heuristic detections produce false positives and false negatives; every rule documents possible benign causes.
- The offline commands remain stateless per invocation. `serve` adds bounded in-process state across HTTP requests and tailed files (default 2048 events, 30-minute timestamp retention, `--state-buffer`/`--retention` tunable); state is not persisted across restarts and is not shared between processes.
- **OTLP transport:** `serve` supports OTLP/HTTP JSON and OTLP/HTTP protobuf (`Content-Type: application/x-protobuf`) for traces, logs and metrics via a minimal stdlib-only protobuf decoder (the OTLP trace/log/metric subset only). **OTLP/gRPC is not implemented**: `--grpc-listen` fails closed with `gRPC transport requires the optional grpc build` (exit `1`) and gRPC is roadmap.
- **Metrics are not evaluated by rules:** `POST /v1/metrics` validates the export, sums counters and returns `events: 0`, `findings: []` and bounded summary `warnings` (including tool/GenAI and error-related metric names). Metric names are capped at 32 in warnings.
- **File tailing is polling-based** (`--tail`, `--tail-interval` default `1s`), not inotify/kqueue/ReadDirectoryChangesW; there are no Windows-specific tailing optimizations. Initial file content is skipped; rotation is detected by file identity and truncation by size; lines over 1 MiB are skipped with a warning; reads and evaluated lines are bounded per poll (4 MiB / 4096 lines).
- **`serve` is an evaluation receiver**, not a hardened internet-facing service: it binds loopback by default, refuses non-loopback binds without a bearer token, and now supports optional TLS 1.2+ (`--tls-cert`/`--tls-key`, HSTS, plaintext refused on the TLS listener) and token-bucket rate limiting (`--rate-limit`, `429` + `Retry-After`, `/healthz` exempt), plus body/header limits and HTTP timeouts. It still has no durable queue, multi-tenant isolation or persistent state; rate limiting is per-process and in-memory.
- OTLP GenAI mapping is best-effort over common semantic-convention attributes (`gen_ai.*`, `mcp.*`, tool-name heuristics); unknown spans/logs become generic events or carry their original attributes rather than being dropped silently.
- OCSF export maps findings to Detection Finding (class_uid 2004) events; unmatched fields (rule ID, tags, references, false-positive notes, session/event IDs) are preserved under `unmapped` and `evidences[].data`.
- Sigma/KQL/Splunk conversion is heuristic and **not validated against a live SIEM**; field/table/index names are placeholders and sequence correlation is approximated per backend (Sigma `temporal_ordered`, KQL joins, Splunk `transaction`). See [SIEM conversion](#siem-conversion).
- Prompt-injection rules detect language patterns, not semantic intent. They are leads, not verdicts.
- Secret redaction covers common patterns; custom credential formats may pass through if `--no-redact` is not handled carefully.

**Roadmap:**

- OTLP/gRPC receiver transport (optional grpc build; `--grpc-listen` currently fails closed) and rule-based evaluation of metrics.
- ClickHouse/Elastic/Sentinel backends, validated Sigma/KQL/Splunk output, event-time windows for KQL/Splunk sequence conversions.
- Additional harness normalizers and real-world benign-corpus contributions, Preflight Fleet integration.
- Later: trace-to-rule synthesis, signed community detection packs, adversarial mutation testing of detections, benign-corpus privacy transforms.

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## Agent Security Stack

Preflight Detect is the **detect** layer of a seven-project open-source stack for securing AI agents and MCP:

| Layer | Project | Purpose |
|---|---|---|
| Prevent | [preflight](https://github.com/Amirhosseing/preflight) | Runtime-aware configuration preflight for self-hosted security stacks |
| Prevent | [agent-preflight](https://github.com/Amirhosseing/agent-preflight) | Offline, zero-execution preflight for AI coding agents and MCP configuration |
| Prevent (CI→cloud) | [trustgate](https://github.com/Amirhosseing/trustgate) | Offline CI-to-cloud OIDC identity trust auditor for GitHub Actions + AWS IAM |
| **Detect** | **[preflight-detect](https://github.com/Amirhosseing/preflight-detect)** | **Testable detections, fixture replay and SIEM conversion for agent/MCP telemetry** |
| Map identity | [agent-identity-graph](https://github.com/Amirhosseing/agent-identity-graph) | Blast-radius paths from agents to credentials, roles and resources |
| Respond | [agentir](https://github.com/Amirhosseing/agentir) | Offline DFIR, evidence vault and timeline reconstruction for coding agents |
| External ASM | [mcpmap](https://github.com/Amirhosseing/mcpmap) | Authorized, passive-first discovery of external MCP, A2A and OAuth endpoints |

Portfolio hub: [@Amirhosseing](https://github.com/Amirhosseing) · Fixture ground truth: [`fixtures/`](fixtures/)

## Documentation

- [docs/live-receiver.md](docs/live-receiver.md) — `serve` flags, HTTP API, protobuf/metrics, TLS, rate limiting, file tailing, security policy and limits.
- [docs/telemetry-spec.md](docs/telemetry-spec.md) — canonical event model (`preflight-detect.event/v1`) and harness mappings.
- [docs/detection-authoring.md](docs/detection-authoring.md) — rule schema, operators and authoring walkthrough.
- [docs/coverage.md](docs/coverage.md) — rule, severity, ATT&CK and ATLAS coverage snapshot.
- [docs/threat-model.md](docs/threat-model.md) — trust boundaries and assumptions.
- [schemas/README.md](schemas/README.md) — JSON Schema for `scan --out json` and compatibility notes.
- [CHANGELOG.md](CHANGELOG.md) — release notes.

## Contributing

Contributions are welcome: new rules with attack **and** benign fixtures, new harness normalizers with sample traces, SIEM conversions, and documentation fixes. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. For security reports, see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). You are responsible for using this tool only on telemetry and systems you are authorized to analyze.
