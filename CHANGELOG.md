# Changelog

All notable changes to Preflight Detect are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Repository CODEOWNERS, issue/PR templates, CITATION.cff and comparison/benchmark documentation.

## [0.5.0] - 2026-12-27

### Added

- **SIEM conversion export for every built-in rule (Sigma, KQL, Splunk SPL):**
  - `preflight-detect convert --rules DIR --to sigma|kql|splunk [--out FILE|DIR] [--rule ID]` (the previous `--format`/`--output` flags remain as aliases). Output is deterministic. `--out FILE` writes one stream; `--out DIR` (an existing directory, a path ending in a separator, or an extension-less path) writes one file per rule (`PD-001.yml`, `PD-001.kql`, `PD-001.spl`) and a sequence rule's Sigma file contains multiple YAML documents.
  - **Sigma:** YAML documents with `title`, deterministic `id` (UUIDv5-style hash of the native ID), `status: experimental`, `description`, `logsource` (`product`/`category`), `detection`, `level`, `tags` (ATT&CK/ATLAS), `falsepositives`, `references` and `x-preflight-detect-rule`. Canonical dotted fields are mapped to Sigma-safe underscore field names (`command.text` → `command_text`, with modifiers such as `|re`, `|contains`, `|cased`). Negated conditions become a `filter` selection excluded by `condition: selection and not filter`. Sequence rules become one stage document per stage (each with its own deterministic ID) plus a Sigma `correlation` document of type `temporal_ordered` with `group-by` and `timespan`.
  - **KQL:** Microsoft Sentinel-style query text per rule with a header comment, `// column map` comment listing each canonical field → column name, `AgentTelemetry | where ...` clauses (`and` for `match`, `or` for `any_of`), and for sequence rules `let stage_N = ...` queries joined with `kind=inner` plus ordering and window predicates.
  - **Splunk SPL:** `search index=agent_telemetry ...` with field comparisons (`=`, `=*...*`, `match(...)`, `cidr`, etc.) and, for sequence rules, stage-condition comments plus a `| transaction <group_by> maxspan=<within> startswith=<stage 1> endswith=<last stage>` pipeline.
  - All 25 built-in rules convert for all three targets (`skipped: 0`); rules with unsupported condition shapes are still reported as skipped with a reason. Tests parse every Sigma document as YAML and assert converted count equals rule count.
  - **Documented limits:** field mapping is heuristic (canonical dotted fields are kept for KQL/Splunk and underscore-normalized for Sigma; table/index names are placeholders); generated queries are **not validated against a live SIEM**, and correlation semantics are approximations (Sigma `temporal_ordered`, KQL inner joins, Splunk `transaction`) that must be reviewed before deployment. See [README.md](README.md#siem-conversion).
- **OTLP/HTTP protobuf ingestion for `serve`:** `POST /v1/traces`, `/v1/logs` and `/v1/metrics` accept `Content-Type: application/x-protobuf` bodies. A minimal stdlib-only protobuf wire decoder (`internal/ingest/proto.go`) decodes the OTLP trace/log/metric subset (ResourceSpans/ScopeSpans/Span with events, status and attributes; ResourceLogs/ScopeLogs/LogRecord with body and attributes; ResourceMetrics/ScopeMetrics/Metric with Gauge/Sum data points) into the same JSON shape consumed by the existing OTLP normalizer. Bounded by `--max-body-bytes`, a nesting-depth guard, and span/log/metric/attribute count caps. No new Go dependencies.
- **OTLP metrics endpoint:** `POST /v1/metrics` accepts OTLP JSON and protobuf metrics, returns the standard `preflight-detect.ingest/v1` response with `signal: "metrics"`, `events: 0`, `findings: []` and bounded summary `warnings` (data-point/metric counts, summed counters, and highlighted tool/GenAI and error-related metric names). Metrics are **not evaluated by detection rules** and never touch the stateful event buffer.
- **OTLP/gRPC is not implemented:** `serve --grpc-listen` fails closed at startup with `gRPC transport requires the optional grpc build` and exit code `1`; OTLP/gRPC is documented as roadmap.
- **TLS for `serve`:** `--tls-cert` and `--tls-key` (both required together, otherwise startup fails with `invalid TLS configuration: --tls-cert and --tls-key must both be provided`). TLS 1.2 is the minimum version; when TLS is configured the listener is TLS-only and plaintext HTTP requests are refused; responses carry `Strict-Transport-Security: max-age=31536000`.
- **Token-bucket rate limiting for `serve`:** `--rate-limit N` (requests per second, burst `N`; `0` disables). Applied to ingest endpoints (`/v1/traces`, `/v1/logs`, `/v1/metrics`) after authentication; when exhausted the receiver returns `429` with `Retry-After` (seconds, ≥1). `/healthz` is never rate limited. `stats` gains a `rate_limited` counter.
- **File tailing for `serve`:** repeatable `--tail FILE` follows JSONL and OTLP-JSON files with polling (`--tail-interval`, default `1s`). Appended complete lines are normalized (auto-detected per line) and evaluated through the same rule engine, state buffer and `--out-dir` persistence as HTTP requests. Initial file content is skipped (`tail -f` semantics). Truncation (`size < offset`) and rotation (file identity changes via `os.SameFile`) are detected and restart at offset 0; a missing file is waited for; partial lines are buffered across polls; single lines above 1 MiB are skipped with a warning; reads and evaluated lines are bounded per poll (4 MiB / 4096 lines). Polling only — no inotify/kqueue/Windows file-change APIs. Covered by tests that append to a temp file during the run (including truncation, rotation, oversized lines, cross-line sequence correlation and graceful shutdown).
- **Tests:** unit and CLI tests for all of the above (`internal/backend`, `internal/ingest/trackc_test.go`, `cmd/preflight-detect/trackc_cli_test.go`), including a synthetic protobuf encoder used to build trace/log/metric messages, TLS via `httptest`-style self-signed certificates, 429/`Retry-After` behaviour, and file tailing with a short interval.

### Changed

- **Distribution packaging:** added a Homebrew formula (`Formula/preflight-detect.rb`), a Scoop manifest (`bucket/preflight-detect.json`) and a winget singleton manifest (`packaging/winget/Amirhosseing.PreflightDetect.yaml`) for v0.4.1, plus `scripts/update_packaging.py` to refresh versions, URLs and SHA-256 hashes from `checksums.txt`. After publishing a release, the release workflow commits refreshed manifests back to `main`; winget catalog submission remains manual.
- `serve` startup log now reports the scheme (`http`/`https`), `otlp=http-json+protobuf`, `tls`, `auth` and `rate-limit`; the shutdown summary also reports rate-limited request count.
- `convert` now converts sequence rules and combined negated conditions for all three backends instead of skipping them; Sigma field names are underscore-normalized.
- Version bumped to `0.5.0` (binary, Dockerfile default, release script default and docs).
- README, `SECURITY.md`, `CONTRIBUTING.md`, `docs/live-receiver.md`, `docs/telemetry-spec.md` and `docs/threat-model.md` updated for conversion limits, OTLP/HTTP protobuf, metrics, TLS, rate limiting, file tailing, gRPC roadmap and updated security posture.

### Fixed

- `serve` now caps decoded protobuf nesting depth for `AnyValue` arrays/key-value lists (previously the depth guard was not threaded through recursive `AnyValue`/`KeyValue` decoding).
- File tailing reads each poll chunk and closes the file before evaluating lines, so rotation/truncation by other processes is not blocked while findings are written (notably on Windows); rotation tests retry renames for the same reason.

### Known limitations

- OTLP/gRPC is not implemented (roadmap); OTLP/HTTP JSON and protobuf are supported for traces, logs and metrics.
- Metrics are summarized, not evaluated by rules.
- File tailing is polling-based, not inotify-based, and has no Windows-specific tailing optimizations.
- Generated Sigma/KQL/Splunk queries are heuristic, not validated against a live SIEM, and sequence correlation is approximated per backend.
- `serve` remains an evaluation receiver, not a hardened internet-facing service: TLS and rate limiting are now built in, but there is still no durable queue, multi-tenant isolation or persistent state across restarts.

## [0.4.1] - 2026-12-26

### Added

- **Per-archive CycloneDX 1.5 SBOMs:** `scripts/make-sbom.py` (Python standard library only) hashes every regular file inside each release archive and writes a deterministic `dist/<archive stem>.cdx.json` with SHA-256, size and archive path properties; it then rewrites `dist/checksums.txt` so checksums cover every archive and SBOM.
- **Signed and attested releases:** `release.yml` attests every archive, SBOM and `checksums.txt` with GitHub build provenance (`actions/attest-build-provenance`, keyless OIDC), signs each artifact with keyless Sigstore cosign (`cosign sign-blob --bundle`, producing `*.sigstore.json`) and verifies both provenance (`gh attestation verify`) and signatures (`cosign verify-blob`) before publishing. Each release publishes the five archives, five SBOMs, `checksums.txt` and a cosign bundle for every one of those eleven files (22 assets), and the verification commands are documented in the README "Verifying releases" section.
- **JSON Schema for `scan --out json`:** `schemas/preflight-detect.report.v1.schema.json` (JSON Schema draft 2020-12) describes the `preflight-detect.report/v1` document, with an example report in `schemas/examples/` and compatibility notes in `schemas/README.md`. `go test ./...` validates committed and freshly generated reports through the new stdlib-only `internal/schemacheck` package.
- **CodeQL and OpenSSF Scorecard workflows:** `.github/workflows/codeql.yml` (Go analysis on push, pull request and weekly schedule) and `.github/workflows/scorecard.yml` (weekly, branch-protection, push and manual runs), with all Actions pinned to verified commit SHAs.
- **CI reliability:** workflow-level `concurrency` cancels superseded runs, and every CI/CodeQL/Scorecard/release job has a `timeout-minutes` bound (20 minutes for test and CodeQL, 30 for the demo and release jobs, 15 for Scorecard).

### Changed

- Version bumped to `0.4.1` (binary, Dockerfile default and release script default).
- README, `SECURITY.md` and `CONTRIBUTING.md` document release verification, SBOMs, the published report schema and the schema/SBOM checks.

### Fixed

- `serve` now clamps event timestamps beyond the receiver clock plus five minutes when computing the retention anchor, so a single far-future event can no longer evict real buffered events and suppress cross-request sequence correlation ([#1](https://github.com/Amirhosseing/preflight-detect/pull/1)).

## [0.4.0] - 2026-12-22

### Added

- **Opt-in live OTLP JSON receiver (`serve`):** accepts `POST /v1/traces` and `POST /v1/logs` with OTLP JSON exports, normalizes events with the existing OTLP ingestion path, evaluates the configured rules and returns `preflight-detect.ingest/v1` JSON findings. Binds `127.0.0.1:4318` by default, refuses non-loopback binds without a bearer token (`--token-file` or `PREFLIGHT_DETECT_TOKEN`), compares tokens in constant time, caps request bodies (default 4 MiB) and headers, uses HTTP read-header/read/write/idle timeouts, never executes ingested data, and shuts down gracefully on SIGINT/SIGTERM. Optional `--out-dir` appends `events.jsonl` and `findings.jsonl` (mode `0600`) with globally unique event IDs. `--fail-on` (default `high`) sets each response's `threshold_met` and the exit code (`2`) at shutdown. `GET /healthz` returns status. See [docs/live-receiver.md](docs/live-receiver.md).
- **Bounded stateful sequence correlation:** `serve --stateful` (default on) retains a bounded buffer of recent events (`--state-buffer`, default 2048) with timestamp-based retention (`--retention`, default 30m) so sequence rules can correlate across requests in the same session while emitting only findings that involve the current request. `--stateful=false` evaluates requests in isolation.
- **`init` scaffolding:** `preflight-detect init [dir]` writes a starter project (two sample rules `LOCAL-001`/`LOCAL-002`, synthetic attack and benign fixtures, manifest, README) that passes `preflight-detect test` with 100% coverage; refuses to overwrite existing files without `--force`.
- **Rule fuzz and mutation testing:** Go fuzz targets `FuzzParseBytes` (all normalizers/auto-detection), `FuzzRuleLoadAndEvaluate` (rule YAML loader/validator/matcher/evaluator) and `FuzzMatchEvent` (JSON condition trees), plus `preflight-detect mutate` for deterministic, bounded fixture mutation (`--seed`, `--cases`, text/JSON report). Mutation runs assert no panics, deterministic outputs, valid baseline expectations and no rule-ID changes (false "clean" or false positives) on whitespace-only mutations.
- HTTP receiver tests (traces/logs findings, bearer auth, non-loopback refusal, body cap, routing/validation, stateful cross-request correlation, buffer/retention bounds, out-dir persistence, graceful shutdown), scaffold tests, mutation tests and fuzz seed tests.
- `docs/live-receiver.md` documenting the receiver API, flags, security policy, stateful buffer, output files and limitations.

### Changed

- Version bumped to `0.4.0` (binary, Dockerfile default and release script default).
- Rule YAML parsing is factored into a byte-level helper shared by file loading and fuzzing; behavior and error messages are unchanged.
- Removed dead unused helpers/field in `internal/normalize` so `staticcheck` passes cleanly.
- CI now pins the macOS runner label to `macos-15-intel` (after `macos-latest` arm64 jobs queued and were auto-cancelled) and pins all Actions to commit SHAs.
- `serve` exit codes documented: `0` clean shutdown, `1` usage/runtime error, `2` findings met `--fail-on` before shutdown.

### Security

- Documented the live receiver in [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md): explicit opt-in, loopback default, token requirement for non-loopback, bounded bodies/timeouts/state, no execution, redaction before evaluation, and no TLS/rate-limiting (use a local reverse proxy if exposing beyond loopback).

### Known limitations

- Live ingestion is OTLP JSON over HTTP only; no gRPC/protobuf, metrics, tailing or persistent state across restarts.
- The receiver is not a hardened internet-facing service (no TLS termination, rate limiting, durable queue or multi-tenant isolation).
- Mutation testing uses a fixed six-family mutation strategy (byte corruption, truncation, line edits, insertion, two harmless whitespace forms) and is not a substitute for semantic fuzzing of new rules.

## [0.3.0] - 2026-12-17

### Added

- **AgentIR integration:** `preflight-detect scan report.json --format agentir` (auto-detected for `agentir.report/v1` JSON) ingests an AgentIR timeline and maps prompt, model_output, command, file_read/write/delete, network, mcp_call, tool_call and tool_result events into the canonical event model so detections can replay DFIR-reconstructed telemetry. CLI integration test proves an AgentIR timeline triggers `PD-008` on `preflight-detect scan`/`normalize`.
- **OTLP JSON ingestion:** `--format otlp` (auto-detected for `resourceSpans`/`resourceLogs`) parses OTLP trace and log exports. GenAI spans (`gen_ai.operation.name`, `gen_ai.tool.name`, `gen_ai.tool.call.arguments`, model/prompt/completion attributes, `mcp__server__tool` names, span prompt/completion/exception events) become canonical events; log records are mapped via the generic normalizer. CLI test proves OTLP replay triggers `PD-001` and `PD-011`.
- Unit tests for both normalizers (field mapping, session/agent propagation, warnings for malformed/empty inputs, format auto-detection).

## [0.2.0] - 2026-12-17

### Added

- `scan --out ocsf` export: OCSF 1.3 Detection Finding (`class_uid` 2004, category 2 Findings, activity Create, `type_uid` 200401) JSON array with severity mapping, finding UID derived deterministically from rule/session/timestamp/evidence, metadata/product version, evidence data (evidence text, session ID, event IDs, matched events) and OCSF `unmapped` fields for rule ID, tags, references and false-positive notes.
- Report and CLI tests for OCSF output (headers, severity/time mapping, evidence, unmapped fields, determinism, empty findings and scan integration).

## [0.1.0] - 2026-12-17

Initial alpha release.

### Added

- Offline CLI (`preflight-detect`) with `scan`, `test`, `coverage`, `rules`, `explain`, `convert`, `normalize`, `doctor` and `version`.
- Normalizers for Claude Code session JSONL, Codex CLI rollout JSONL, OpenCode message exports and generic canonical JSONL.
- Canonical event schema `preflight-detect.event/v1`.
- Rule engine supporting `match`, `any_of` and session/timeline-bound `sequence` detections with `within` and `group_by`.
- 25 detection rules in `rules/` covering shell execution, credential access, exfiltration, metadata access, agent/MCP configuration tampering, persistence, prompt injection, privilege escalation, destructive commands and defense evasion.
- 18 fixtures (13 attack, 5 benign) with exact expected rule-ID sets and 100% rule coverage in the fixture suite.
- Report formats: text, JSON, SARIF 2.1.0, Markdown and self-contained HTML.
- Coverage reports by rule, severity, MITRE ATT&CK technique and MITRE ATLAS technique.
- Lossless-or-skipped conversion to Sigma-style YAML, KQL and Splunk SPL with skip reasons.
- Default secret redaction for common token, key, JWT, bearer and assignment patterns; `--no-redact` opt-out.
- CI workflow, Dockerfile and Docker-based GitHub Action.
- Documentation: README, telemetry spec, detection authoring guide, coverage report and threat model.

### Known limitations

- Alpha software; heuristic detections produce false positives and false negatives.
- No live OTLP collector or streaming engine.
- Sequence rules and combined negated-regex conditions are skipped by converters rather than approximated.
- Sigma export uses custom canonical dotted field names; SIEM field extraction/mapping is deployment-specific.

[Unreleased]: https://github.com/Amirhosseing/preflight-detect/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/Amirhosseing/preflight-detect/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Amirhosseing/preflight-detect/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.1.0
