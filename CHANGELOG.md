# Changelog

All notable changes to Preflight Detect are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **Distribution packaging:** added a Homebrew formula (`Formula/preflight-detect.rb`), a Scoop manifest (`bucket/preflight-detect.json`) and a winget singleton manifest (`packaging/winget/Amirhosseing.PreflightDetect.yaml`) for v0.4.1, plus `scripts/update_packaging.py` to refresh versions, URLs and SHA-256 hashes from `checksums.txt`. After publishing a release, the release workflow commits refreshed manifests back to `main`; winget catalog submission remains manual.

### Planned

- KQL/Splunk sequence correlation conversion.
- OTLP gRPC/metrics receiver modes.
- Additional harness normalizers and real-world benign-corpus contributions.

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

[Unreleased]: https://github.com/Amirhosseing/preflight-detect/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/Amirhosseing/preflight-detect/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.1.0
