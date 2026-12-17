# Changelog

All notable changes to Preflight Detect are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned

- Live OTLP gRPC/HTTP receiver mode and `init` scaffolding.
- KQL/Splunk sequence correlation conversion.
- Additional harness normalizers and real-world benign-corpus contributions.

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

[Unreleased]: https://github.com/Amirhosseing/preflight-detect/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/preflight-detect/releases/tag/v0.1.0
