# Threat model

Preflight Detect is an offline analyzer for untrusted agent telemetry. This document states the assets, trust boundaries, threats it helps with, and the boundaries it deliberately does not cross.

## Components and trust boundaries

```text
┌────────────────────────────┐        ┌──────────────────────────────┐
│ Agent telemetry (untrusted)│───────▶│ preflight-detect (local)     │
│ JSONL / JSON from harnesses│        │ read-only, no execution      │
└────────────────────────────┘        │ no implicit network          │
                                      └──────────────┬───────────────┘
                                                     │
                     ┌───────────────────────────────┼───────────────────────────────┐
                     ▼                               ▼                               ▼
             Redacted events                 Findings / evidence            SARIF / HTML / JSON
             (in memory)                     (in memory)                    (files chosen by user)
                     │
                     ▼
             Reports leaving the machine (CI artifacts, code scanning, tickets, chat)
```

The offline commands (`scan`, `test`, `coverage`, `rules`, `explain`, `convert`, `normalize`, `doctor`, `init`, `mutate`, `version`) never open a socket. The opt-in `serve` command adds one explicit HTTP (or HTTPS) listener for OTLP/HTTP JSON and protobuf (plus an optional polling tailer for local files) and is covered separately below.

Trust boundaries:

1. **Input telemetry is untrusted data.** Prompts, file paths, commands, tool outputs and JSON strings can be attacker-controlled, extremely long, malformed or Unicode-heavy. They are parsed as data and never executed. The same applies to HTTP request bodies sent to `serve`.
2. **The local filesystem is read-only input.** Offline commands read telemetry files and write only the output path requested by the user (`--output`); they do not modify input files. `init` writes only the requested starter directory (and refuses existing files without `--force`). `serve` writes only the optional `--out-dir` (`events.jsonl` and `findings.jsonl`, appended).
3. **The local machine and Go toolchain are trusted.** A compromised host or malicious Go module could alter behavior. `go.sum` pins dependencies; there is one runtime dependency (`gopkg.in/yaml.v3`).
4. **Reports leave the machine.** Anything written with `--output`, printed to stdout, or uploaded as a CI artifact must be handled as potentially sensitive. Redaction reduces but does not eliminate this risk.
5. **Rules and fixtures are trusted configuration.** Rules are not sandboxed code; a malicious regex can consume CPU. Review third-party rules before loading them. Regexes are RE2, so there is no backtracking catastrophic blowup, but very large inputs with unbounded patterns are still a resource risk.

## Assets

- **Agent session content:** prompts, tool arguments, file contents and tool outputs.
- **Secrets referenced by traces:** API keys, tokens, private keys, cloud credentials.
- **Detection integrity:** rule set, fixtures, manifest and coverage claims.
- **Report integrity:** findings, evidence strings, SARIF fingerprints, tags.
- **Host resources:** CPU/memory/disk consumed while scanning large or malicious traces.
- **CI integrity:** exit codes and SARIF output used to gate merges.

## Threats addressed

| Threat | Detection / control |
|---|---|
| Downloaded content piped to shell or encoded payload execution | PD-001, PD-002, PD-003 |
| Credential-store or key material access | PD-004, PD-005 |
| Secret staging/archiving and outbound upload | PD-006, PD-007 |
| Credential read followed by network/MCP exfiltration | PD-008, PD-009 |
| Cloud metadata endpoint targeting via shell, network or MCP | PD-010, PD-011 |
| Agent/MCP configuration tampering and persistence | PD-012, PD-013, PD-022 |
| Reverse shells, destructive commands, privilege escalation, forced git push | PD-014, PD-015, PD-016, PD-017 |
| Untrusted package source installation | PD-018 |
| Direct and indirect prompt injection language | PD-019, PD-020 |
| Plaintext HTTP egress and plaintext MCP transport | PD-021, PD-025 |
| OS credential dumping and audit/history tampering | PD-023, PD-024 |
| Secret literals in outputs | Built-in redactor before reports |
| Oversized input exhausting memory/CPU | File-size skip limit (64 MiB), per-field clipping (8 KiB), bounded regex quantifiers |
| Malformed telemetry aborting a scan | Per-line skip + warning; scan continues |
| Unauthorized or remote ingestion into the live receiver | `serve` binds `127.0.0.1:4318` by default; non-loopback binds are refused at startup unless `--token-file` or `PREFLIGHT_DETECT_TOKEN` supplies a bearer token; token checked in constant time before the rate limiter; `/healthz` exposes only status; optional TLS 1.2+ (`--tls-cert`/`--tls-key`, plaintext refused, HSTS) and optional token-bucket rate limiting (`--rate-limit`, `429` + `Retry-After`, `/healthz` exempt) |
| Oversized, slow or malformed HTTP requests | `--max-body-bytes` cap (default 4 MiB, `413`), 64 KiB header cap, read-header/read/write/idle timeouts, strict path/signal/root validation (`400`/`404`/`405`), request bodies never echoed |
| Unbounded memory from cross-request correlation | `--stateful` buffer bounded by `--state-buffer` events and `--retention`; findings emitted only for the current request; `--stateful=false` disables buffering |

## Security properties of the tool

- **No execution.** Harness commands, hooks, MCP servers, package managers and files referenced in telemetry are never run.
- **No implicit network.** There are no HTTP clients, telemetry endpoints, update checks or cloud calls in the binary. The only socket is the explicit, opt-in `serve` listener; it is loopback by default, requires a bearer token for non-loopback binds, never fetches URLs from telemetry, and shuts down gracefully on SIGINT/SIGTERM.
- **Read-only inputs.** Offline commands write only `--output` (parent directories are created for that path). `serve` optionally appends to `events.jsonl` and `findings.jsonl` inside `--out-dir` (files created `0600`); ingested data is never executed or used to load configuration.
- **No secret echo by default.** Redaction happens in the normalizer before events enter the rule engine. Tool arguments (`attributes.input`) are JSON-serialized and redacted; tool outputs and prompts are redacted before clipping.
- **Deterministic preview.** `--no-redact` is off by default and is a deliberate opt-out for controlled forensic workflows.
- **Structured reports.** JSON findings include rule ID, severity, description, evidence string, matched events, tags, false-positive guidance and references. SARIF output is valid 2.1.0 with stable rule metadata and per-finding fingerprints.
- **Strict rule validation.** Unknown YAML fields, invalid operators, invalid regexes, invalid CIDRs, duplicate IDs and empty detection blocks fail the load.
- **Exact fixture checks.** The replay harness compares expected and actual rule-ID sets, not just "at least one hit".
- **Offline reproducibility.** Fixtures, rules and expected results are in-repository and versioned; CI runs them on every change.

## Out of scope

- **Live runtime prevention.** Preflight Detect does not block tool calls, patch agent configurations, sandbox processes or enforce egress policy. Pair it with `agent-preflight`, runtime sandboxes, and network policy.
- **Full EDR/SIEM.** It does not collect endpoint telemetry, stream events, aggregate across fleets, or manage alerts/incidents.
- **Malware analysis.** It does not inspect binary payloads, package tarballs or MCP server source for malicious code.
- **Semantic prompt-injection detection.** PD-019/PD-020 are regex leads. A determined attacker can phrase an injection without those phrases; a benign document can quote them.
- **Compliance certification.** Coverage and ATT&CK/ATLAS tags are engineering aids, not an audit opinion.
- **Forensic admissibility.** Redaction, clipping, and missing chain-of-custody features mean this tool is not a forensic acquisition or preservation system. Use a proper DFIR workflow for evidence capture, then use Preflight Detect for analysis of exported copies.
- **Secrets scanning of source code.** Use Gitleaks/TruffleHog or `agent-preflight` for repository secret scanning.

## Input-handling risks and mitigations

| Risk | Mitigation |
|---|---|
| Huge lines / memory | File size limit; per-field clip; `bufio`-free simple splitting is bounded by the file limit. Avoid scanning multi-GB raw logs directly; pre-filter or split them. |
| Binary file with `.json` extension | JSON decode fails; per-line skip and warning; no panic. |
| YAML anchors / aliases in rules | Rules are trusted; do not load untrusted rule bundles without review. `yaml.v3` decodes aliases; future versions may add a rule-size/alias limit. |
| Regex DoS | Go RE2 has linear-time matching; patterns are still bounded with quantifier limits by convention. |
| PII/secrets in reports | Default redaction; treat reports as sensitive; avoid uploading traces or reports to public CI artifacts if prompts may contain proprietary data. |
| Prompt injection inside traces affecting an LLM | Preflight Detect does not use an LLM, so trace content cannot steer the analyzer. |
| Spoofed or incomplete telemetry | Findings are only as good as the logs; absence of a finding does not prove absence of behavior. |
| Untrusted HTTP clients reaching `serve` | Loopback default; startup refuses non-loopback without a token; bearer auth on data endpoints; body/header/timeout limits; bounded protobuf decoding (depth and count caps); optional TLS 1.2+ and optional per-process token-bucket rate limiting. TLS and rate limiting are off by default and there is no durable queue or multi-tenant isolation, so keep the receiver on loopback or behind an authenticating TLS proxy if exposed. |
| Malicious or pathologically nested rule YAML | Rules are trusted configuration; CI fuzz targets (`FuzzRuleLoadAndEvaluate`) and bounded schema validation guard against panics, but do not load untrusted rule bundles. |
| Mutation/fuzz resource use | `mutate --cases` is bounded (max 10000) with fixed mutation families and a growth cap; fuzz targets run only under `go test -fuzz` with the Go fuzzer's own limits. |

## Deployment guidance

- **Local developer use:** scan your own harness logs with defaults; keep the HTML report local or in a private artifact store.
- **CI:** scan exported traces in a job with read-only repository permissions. Do not grant the detection job cloud or write-scope tokens. Upload SARIF only to the intended code-scanning target.
- **Incident response:** take a copy/hash of the original evidence first; run with `--no-redact` only inside a controlled case environment; store reports according to incident-handling policy.
- **Third-party rules:** review before use; pin rule directories by commit; run `preflight-detect test` against their fixtures.
- **Air-gapped environments:** build from a pinned module cache or vendor dependencies; the binary needs no network. Do not run `serve` unless live OTLP/HTTP ingestion (or `--tail` file following) is wanted; if used, keep it on loopback or behind TLS with a token, and store `--out-dir` files with report-level sensitivity. Tailed files and generated Sigma/KQL/Splunk conversions should be reviewed before use: conversions are heuristic and not validated against a live SIEM.

## Reporting security issues

See [SECURITY.md](../SECURITY.md). Do not include live secrets or real incident data in public issues; use synthetic traces and redacted snippets.
