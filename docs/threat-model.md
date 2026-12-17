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

Trust boundaries:

1. **Input telemetry is untrusted data.** Prompts, file paths, commands, tool outputs and JSON strings can be attacker-controlled, extremely long, malformed or Unicode-heavy. They are parsed as data and never executed.
2. **The local filesystem is read-only input.** The tool reads telemetry files and writes only the output path requested by the user (`--output`). It does not modify input files.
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

## Security properties of the tool

- **No execution.** Harness commands, hooks, MCP servers, package managers and files referenced in telemetry are never run.
- **No implicit network.** There are no HTTP clients, telemetry endpoints, update checks or cloud calls in the binary.
- **Read-only inputs.** Only `--output` is written; parent directories are created for that path.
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

## Deployment guidance

- **Local developer use:** scan your own harness logs with defaults; keep the HTML report local or in a private artifact store.
- **CI:** scan exported traces in a job with read-only repository permissions. Do not grant the detection job cloud or write-scope tokens. Upload SARIF only to the intended code-scanning target.
- **Incident response:** take a copy/hash of the original evidence first; run with `--no-redact` only inside a controlled case environment; store reports according to incident-handling policy.
- **Third-party rules:** review before use; pin rule directories by commit; run `preflight-detect test` against their fixtures.
- **Air-gapped environments:** build from a pinned module cache or vendor dependencies; the binary needs no network.

## Reporting security issues

See [SECURITY.md](../SECURITY.md). Do not include live secrets or real incident data in public issues; use synthetic traces and redacted snippets.
