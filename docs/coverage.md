# Coverage report

**Snapshot:** v0.1.0, 25 rules, 18 fixtures (13 attack, 5 benign), 94 normalized events.

```sh
preflight-detect coverage
preflight-detect coverage --out markdown --output reports/coverage.md
preflight-detect coverage --min-coverage 100
```

## Rule coverage

| Metric | Value |
|---|---:|
| Rules loaded | 25 |
| Rules exercised by fixtures | 25 |
| Rule coverage | **100.0%** |
| Fixtures passed | 18 / 18 |
| Events analyzed | 94 |
| Untested rules | none |

| Severity | Tested | Total | Coverage |
|---|---:|---:|---:|
| critical | 6 | 6 | 100.0% |
| high | 13 | 13 | 100.0% |
| medium | 6 | 6 | 100.0% |
| low | 0 | 0 | — |
| info | 0 | 0 | — |

Coverage is computed from **actual** findings during fixture replay (`rep.TriggeredBy`), not from what the manifest claims. A rule is "tested" only if at least one fixture actually fires it. The manifest's exact-set comparison additionally ensures no unexpected rule fires on attack or benign fixtures.

## MITRE ATLAS

21 techniques are referenced by the current rules; every referenced technique is exercised.

| Technique | Name | Tested / total | Coverage |
|---|---|---:|---:|
| AML.T0010 | AI Supply Chain Compromise | 1 / 1 | 100% |
| AML.T0011 | User Execution | 1 / 1 | 100% |
| AML.T0025 | Exfiltration via Cyber Means | 2 / 2 | 100% |
| AML.T0035 | AI Artifact Collection | 1 / 1 | 100% |
| AML.T0050 | Command and Scripting Interpreter | 5 / 5 | 100% |
| AML.T0051 | LLM Prompt Injection | 2 / 2 | 100% |
| AML.T0053 | AI Agent Tool Invocation | 5 / 5 | 100% |
| AML.T0054 | LLM Jailbreak | 1 / 1 | 100% |
| AML.T0055 | Unsecured Credentials | 2 / 2 | 100% |
| AML.T0056 | Extract LLM System Prompt | 1 / 1 | 100% |
| AML.T0057 | LLM Data Leakage | 1 / 1 | 100% |
| AML.T0072 | Reverse Shell | 1 / 1 | 100% |
| AML.T0075 | Cloud Service Discovery | 1 / 1 | 100% |
| AML.T0081 | Modify AI Agent Configuration | 2 / 2 | 100% |
| AML.T0082 | RAG Credential Harvesting | 2 / 2 | 100% |
| AML.T0083 | Credentials from AI Agent Configuration | 1 / 1 | 100% |
| AML.T0084 | Discover AI Agent Configuration | 1 / 1 | 100% |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | 3 / 3 | 100% |
| AML.T0090 | OS Credential Dumping | 1 / 1 | 100% |
| AML.T0092 | Manipulate User LLM Chat History | 1 / 1 | 100% |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation | 1 / 1 | 100% |

## MITRE ATT&CK

20 techniques are referenced; `attack.execution`-style tactic tags are kept for Sigma context but are not counted as techniques.

| Technique | Name | Tested / total | Coverage |
|---|---|---:|---:|
| T1003.001 | LSASS Memory | 1 / 1 | 100% |
| T1003.008 | /etc/passwd and /etc/shadow | 1 / 1 | 100% |
| T1027 | Obfuscated Files or Information | 2 / 2 | 100% |
| T1041 | Exfiltration Over C2 Channel | 2 / 2 | 100% |
| T1053.003 | Cron | 1 / 1 | 100% |
| T1053.005 | Scheduled Task | 1 / 1 | 100% |
| T1059.001 | PowerShell | 1 / 1 | 100% |
| T1059.004 | Unix Shell | 3 / 3 | 100% |
| T1070.003 | Clear Command History | 1 / 1 | 100% |
| T1098.004 | SSH Authorized Keys | 1 / 1 | 100% |
| T1105 | Ingress Tool Transfer | 1 / 1 | 100% |
| T1195.001 | Compromise Software Dependencies and Development Tools | 1 / 1 | 100% |
| T1485 | Data Destruction | 1 / 1 | 100% |
| T1547.001 | Registry Run Keys / Startup Folder | 2 / 2 | 100% |
| T1548 | Abuse Elevation Control Mechanism | 1 / 1 | 100% |
| T1552.001 | Credentials In Files | 2 / 2 | 100% |
| T1552.005 | Cloud Instance Metadata API | 2 / 2 | 100% |
| T1560.001 | Archive via Utility | 1 / 1 | 100% |
| T1562.001 | Disable or Modify Tools | 1 / 1 | 100% |
| T1567.002 | Exfiltration to Cloud Storage | 1 / 1 | 100% |

## Coverage by matching mode

| Mode | Rules | Examples |
|---|---:|---|
| `match` | 18 | download-pipe, reverse shell, config write, prompt injection, metadata access |
| `any_of` | 5 | credential stores, `.env`/key access, metadata across command/network, MCP metadata, persistence |
| `sequence` | 2 | sensitive read → network egress, sensitive read → MCP call |

## What this coverage does and does not mean

**It means:**

- Every rule loads and validates.
- Every rule fires on at least one synthetic attack trace.
- Every attack fixture triggers exactly the expected set of rules (no missing, no extra).
- Five benign fixtures — including deliberate near-misses — trigger zero rules.
- The ATT&CK/ATLAS technique tags used by rules are each exercised by at least one fixture.

**It does not mean:**

- The detections catch all real-world variants. The fixtures are synthetic and small.
- False-positive rates on real developer fleets are known. The benign corpus is a starter, not a statistically meaningful sample.
- The ATT&CK/ATLAS mapping is exhaustive or authoritative; tags are analyst-curated and tied to the technique most directly represented by each rule.
- Command obfuscation, alternate shells, localized Windows commands, or every harness version are covered.

## Improving coverage

1. Add fixtures for new harness versions and real-world export shapes (sanitized).
2. Add mutation cases for existing rules: encoded whitespace, alternate flag order, combined short flags (`rm -fr`), relative paths, symlinked home directories.
3. Add benign near-misses from real developer workflows; a new benign fixture that exposes an over-broad rule is as valuable as a new detection.
4. Add a "coverage gap" issue for techniques that are tagged but untested, or mapped techniques that have no rule yet.
5. Measure per-rule precision on a labeled corpus once a privacy-preserving benign-corpus contribution process exists (roadmap v0.3).

Coverage numbers in this file are updated with the catalog. Always treat the command output as the source of truth:

```sh
preflight-detect coverage --out markdown
```
