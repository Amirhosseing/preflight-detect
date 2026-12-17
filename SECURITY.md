# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes (alpha) |
| < 0.1 | No |

Preflight Detect is alpha software. Security fixes are applied to the latest release and `main`.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If that is unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and operating system.
- A description of the vulnerability and its impact.
- Minimal reproduction steps or a synthetic trace/rule (no live secrets or real incident data).
- Whether the issue is in the CLI, normalizers, rule engine, converters, GitHub Action or documentation.

You can expect an acknowledgment within a few days and a coordinated disclosure timeline once the report is triaged.

## Scope

In scope:

- Unintended execution of untrusted telemetry or configurations.
- Unintended network access or telemetry exfiltration by the binary/action.
- Secret leakage in default report output that the default redactor should have caught.
- Denial of service (crashes, unbounded memory/CPU) from crafted input or rules within documented limits.
- Rule-engine bypasses caused by parser/matcher inconsistencies (for example, a detection condition being skipped silently).
- CI supply-chain issues in this repository's workflows or Action packaging.

Out of scope:

- False positives or false negatives of heuristic detections, unless caused by a parser/matcher bug rather than detection logic (open a normal issue for rule tuning).
- Findings produced from incomplete or spoofed telemetry.
- Issues in third-party harnesses, MCP servers or dependencies that are not exploitable in Preflight Detect itself.
- The documented limitations of `--no-redact` or of pattern-based redaction.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, data destruction and service interruption while testing this project.

## Handling sensitive evidence

Do not upload real agent traces containing credentials, customer data or private prompts to GitHub issues, pull requests or public artifacts. Reduce findings to synthetic minimal reproductions whenever possible.
