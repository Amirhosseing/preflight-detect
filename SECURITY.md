# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.5.x | Yes (alpha) |
| 0.4.x and earlier | No |

Preflight Detect is alpha software. Security fixes are applied to the latest release and `main`.

## Live receiver security posture

The `serve` subcommand is the only component that listens on a socket. It is opt-in; `scan`, `test`, `coverage`, `rules`, `explain`, `convert`, `normalize`, `doctor`, `init`, `mutate` and `version` perform no network I/O.

- Binds `127.0.0.1:4318` by default (loopback only).
- Refuses any non-loopback listen address unless a bearer token is supplied via `--token-file` or `PREFLIGHT_DETECT_TOKEN`; the token is compared in constant time and never logged.
- When a token is configured it is required on every `/v1/traces`, `/v1/logs` and `/v1/metrics` request; `/healthz` only returns `{"status":"ok"}`. Authentication is evaluated before the rate limiter.
- Accepts OTLP/HTTP JSON and OTLP/HTTP protobuf (`Content-Type: application/x-protobuf`) through a stdlib-only protobuf decoder with bounded nesting depth (16) and count caps (5000 spans/logs/metrics, 50 000 metric data points, 512 attributes/events per record).
- Caps request bodies (`--max-body-bytes`, default 4 MiB) and headers (64 KiB), sets read-header/read/write/idle timeouts, and bounds optional cross-request state (`--state-buffer`, `--retention`).
- Optional TLS 1.2+ with `--tls-cert`/`--tls-key` (both required; plaintext HTTP is refused on the TLS listener; `Strict-Transport-Security: max-age=31536000` is sent on every response when TLS is configured).
- Optional per-process, in-memory token-bucket rate limiting with `--rate-limit N` on ingest endpoints (`429` + `Retry-After`; `/healthz` exempt; disabled by default).
- Optional polling file tailing with repeatable `--tail FILE` (`--tail-interval`, default 1s; polling only, initial content skipped, truncation/rotation handled, bounded per-poll reads/lines and 1 MiB max line length). Tailed lines are evaluated through the same bounded rule engine and `--out-dir` persistence as HTTP requests.
- Never executes ingested data; runs the same redaction and clipping as `scan` before evaluation and before writing optional `--out-dir` files (mode `0600`).
- Metrics requests (`POST /v1/metrics`) are summarized in bounded `warnings` and are not evaluated by rules (`events: 0`).
- OTLP/gRPC is not implemented: `serve --grpc-listen` fails closed with exit code `1` and a clear message. Still no durable queue, multi-tenant isolation, external rate-limit store or persistent state; TLS and rate limiting are off by default, so keep the receiver on loopback or behind an authenticating TLS proxy when exposed.

Reports and output files may still contain sensitive evidence after pattern-based redaction. See [docs/live-receiver.md](docs/live-receiver.md) and [docs/threat-model.md](docs/threat-model.md).

## Release artifact verification

Release assets carry a CycloneDX 1.5 SBOM (`*.cdx.json`) per archive, GitHub build-provenance attestations, and keyless Sigstore cosign bundles (`*.sigstore.json`); `checksums.txt` covers every archive and SBOM. The release workflow verifies provenance and signatures before publishing, and CodeQL and OpenSSF Scorecard run in CI.

Verify downloaded assets with `sha256sum -c checksums.txt --ignore-missing`, `gh attestation verify <archive> --repo Amirhosseing/preflight-detect`, and `cosign verify-blob --bundle <archive>.sigstore.json --certificate-identity "https://github.com/Amirhosseing/preflight-detect/.github/workflows/release.yml@refs/tags/<tag>" --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>`. See [Verifying releases](README.md#verifying-releases) for details.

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
