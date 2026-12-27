# Contributing to Preflight Detect

Thanks for helping improve testable detections for AI agents and MCP!

## Ways to contribute

- **New detections** with attack and benign fixtures.
- **Harness normalizers** for agent runtimes not yet covered (include a small sample trace and tests).
- **False-positive reports** with a sanitized trace snippet.
- **SIEM conversions** for Sigma, KQL, Splunk and other backends, and validation against real Sigma/Sentinel/Splunk tooling.
- **Documentation**, especially threat model and telemetry mapping improvements.
- **Bug fixes** with a regression test.
- **Receiver and tailer improvements**: OTLP protobuf coverage, TLS/rate-limit edge cases, tailing robustness (tests must stay hermetic and fast).

## Development setup

Requires Go 1.27.5+.

```sh
git clone https://github.com/Amirhosseing/preflight-detect.git
cd preflight-detect

go test ./...
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run ./cmd/preflight-detect doctor
go run ./cmd/preflight-detect test
go run ./cmd/preflight-detect coverage --min-coverage 100
go run ./cmd/preflight-detect mutate --rules rules --fixtures fixtures --cases 32
```

Fuzz targets live in `internal/normalize/fuzz_test.go` and `internal/rules/fuzz_test.go`; run them with `-fuzz=FuzzParseBytes`, `-fuzz=FuzzMatchEvent` or `-fuzz=FuzzRuleLoadAndEvaluate`. The opt-in live receiver (`go run ./cmd/preflight-detect serve`) is documented in [docs/live-receiver.md](docs/live-receiver.md); keep its loopback default, bearer-token requirement for non-loopback binds, body limits and no-execution properties intact when changing it. Receiver features (OTLP/HTTP protobuf decoding, metrics summarization, TLS, rate limiting, `--tail` file tailing) must stay stdlib-only, bounded, and fail closed on misconfiguration (`--grpc-listen` is intentionally unsupported and must keep failing with `gRPC transport requires the optional grpc build`).

`go test ./...` includes JSON report schema validation in `internal/schemacheck`: it checks the committed example in `schemas/examples/` and freshly generated reports for every fixture against [`schemas/preflight-detect.report.v1.schema.json`](schemas/preflight-detect.report.v1.schema.json). If you change the JSON output of `scan --out json` (for example `internal/report.ScanReport` or `internal/rules.Finding`), update the schema and regenerate the example as described in [schemas/README.md](schemas/README.md).

Release helper scripts are stdlib-only Python 3 and shell: `scripts/build-release.sh` cross-builds the five archives, `scripts/make-sbom.py` generates a CycloneDX 1.5 SBOM (`*.cdx.json`) per archive and rewrites `checksums.txt`, and `scripts/update_packaging.py` refreshes `Formula/preflight-detect.rb`, `bucket/preflight-detect.json` and `packaging/winget/Amirhosseing.PreflightDetect.yaml` from `checksums.txt` (use `--check` to verify without writing). Test the SBOM and packaging helpers against a built or synthetic `dist/` directory, and validate changed workflow YAML before pushing:

```sh
python3 -m py_compile scripts/make-sbom.py scripts/update_packaging.py
bash scripts/build-release.sh
python3 scripts/make-sbom.py --dist dist --tool "Preflight Detect" --version 0.5.0
python3 scripts/update_packaging.py --version 0.5.0 --checksums dist/checksums.txt --check
python3 -c "import yaml, pathlib; [yaml.safe_load(p.read_text(encoding='utf-8')) for p in pathlib.Path('.github/workflows').glob('*.yml')]"
```

When changing SIEM conversion (`internal/backend`), run `go test ./internal/backend/` — it parses every generated Sigma document as YAML and asserts that all 25 built-in rules convert for Sigma, KQL and Splunk (converted count == rule count, no skipped rules). Keep output deterministic and keep the documented limits in README ("SIEM conversion") accurate: mapping is heuristic and not validated against a live SIEM.

## Adding a detection

1. Read [docs/detection-authoring.md](docs/detection-authoring.md).
2. Add `rules/PD-NNN-short-slug.yaml` using `schema: preflight-detect/v1`.
3. Add an attack fixture under `fixtures/attacks/` and a benign near-miss under `fixtures/benign/` unless the behavior is inherently unambiguous.
4. Add both to `fixtures/manifest.yaml` with the **exact** expected rule IDs.
5. Run `go run ./cmd/preflight-detect test` and `go run ./cmd/preflight-detect coverage --min-coverage 100`.
6. Update `docs/coverage.md` if the catalog or technique mapping changed.
7. Add a `CHANGELOG.md` entry under `Unreleased`.

Do not add a rule without a fixture. A rule without a fixture lowers coverage and will fail the 100% coverage gate.

## Fixture rules

- Use synthetic data only: fake domains (`*.evil.example`), documentation IP ranges (`203.0.113.0/24`), placeholder tokens.
- Never include real API keys, private keys, credentials, customer names or proprietary prompts.
- Keep fixtures small and focused; one behavior per fixture is ideal.
- `format: auto` is preferred so auto-detection is exercised too.
- If a new rule legitimately fires alongside an existing rule on an existing fixture, update the expectation intentionally and explain the overlap in the PR. Do not add a broad allowlist mechanism without discussion.

## Adding a normalizer

- Add a new file in `internal/normalize/` following the existing `normalizeX` pattern.
- Register it in `ParseBytes`, `DetectFormat` and `IsSupportedFile` as appropriate.
- Add unit tests with an inline sample trace, asserting event types and key fields.
- Add at least one attack fixture and one benign fixture in the new format.
- Document the source shape and field mappings in `docs/telemetry-spec.md`.
- Keep the default no-execution and no-network properties.

## Code style

- `gofmt -w cmd internal` before committing.
- `go vet ./...` must pass.
- Prefer small, focused pull requests with a clear problem statement.
- Conventional commit prefixes are encouraged: `feat(rule):`, `fix(normalize):`, `docs:`, `test:`, `ci:`.
- Add table-driven tests for matcher/engine behavior.
- Do not introduce a runtime dependency unless it is clearly justified; the runtime dependency surface is intentionally tiny.

## Pull request checklist

- [ ] `go test ./...` passes locally (includes JSON report schema validation).
- [ ] `go vet ./...` passes.
- [ ] Changes to `scan --out json` update `schemas/preflight-detect.report.v1.schema.json` and the example report.
- [ ] `preflight-detect test` passes.
- [ ] `preflight-detect coverage --min-coverage 100` passes.
- [ ] New detection has attack fixture and benign near-miss (or PR explains why not).
- [ ] No real secrets, customer data or private prompts in fixtures/docs/screenshots.
- [ ] `README.md`, `docs/` and `CHANGELOG.md` updated when user-visible behavior changes.
- [ ] PR description explains the behavior, the false positives, and how the fixture proves the rule.

## Reporting bugs and false positives

Open an issue with:

- Command run, relevant flags, and `preflight-detect version`.
- Expected result vs actual result.
- A **sanitized** minimal trace (shape is more useful than a full real session).
- For false positives: which rule fired and why the behavior is benign.

For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Community expectations

Be specific, be kind, and assume good intent. Detection engineering is probabilistic; critique the rule and evidence, not the contributor. Maintainers may mark a rule `experimental` until it has broader real-world exposure.
