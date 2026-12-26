# JSON Schemas

Preflight Detect JSON output documents are versioned by the `schema` identifier they carry.

## `preflight-detect.report/v1`

- **File:** [`preflight-detect.report.v1.schema.json`](preflight-detect.report.v1.schema.json)
- **Schema id:** `preflight-detect.report/v1`
- **Produced by:** `preflight-detect scan --out json` (`internal/report.ScanReport`, `internal/rules.Finding`, `internal/schema.Event`)
- **JSON Schema dialect:** Draft 2020-12 (`$id` points at the GitHub blob URL for this file)
- **Example:** [`examples/claude-credential-exfil.report.json`](examples/claude-credential-exfil.report.json), produced from `fixtures/attacks/claude-credential-exfil.jsonl`

The live receiver (`serve`) returns `preflight-detect.ingest/v1` documents, which share the same `findings` shape but are not described by a separate published schema yet.

### Compatibility

The schema follows the same additive policy as the report format: new optional fields may be added at any time while the identifier remains `/v1`, and consumers must ignore unknown properties (all object schemas set `additionalProperties: true` where the Go output can carry harness-specific data). Renaming or removing an existing field, or changing its type or required status, requires a new schema identifier (`/v2`) and a migration note in [CHANGELOG.md](../CHANGELOG.md).

Required top-level fields are always emitted; `warnings` is optional because it is omitted when empty. Each finding always carries `rule_id`, `title`, `severity`, `description` and `evidence`; the remaining finding fields are omitted when empty.

### Validation

`go test ./...` validates both the committed example and freshly generated scan reports (built in-memory from the repository rules and fixtures) against this schema. The validator lives in [`internal/schemacheck`](../internal/schemacheck) and is a dependency-free implementation of the subset of JSON Schema used here: `type`, `required`, `properties`, `items`, `enum`, `const`, `pattern`, `minimum`, `maximum`, `additionalProperties` (boolean), `anyOf`, `oneOf`, `$defs` and local `$ref`.

When you change the JSON output of `scan --out json`, update the schema and regenerate the example:

```sh
go build -o bin/preflight-detect ./cmd/preflight-detect
./bin/preflight-detect scan fixtures/attacks/claude-credential-exfil.jsonl --out json --fail-on none \
  > schemas/examples/claude-credential-exfil.report.json
go test ./internal/schemacheck
```
