# Benchmark and evidence method

This is a reproducibility guide, not a performance or real-world accuracy claim. Use only committed synthetic fixtures; no external telemetry or SIEM is contacted.

```sh
go test -count=1 ./...
go build -o bin/preflight-detect ./cmd/preflight-detect
./bin/preflight-detect doctor
./bin/preflight-detect test
./bin/preflight-detect coverage --min-coverage 100
./bin/preflight-detect mutate --cases 32
```

The v0.5.0 release verification recorded 25 detections across 18 fixtures, full fixture rule coverage and 576 deterministic mutation cases without crashes, unstable results or regressions. These figures describe the included corpus, not false-positive rates or production coverage.

For timing, record OS/arch, Go version, commit, command, input size, repetitions and raw results. Do not compare with another tool unless the versions, inputs and environment are identical and the comparison artifacts are published. The opt-in receiver must be benchmarked separately with local synthetic OTLP; the included tests do not establish live SIEM compatibility, sustained throughput or production availability.
