#!/bin/sh
set -eu

# Docker GitHub Actions receive inputs as INPUT_<NAME> environment variables.
# All arguments come from action.yml and are passed through to `scan`.
if [ -n "${INPUT_RULES:-}" ]; then
  exec /usr/local/bin/preflight-detect scan "$@" --rules "$INPUT_RULES"
fi

exec /usr/local/bin/preflight-detect scan "$@"
