# HoneyBadger v0.8.2

Security and reliability hardening release following `v0.8.1`.

## Highlights

- **Fail-closed verdict & audit integrity hardening (#130):** Ensures incomplete/errored scanner paths fail closed and preserves audit integrity.
- **Fetch containment (#131):** Adds egress policy enforcement, path confinement, archive extraction budgets, and coverage-gap reporting.
- **Secret-span redaction for LLM paths (#132):** Redacts detected secret spans from LLM inputs and model-derived outputs.
- **GitHub fetch quota budgeting & commit-pinned resume (#133):** Budgets GitHub API quota, surfaces auth mode, and pins resume state to commit SHAs.
- **Dependency updates:** `mcp-go` 1.8.0 (#124, #125, #129) and `codeql-action` 4.39.6 (#123, #126, #128).

## Install / Verify

- Go install: `go install github.com/famclaw/honeybadger/cmd/honeybadger@v0.8.2`
- Binaries & SBOMs: https://github.com/famclaw/honeybadger/releases/tag/v0.8.2
- Full diff: https://github.com/famclaw/honeybadger/compare/v0.8.1...v0.8.2
