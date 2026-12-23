<p align="center">
  <img src="assets/mascot.png" alt="HoneyBadger — kicking snakes, protecting your claw runtimes" width="600">
</p>

# HoneyBadger

Security scanner for skills, tools, and MCP servers used by AI assistant runtimes.

**HoneyBadger don't care. HoneyBadger checks anyway.**

## What it does

Before anything gets installed on a family home server running AI assistants, HoneyBadger checks it.
HoneyBadger performs static analysis only -- it reads source code and metadata but never executes the scanned code.

## Install

    # Go install (requires Go 1.27.5+)
    go install github.com/famclaw/honeybadger/cmd/honeybadger@latest

    # Binary download (Linux amd64)
    curl -fsSL https://github.com/famclaw/honeybadger/releases/latest/download/honeybadger-linux-amd64 \
      -o honeybadger && chmod +x honeybadger

    # Docker
    docker pull ghcr.io/famclaw/honeybadger:latest

## Secure Installation Note

For secure installation, we recommend downloading the binary first, inspecting it, and then executing it:

```bash
# Download the binary
curl -fsSL https://github.com/famclaw/honeybadger/releases/latest/download/honeybadger-linux-amd64 -o honeybadger

# Inspect the downloaded file (optional but recommended)
ls -la honeybadger

# Make it executable
chmod +x honeybadger
```

All platforms: [Releases](https://github.com/famclaw/honeybadger/releases/latest) —
Linux (amd64, arm64, armv7), macOS (arm64, amd64).
Verify downloads: see [SECURITY.md](SECURITY.md).

## Usage

### CLI

    honeybadger scan <repo-url> [flags]
    where <repo-url> supports HTTPS, SSH/git@ (e.g., git@github.com:user/repo), and local paths.

    Flags:
      --paranoia string      off|minimal|family|strict|paranoid (default: family)
      --format string        ndjson|text|sarif (default: ndjson)
      --llm string           LLM endpoint override (base URL, base URL + /v1, or full /v1/chat/completions path)
      --db string            JSONL path for audit trail (one JSON record per scan)
      --installed-sha string SHA256 of installed version
      --installed-tool-hash  SHA256 of installed MCP tool definitions
      --tool-manifest string  Path to MCP tools/list JSON for tool-definition analysis
      --tool-baseline string  Path to approved tools/list JSON for rug-pull diffing
      --trust-target-ignore  Honor target .honeybadgerignore (default: off; target file is untrusted)
      --ignore-file string   Operator-supplied suppression policy file (always applied; read failure aborts scan)
      --force                Bypass the audit cache; run the scan even if already audited
      --offline              Skip network calls, scan local only
      --path string          Subdirectory within repo to scan
        See [docs/sarif-output.md] for details on SARIF output.

### MCP Server

    honeybadger --mcp-server

Speaks MCP JSON-RPC over stdio. Exposes `honeybadger_scan` tool.

### Piped input

    cat SKILL.md | honeybadger scan -

Reads from stdin and scans it as a single file (`SKILL.md` by default).
Input is capped at 10 MB.

#### SARIF Output

HoneyBadger now supports generating SARIF (Static Analysis Results Interchange Format) 2.1.0 output for integration with security tools and CI/CD pipelines:

    honeybadger scan <repo-url> --format sarif

This format is compatible with various security platforms and CI/CD systems. The SARIF output includes detailed information about each finding, including rule IDs, severity levels, file locations, and additional metadata.

##### Example Usage

```bash
honeybadger scan https://github.com/example/repo --format sarif
```

##### SARIF Output Structure

The SARIF output includes:
- **Version**: "2.1.0" 
- **Schema**: "https://json.schemastore.org/sarif-2.1.0-rtm.5.json"
- **Tool**: honeybadger driver with name and version
- **Results**: Each finding becomes a SARIF result with:
  - `ruleId`: The rule identifier
  - `level`: Severity mapping (error, warning, note)
  - `message.text`: Finding message
  - `locations.physicalLocation.artifactLocation.uri`: File path
  - `locations.physicalLocation.region.startLine`: Line number
  - `properties`: Additional metadata including rule_id, more_info_url, references, package, version, ecosystem, cve_id, fixed_in

##### Severity Mapping

| HoneyBadger Severity | SARIF Level |
|---------------------|-------------|
| CRITICAL            | error       |
| HIGH                | error       |
| MEDIUM              | warning     |
| LOW                 | note        |
| INFO                | note        |

#### Rules CLI

HoneyBadger now supports listing and explaining detection rules:

    honeybadger rules list
    honeybadger rules explain <rule-id>

This feature allows users to inspect the available detection rules, see their details, and understand what threats they are designed to catch.

##### Example Usage

```bash
# List all available rules
honeybadger rules list

# Explain a specific rule
honeybadger rules explain SECRET_IN_CODE
```

#### SSH/git@ Clone URLs

HoneyBadger now supports scanning repositories using SSH/git@ clone URLs:

    honeybadger scan git@github.com:user/repo.git

This enables scanning private repositories or repositories that are only accessible via SSH without requiring token authentication.

##### Example Usage

```bash
honeybadger scan git@github.com:user/repo.git
```

### Suppressing findings

Place a `.honeybadgerignore` file in your repository root. Each line suppresses
findings by rule ID, optionally constrained by a glob pattern or snippet SHA256:

    # Suppress all findings for a rule
    SECRET_IN_CODE

    # Suppress only in test fixtures
    SECRET_IN_CODE *.test.yaml

    # Suppress a specific snippet by SHA256
    SECRET_IN_CODE sha256:<64-hex-digit-sha256-of-the-snippet>

Suppressed findings are excluded from the verdict. A `suppression_summary`
NDJSON event is emitted when findings are suppressed. In text mode, a summary
line is printed after the verdict.

#### Trust Boundary

HoneyBadger implements a trust boundary for `.honeybadgerignore` files:

- By default, scanning an untrusted target repository cannot let its own
  `.honeybadgerignore` suppress security findings or turn FAIL/WARN into an
  unqualified PASS.

- To enable suppression from target `.honeybadgerignore` files, operators
  must explicitly configure this via `--trust-target-ignore` flag or
  `HONEYBADGER_TRUST_TARGET_IGNORE=1` environment variable.

- Operators can provide an explicit operator-supplied policy via
  `--ignore-file` flag, which is always applied regardless of target trust
  settings.

This prevents malicious packages from approving themselves by placing
suppressions in their own files.

### Rules CLI

    honeybadger rules list
    honeybadger rules explain <rule-id>

## What it checks

| Check | Scanner | Description |
|-------|---------|-------------|
| Secrets | gitleaks v8 | 800+ credential patterns, noise reduction for test files |
| CVEs | osv.dev | Batch API across Go, npm, PyPI, Rust, Ruby, Maven (8 lockfile formats) |
| curl\|bash | supplychain | Downloads and executes remote scripts |
| eval remote | supplychain | Evaluates remotely fetched code |
| Reverse shell | supplychain | nc/netcat/bash reverse shell patterns |
| Crypto mining | supplychain | Coinhive, xmrig, stratum+tcp patterns |
| Data exfil | supplychain | Webhook/requestbin exfiltration endpoints |
| Typosquat | supplychain | Edit-distance check against popular package names |
| SKILL.md fields | meta | Required fields and format validation |
| Capability drift | capability | Declared `requires.*` vs actual code: network/filesystem/bins/env reads (family+) |
| Build provenance | attestation | GitHub Attestation API + workflow check (strict+) |
| Cosign/SHA256 | attestation | Cosign signatures and checksum files present (strict+) |
| Prompt injection | skillsafety | Override phrases in 11 languages, across SKILL.md and any referenced text files (family+) |
| Homoglyphs | skillsafety | Mixed-script words (Latin+Cyrillic/Greek/Armenian) (family+) |
| Zero-width chars | skillsafety | Hidden Unicode characters in skill content (family+) |
| RTL override | skillsafety | Right-to-left text direction manipulation (family+) |
| Data exfil intent | skillsafety | Sensitive paths + external/webhook URLs correlation (family+) |
| Multi-language hiding | skillsafety | Unexpected script blocks in primary-language skills (family+) |
| MCP tool injection | mcptool | Prompt injection in MCP tool/param descriptions, titles, defaults, enums, and the SKILL.md body (family+) |
| MCP read-from-other-file | mcptool | SKILL.md directing the agent to read/see/consult a separate instruction file (family+) |
| MCP tool obfuscation | mcptool | Zero-width / homoglyph / RTL / Tags-block chars in tool definitions (family+) |
| MCP cross-tool shadowing | mcptool | One tool's description redefining another tool's behavior (family+) |
| MCP capability mismatch | mcptool | Tool declares readOnlyHint but params/source show writes (family+) |
| MCP rug pull | mcptool | Tool definitions changed since the approved baseline (family+) |

## Binary Detection

HoneyBadger implements robust binary file detection to prevent scanning of non-text content. Two approaches are used:

1. **Null-byte detection** - Checks for null bytes (0x00) in the first 512 bytes of file content
2. **UTF-8 validation** - Ensures content is valid UTF-8 encoded text

Binary files are automatically skipped during scanning to avoid processing executables, libraries, or compiled code that wouldn't benefit from security scanning rules.

## Why HoneyBadger

HoneyBadger analyzes MCP tool definitions from a caller-supplied manifest and never executes the server, unlike scanners that call `tools/list` on a live server.

| | HoneyBadger | Cisco MCP Scanner | Snyk agent-scan | Proximity |
|---|:-:|:-:|:-:|:-:|
| **Single binary** | Go | Python | Python | Python |
| **Offline mode** | yes | partial (static) | no | partial (local Ollama) |
| **MCP server mode** | yes (JSON-RPC) | scans MCP servers | scans MCP servers | scans MCP servers |
| **Paranoia levels** | 5 tiers | no | no | no |
| **SKILL.md scanning** | yes | no | yes | yes |
| **CVE scanning** | 8 lockfile formats | no | no | no |
| **Secrets detection** | gitleaks 800+ | Yara | yes (skills mode) | yes (skill scanning) |
| **Supply chain** | yes | no | no | no |
| **Attestation** | yes | no | no | no |
| **No cloud dependency** | yes | partial | no (needs Snyk API) | partial (Ollama ok) |
| **Runs on ARM/RPi** | yes | no | no | no |
| **Audit trail** | JSONL | no | no | no |

## Integrations

| Platform | Type | Guide |
|----------|------|-------|
| Claude Code | Skill + MCP + Hook | [docs/CLAUDE_CODE.md](docs/CLAUDE_CODE.md) |
| OpenAI Codex CLI | Hook | [docs/integrations/codex-cli.md](docs/integrations/codex-cli.md) |
| FamClaw | Built-in pipeline | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| OpenClaw | Skill | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| PicoClaw | Skill | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| NanoBot | Skill | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| CI/CD | CLI | [docs/EXAMPLES.md](docs/EXAMPLES.md) |
| MCP | JSON-RPC stdio | [docs/EXAMPLES.md](docs/EXAMPLES.md) |

## Paranoia levels

| Level | Scanners | LLM | Blocks on |
|-------|----------|-----|-----------|
| off | None | No | Nothing |
| minimal | secrets, cve | No | CRITICAL |
| family | secrets, cve, supplychain, meta, capability, skillsafety | Yes | HIGH+ |
| strict | family + attestation | Yes | MEDIUM+ (WARN=FAIL) |
| paranoid | family + attestation | Yes | LOW+ |

Note: the allowlist previously advertised for the `paranoid` tier is not yet
implemented — `paranoid` adds no scanner beyond `strict`; it only blocks on
LOW+ and escalates WARN to FAIL. See the "Allowlist config for paranoid mode"
known gap in [CONTRIBUTING.md](CONTRIBUTING.md).

## Output

Newline-delimited JSON streamed to stdout. Events: progress, finding, cve, health, attestation, sandbox, suppression_summary, result.

Findings include rule metadata when available: `rule_id`, `more_info_url`, and `references` from the source YAML rule.
In text mode, the severity tag shows `[SEVERITY rule_id]` and a `→ url` line links to further documentation.

CVE severity is graded from the CVSS v3/v4 score, fetching the full osv.dev record when the batch response omits it. When no CVSS score is available, severity falls back to `MEDIUM` and the finding carries `reason: severity_unknown` so a fallback MEDIUM is distinguishable from a graded one.

Exit codes: 0=PASS, 1=WARN, 2=FAIL, 3=error, 4=INCOMPLETE (a required check did not complete).

## Audit trail

`--db <path>` appends one JSON record (JSONL) per scan to `<path>` — a
line-delimited text file, not a database. Each record carries the same
fields as the final `result` event, plus an additive `provenance` block that
lets a downstream approver answer, from the record alone, what was scanned,
with which rules, and which checks completed:

| Field | Meaning |
|-------|---------|
| `provenance.source_digest` | SHA256 of the scanned repository content — the same value `--installed-sha` compares against |
| `provenance.rules_digest` | SHA256 of the loaded rule set — one canonical identity line per rule covering every field that affects detection, including the pattern regexes themselves |
| `provenance.rules_dir` | user rule dir merged over the embedded rules (empty when only embedded rules were in effect) |
| `provenance.policy_trusted` | whether the target-authored `.honeybadgerignore` was trusted (`--trust-target-ignore` / `HONEYBADGER_TRUST_TARGET_IGNORE=1`) |
| `provenance.suppress` | suppression decisions: count, applied vs ignored policy sources, and the rule IDs that matched |
| `provenance.checks` | per-scanner status — `"ok"` or `"error: <message>"` — so a failed check cannot masquerade as a completed one |

Records written before the provenance block was added remain decodable; the
block is purely additive. An audit write failure warns on stderr and fails
the gate (non-zero exit): a scan that cannot leave a durable receipt never
exits 0.

A matching `--installed-sha` only short-circuits to PASS when the audit DB
(`--db`) already holds a complete PASS record for the same source content
under the same policy (paranoia level, rules digest, trust decision), with no
failed checks. Without such a record the full scan runs — a
caller-supplied digest alone never authorizes PASS. A reused PASS is appended
to the audit DB as a receipt record with `"audit_reused": true`; `--force`
bypasses reuse entirely.

## Project structure

```
honeybadger/
├── cmd/honeybadger/
│   ├── main.go              # CLI entry point — full pipeline wiring
│   ├── mcp.go               # MCP server mode — JSON-RPC over stdio
│   ├── main_test.go         # attestation-present unit tests
│   ├── mcp_test.go          # MCP server tests via in-process client
│   ├── integration_test.go  # CLI + MCP integration tests (build tag: integration)
│   ├── e2e_test.go          # E2E stdio MCP server subprocess tests
│   ├── hook_test.go         # skill-hook exit-code contract tests (Unix/jq)
│   ├── resolve_target_ignore_test.go  # target .honeybadgerignore filesystem-fallback tests
│   ├── scan_fixture_test.go           # suppression-scenario scan fixture tests
│   ├── suppression_order_test.go      # NDJSON suppression_summary-after-result order (build tag: integration)
│   ├── ignore_behavior_test.go        # ignore-policy behavior tests
│   └── ignore_policy_error_test.go    # operator policy load error-message tests
├── internal/
│   ├── engine/
│   │   ├── engine.go        # Verdict computation, tier/sandbox detection, scanner list builder
│   │   ├── events.go        # NDJSON event envelopes (progress, sandbox, health, result)
│   │   └── engine_test.go
│   ├── fetch/
│   │   ├── fetch.go         # Repo type, Route(), Fetcher interface
│   │   ├── fetch_test.go
│   │   ├── github.go        # GitHub fetcher
│   │   ├── gitlab.go        # GitLab fetcher
│   │   ├── stdin.go         # Stdin fetcher (piped input via -)
│   │   ├── stdin_test.go
│   │   └── tarball.go       # Tarball fetcher
│   ├── ignore/
│   │   ├── ignore.go        # .honeybadgerignore parser and finding filter
│   │   ├── ignore_test.go
│   │   └── ignore_integration_test.go
│   ├── report/
│   │   ├── types.go         # Emitter interface
│   │   ├── ndjson.go        # NDJSON streaming emitter
│   │   ├── ndjson_test.go
│   │   ├── text.go          # Human-readable text emitter
│   │   ├── text_test.go
│   │   ├── llm.go           # LLM prompt assembly + verdict calling
│   │   ├── llm_test.go
│   │   ├── sarif.go         # SARIF 2.1.0 emitter
│   │   └── sarif_test.go
│   ├── rules/
│   │   ├── rules.go         # RuleSet loading (embedded + user YAML, by-ID merge)
│   │   ├── types.go         # Rule, PatternDef, CompiledPattern types
│   │   ├── compile.go       # Rule validation + regex compilation
│   │   ├── eval.go          # MatchLine / HasPackage rule evaluation
│   │   └── rules_test.go
│   ├── scan/
│   │   ├── finding.go       # Finding struct, severity constants, ParanoiaLevel, Options
│   │   ├── finding_test.go
│   │   ├── scan.go          # ScanFunc type, RunAll (concurrent runner with fan-in)
│   │   ├── scan_test.go
│   │   ├── helpers.go       # WalkCode, IsPlaceholder, Redact, EditDistance, IsBinaryFile
│   │   ├── fileclass.go     # File-role classifier (Code/Prose/Comment/Test/Corpus/Unknown), described-context severity reduction
│   │   ├── fileclass_test.go
│   │   ├── markdown.go      # Markdown code-block vs prose discrimination
│   │   ├── markdown_test.go
│   │   ├── event.go         # Event interface + RuntimeError (non-verdict scanner failures)
│   │   └── binary.go        # Shared binary detection functions
│   ├── scanner/
│   │   ├── secrets/
│   │   │   ├── secrets.go       # Secrets scanner (gitleaks-powered)
│   │   │   └── secrets_test.go
│   │   ├── supplychain/
│   │   │   ├── supplychain.go   # Supply chain risk patterns + typosquat detection
│   │   │   └── supplychain_test.go
│   │   ├── cve/
│   │   │   ├── cve.go           # CVE scanner via osv.dev API
│   │   │   ├── deps.go          # Dependency parser (8 lockfile formats)
│   │   │   ├── cve_test.go
│   │   │   └── deps_test.go
│   │   ├── meta/
│   │   │   ├── meta.go          # SKILL.md meta scanner
│   │   │   └── meta_test.go
│   │   ├── capability/
│   │   │   ├── capability.go    # Capability drift scanner (requires vs code)
│   │   │   ├── network.go       # Network capability evidence detection
│   │   │   ├── filesystem.go    # Filesystem capability evidence detection
│   │   │   ├── bins.go          # Executable invocation detection
│   │   │   ├── env.go           # Environment variable read detection
│   │   │   └── capability_test.go
│   │   ├── skillsafety/
│   │   │   ├── scanner.go       # Skill-safety scanner entry point (extract → evaluate → findings)
│   │   │   ├── signals.go       # Structured signal extraction from skill files
│   │   │   ├── extract.go       # Prompt-injection override-phrase extraction
│   │   │   ├── evaluate.go      # Safety-rule evaluation over extracted signals
│   │   │   ├── language.go      # Primary-language / script-block detection
│   │   │   ├── unicode.go       # Zero-width / homoglyph / RTL codepoint detection
│   │   │   ├── evaluate_test.go
│   │   │   ├── extract_test.go
│   │   │   ├── language_test.go
│   │   │   ├── scanner_test.go
│   │   │   └── unicode_test.go
│   │   ├── attestation/
│   │   │   ├── attestation.go   # Attestation verification scanner
│   │   │   └── attestation_test.go
│   │   └── mcptool/
│   │       ├── mcptool.go           # MCP tool scanner entry point
│   │       ├── manifest.go          # tools/list JSON loader
│   │       ├── model.go             # MCP tool definition types
│   │       ├── detect.go            # Top-level detection dispatcher
│   │       ├── extract.go           # Source-based tool extraction (no manifest)
│   │       ├── textfields.go        # Text field enumeration across tool structs
│   │       ├── injection.go         # Prompt-injection pattern detection
│   │       ├── unicode.go           # Zero-width / homoglyph / RTL / Tags-block detection
│   │       ├── shadowing.go         # Cross-tool shadowing detection
│   │       ├── capability.go        # readOnlyHint vs params/source mismatch detection
│   │       ├── rugpull.go           # Baseline diff / rug-pull detection
│   │       ├── mcptool_test.go
│   │       ├── manifest_test.go
│   │       ├── detect_test.go
│   │       ├── extract_test.go
│   │       ├── textfields_test.go
│   │       ├── injection_test.go
│   │       ├── unicode_test.go
│   │       ├── shadowing_test.go
│   │       ├── capability_test.go
│   │       ├── rugpull_test.go
│   │       └── integration_test.go
│   ├── store/
│   │   ├── audit.go          # JSONL audit trail writer
│   │   └── audit_test.go
│   └── testfixture/
│       ├── fixtures.go       # Builder functions returning *fetch.Repo with in-memory files
│       ├── fixtures_test.go  # Smoke tests for all fixtures
│       └── mock_osv.go       # Mock osv.dev server for testing CVE scanner
├── rules/
│   ├── supplychain/               # Supply-chain detection YAML rules
│   ├── skillsafety/               # Skill-safety detection YAML rules
│   └── mcptool/
│       ├── concealment.yaml       # Concealment / obfuscation prompt-injection patterns
│       ├── threat-framing.yaml    # Threat-framing prompt-injection patterns
│       └── silent-redirect.yaml   # Silent-redirect prompt-injection patterns
├── .github/
│   ├── dependabot.yml
│   └── workflows/
│       ├── ci.yml
│       ├── codeql.yml
│       └── release.yml
├── docs/
│   ├── INSTALLATION.md       # Installation guide for all runtimes
│   ├── CLAUDE_CODE.md        # Claude Code integration guide (MCP config, hooks)
│   ├── EXAMPLES.md           # CLI and MCP usage examples
│   └── docs_test.go          # Doc validation tests (11 functions, 35 checks)
├── .gitignore
├── .goreleaser.yml           # GoReleaser config: builds, signing, Docker, SBOM, changelog
├── Dockerfile                # Multi-stage distroless image (local dev)
├── Dockerfile.goreleaser     # GoReleaser Docker image (pre-built binary)
├── go.mod
├── go.sum
├── Makefile
├── README.md
├── SECURITY.md
└── SKILL.md                  # AgentSkills manifest for skill registries
```

## Status

**v0.8.2 released** -- [download binaries](https://github.com/famclaw/honeybadger/releases/tag/v0.8.2)

Eight scanners: secrets, cve, supplychain, meta, capability, skillsafety,
attestation, mcptool. The `mcptool` scanner analyzes MCP tool definitions for
poisoning, cross-tool shadowing, capability mismatch, and rug-pull drift.
Detection rules are YAML-defined and runtime-extensible. The release SHA256SUMS
file is signed with Sigstore cosign; SPDX SBOMs attached to every release.

File-role classification distinguishes a threat *described* in documentation
or defined in a rule corpus from one *present* in executable code, so
HoneyBadger passes its own scan cleanly at every paranoia tier.

See [CHANGELOG.md](CHANGELOG.md) for version history.

## Building

    make build              # current platform
    make cross              # all 5 targets (linux arm64/armv7/amd64, darwin arm64/amd64)
    make test               # run all tests
    make self-check         # scan ourselves at strict paranoia (requires prior release)
    make self-check-bootstrap  # scan at minimal paranoia (for initial releases only)
    make release-dry        # test GoReleaser locally (snapshot, no publish)

## Extending with custom rules

Detection rules are YAML files embedded in the binary. Add custom rules at
runtime by dropping `.yaml` files into `~/.honeybadger/rules/` (or set
`HONEYBADGER_RULES_DIR`):

    mkdir -p ~/.honeybadger/rules/custom
    cat > ~/.honeybadger/rules/custom/my-rule.yaml << 'EOF'
    id: my_custom_check
    kind: pattern
    scanner: supplychain
    category: custom
    severity: HIGH
    signal: file_content
    patterns:
      - regex: 'SOME_DANGEROUS_PATTERN'
        description: "My custom detection"
    message: "Custom rule matched"
    EOF
    honeybadger scan ./my-project  # custom rule will fire

See [rules/README.md](rules/README.md) for the full format spec.

## Release Checklist

1. `make self-check` passes at strict paranoia (or `self-check-bootstrap` for first release)
2. Tag: `git tag vX.Y.Z && git push origin vX.Y.Z`
3. GoReleaser builds, signs, and publishes via `.github/workflows/release.yml`
4. Verify release: see [SECURITY.md](SECURITY.md#verifying-release-artifacts)
5. Set GitHub topics: `security`, `mcp`, `supply-chain`, `scanner`, `agentskills`, `golang`

## License

[MIT](./LICENSE)
