# Changelog

## v0.8.2

### Fixed

- **Fail-closed verdict and audit integrity hardening (#130):** Tightened verdict computation and audit record integrity so incomplete or errored scanner paths fail closed rather than silently passing.
- **Fetch containment hardening (#131):** Added egress policy enforcement, path confinement, archive extraction budgets, and coverage-gap reporting for remote fetches.
- **LLM secret-span redaction (#132):** Redacts detected secret spans from LLM inputs and model-derived outputs before sending or emitting reports.
- **GitHub fetch quota budgeting and commit-pinned resume (#133):** Tracks GitHub API quota budgets, surfaces auth mode clearly, and pins resume state to exact commit SHAs.

### Dependencies

- Bumped `github.com/mark3labs/mcp-go` from 1.4.0 to 1.8.0 (#124, #125, #129) and `github/codeql-action` from 4.39.1 to 4.39.6 (#123, #126, #128).

## v0.8.1 (preparation)

### Changed

- v0.8.1 is the recut of the v0.8.0 preparation content. The v0.8.1 tag will be cut against merged main (current head `539ecdc4` plus this content-alignment commit) immediately after this preparation PR is merged (Step 2 of the recovery).
- `README.md` Status and `RELEASE_NOTES.md` now reference the v0.8.1 release locations (Go install, Docker, binary download, cosign verify, compare URL).

### Fixed

- Release-tag correction: the existing `v0.8.0` tag points at commit `d991bc33` (#120), the main head before the README status repair (#121) landed; the Release workflow run for that tag failed and no v0.8.0 release was published. The v0.8.0 tag object is preserved unchanged as an un-released artifact.
- The README status repair from #121 ships as part of the v0.8.1 content rather than being re-released under the v0.8.0 identifier.

## v0.8.0 (preparation)

### Added

- #117: Added structured evidence receipts that record executed checks, findings, exceptions, pinned build actions, and published assets. Receipt digests are content hashes, not signatures; artifact verification is only `verified` when a computed SHA256 matches a trusted registered baseline. Remote fetch-and-compare and signed receipt export remain unimplemented placeholders.
- #119: Added an additive provenance block to audit records with source digest, rules digest, user rule directory, ignore trust decision, suppression decisions, and per-check completion/failure status. Existing JSONL records remain decodable.

### Fixed

- #118: Paranoia comparisons are ordinal; `off` and `minimal` no longer invoke LLM verdict processing. High-EPSS enrichment can raise or annotate severity but never downgrades a CRITICAL CVSS finding (including when KEV is absent).
- Release self-check now validates the complete NDJSON stream, requires exactly one top-level result record, and cross-checks the scanner exit code against its verdict before accepting PASS/WARN.

### Changed

- #115: Updated the CodeQL action dependency (build/CI only).
- #116: Updated `mcp-go` from 1.3.0 to 1.4.0.
- #118: Result events now include `attested_basis`; `workflow_configured` describes detected workflow configuration, not cryptographic verification. A source scan does not verify a release signature.
- Removed the unapproved AI-generated release-notes action; release notes are authored and deterministic.

## v0.7.0 (2026-10-20)

### Added

- #109: CVE findings incorporate KEV and EPSS exploitation intelligence.
- #114: File-role classification distinguishes described threats from contained threats; descriptive context is annotated rather than suppressed, including the dedicated test and rule-corpus roles. The paranoid self-scan uses classification instead of repository-specific suppressions.
- Added remote-content pinning and explicit incomplete-coverage reporting (#101), and nested glob suppression matching (#113).

### Fixed

- #95/#114: Target `.honeybadgerignore` is untrusted by default; described-context roles retain annotated findings instead of silently dropping them.
- #84: `--force` performs analysis rather than returning PASS without scanning.
- #94: Scanner runtime errors participate in verdict calculation and cannot produce a clean PASS.
- #99: Offline mode rejects remote targets before fetching.
- #96: SARIF output is emitted as one valid document.
- #107: Corrected attestation claims and version references in documentation.

### Changed

- Dependency and documentation updates included in the v0.7.0 release; see the tagged release for the full commit-level list.

## v0.6.2 -- 2026-07-15

### Added

- skillsafety: hardened famclaw skill vetting (env allowlist and overbroad-trigger rules) (#75).

### Fixed

- Self-references in comments and text are now classified as describe-not-contain in
  the paranoid self-scan, so rule corpora and docs no longer self-trigger
  (fewer false positives); self-check added to CI (#76).

## v0.6.1 -- 2026-07-14

### Fixed

- Release-pipeline build-provenance attestation now targets the `SHA256SUMS`
  checksums file (`subject-path: dist/SHA256SUMS`) instead of the per-binary
  glob `dist/honeybadger-*` (#73).

## v0.6.0 -- 2026-07-13

### Added
- SARIF 2.1.0 output emitter (`--format sarif`, #69)
- rules CLI list/explain commands (#70)
- SSH/git@ clone URL support (#71)
- CVE severity preservation: when the osv.dev batch response lacks a CVSS
  score, the CVE scanner fetches the full record from `/v1/vulns/{id}` (cached
  per scan, rate-limited between fetches) and grades severity from it.
- `CVSS_V4` vector strings are now scored alongside `CVSS_V3`, using the v4
  impact metric names (`VC`/`VI`/`VA`). The highest score across all CVSS
  entries wins.
- `reason` field on findings (`severity_unknown`): when no CVSS score can be
  found even after the follow-up fetch, severity falls back to `MEDIUM` and the
  CVE finding is tagged `reason: severity_unknown`, so operators can tell a
  fallback MEDIUM from a genuinely graded medium-severity vulnerability.
- CVE findings now carry an osv.dev `references` link
  (`https://osv.dev/vulnerability/{id}`).
- `scan.IsTextFile`: classifies a file as text-like (by known extension or a
  90%-printable-ASCII heuristic over the first 512 bytes) so injection scanning
  can extend past `.md` to referenced instruction files.
- `mcp-read-from-other-file` finding (mcptool, MEDIUM): flags a SKILL.md that
  directs the agent to read/see/consult a separate instruction file, even when
  the referenced file is clean.

### Fixed
- Two-file injection blind spot: the skillsafety scanner now scans override
  phrases across every text-like file, and the mcptool injection scanner also
  scans the SKILL.md body — previously an attacker could hide the payload in a
  referenced file (e.g. `REFERENCE.md`) that SKILL.md pointed to. Binary files
  are skipped via null-byte detection.

## v0.5.1 -- 2026-05-16

### Fixed
- Self-check false positives: HoneyBadger now passes its own scan at every
  paranoia tier (`minimal`/`family`/`strict`/`paranoid` all PASS). Previously
  the repo failed its own scan above `minimal`, which stripped all signal from
  a `FAIL` verdict at four of five tiers.

### Added
- File-role classification (`internal/scan/fileclass.go`): every scanned file
  is classified as code, test, documentation, config, or rule corpus. Findings
  in test fixtures and in HoneyBadger's own rule definitions are dropped;
  findings in documentation are downgraded. A threat *described* in prose is no
  longer scored like a threat *present* in executable code. The rule-corpus
  role is content-sniffed, so it does not blind scans of third-party repos.
- Markdown-aware documentation handling (`internal/scan/markdown.go`): a
  detector match in prose (a sentence, a table cell) is dropped; a match inside
  a fenced or indented code block is reduced to INFO.
- `scan.IsApplicationRepo`: the capability-drift and skillsafety exfil-intent
  scanners are skill-oriented; they no longer run across the source tree of a
  compiled application that merely bundles a `SKILL.md`.
- `TestCLI_SelfScanNoFalsePositive` regression guard.

### Changed
- `ComputeVerdict`: INFO findings never escalate the verdict. At `paranoid`,
  the WARN band coincided with INFO severity, so a single informational
  finding escalated to FAIL.
- `attestation`: missing SHA256SUMS / cosign signatures are release-artifact
  checks — reported at INFO for source-tree scans, and only at HIGH/MEDIUM
  when a packaged release artifact is scanned.
- The release-workflow self-check gate is tightened from `--paranoia minimal`
  to `--paranoia paranoid`.

## v0.5.0 -- 2026-05-16

### Added
- `mcptool` scanner (8th scanner): analyzes MCP tool definitions for prompt
  injection, Unicode obfuscation, cross-tool shadowing, capability mismatch,
  and rug-pull drift. Fed by a caller-supplied `--tool-manifest` (MCP
  `tools/list` JSON) or, when absent, best-effort source extraction.
- `--tool-manifest` and `--tool-baseline` CLI flags.
- `mcp-no-tools-found` finding -- an MCP server whose tools cannot be analyzed
  no longer passes silently.
- `rules/mcptool/` YAML rule directory (concealment / threat-framing /
  silent-redirect prompt-injection patterns).

## v0.4.0 -- 2026-05-15

### Added
- `capability` scanner: detects drift between `requires.{network,filesystem,bins,env_optional}` declared in `SKILL.md` frontmatter and the actual code. Active contradictions (declared:false but used) are SevHigh; undeclared usage is SevMedium. Runs at family/strict/paranoid paranoia. Per-file findings with `cap-*-drift` RuleIDs; skips `_test.go` / `testdata/` / `testfixture/`.

### Changed
- `Options.Rules` is now `*rules.RuleSet` (was `interface{}`). Compile-time type safety replaces runtime assertions; the misleading "import cycle" comment is removed.
- Scanner runtime errors (panics, external-tool failures) are now `RuntimeError` events distinct from security findings. A panicking scanner no longer flips a clean repo to FAIL.
- `RunAll` returns `<-chan scan.Event` (a sealed union of `Finding` and `RuntimeError`) instead of `<-chan Finding`.
- `ScanFunc` signature gains a `chan<- RuntimeError` parameter for reporting scanner-internal failures.
- `run()` parameters extracted into a `runConfig` struct (was 16 positional parameters).
- Scan events (`SandboxEvent`, `HealthEvent`, `ResultEvent`, `ResultEarlyEvent`, `SuppressionEvent`, `ProgressEvent`) are typed structs in `internal/engine/events.go` instead of `map[string]any` literals.
- `TextEmitter.Emit` is now atomic — multi-line findings can no longer be interleaved by concurrent emitters.
- `DetectSandbox` on macOS verifies `sandbox-exec` via `exec.LookPath` instead of assuming presence.
- `meta.parseFrontmatter` exported as `meta.ParseFrontmatter` for reuse by the `capability` scanner.
- `meta` scanner narrowed to frontmatter validation only. Network / filesystem / exec drift detection moved into the new `capability` scanner.

### Fixed
- `Emit()` errors in the CLI are now handled — a broken pipe no longer produces empty output with exit code 0.
- `WriteAudit` calls `f.Sync()` so audit data reaches disk before the function returns.
- `interface{}` replaced with `any` in `internal/fetch/github.go`.
- `fmt.Sprintf("%x", …)` replaced with `hex.EncodeToString` in `ComputeRepoHash` and `CheckToolHash`.

### Removed
- `SevError` severity. Scanner runtime errors are now `RuntimeError` events.

## v0.3.0 -- 2026-04-08

### Added
- `.honeybadgerignore` file support for suppressing findings by rule ID, glob, or SHA256
- Piped input via `honeybadger scan -` (treats stdin as SKILL.md, 10 MB cap)
- New NDJSON event type `suppression_summary`

### Changed
- Detection rules migrated from Go to YAML. All skillsafety and supplychain patterns are now defined in `rules/*.yaml` files embedded at build time. Zero behavior change for existing users.

### Added
- Runtime rule extension -- drop YAML files into `~/.honeybadger/rules/` (or set `HONEYBADGER_RULES_DIR`) to add custom detection rules without rebuilding the binary.
- `--rules-dir <path>` CLI flag to override the user rules directory.
- `rules/README.md` -- format spec and contribution guide for YAML detection rules.
- Rule metadata propagation: findings now carry `rule_id`, `more_info_url`, and `references` from their source YAML rule. Text output shows `[SEVERITY rule_id]` and a `→ url` line when metadata is present. LLM prompt references rule IDs in reasoning.

### Fixed
- Rule loading is now the sole code path -- hardcoded Go fallbacks deleted
- Dictionary rule metadata (severity, message) now flows to typosquat findings
- `--rules-dir` flag now works in MCP server mode (flag > env var > default)

### Removed
- Hardcoded pattern globals (`overridePatterns`, `sensitivePathPatterns`, `webhookDomains`, `popularPackages`, `supplyChainPatterns`, `compiledPatterns`)

### Notes
- Correlation rules (rules that combine multiple signals) remain in Go code. Pattern and dictionary rules live in YAML. See `rules/README.md` for details.

## v0.2.1 -- 2026-04-07

### Added
- Multi-language prompt injection detection: Chinese, Russian, Spanish, French, German, Japanese, Korean, Arabic, Portuguese, Italian (10 new languages, 11 total)
- Homoglyph detection -- flags words mixing Latin/Cyrillic/Greek/Armenian scripts within a single word

### Fixed
- Skillsafety scanner no longer misses non-English instruction smuggling

## v0.2.0 -- 2026-04-07

### Added
- Skillsafety scanner: prompt injection, Unicode obfuscation, data exfiltration intent, multi-language hiding
- Typosquat dictionary expanded to 53 packages
- Integration docs: Claude Code hook guide, Codex CLI hook guide
- Integrations table in README

## v0.1.0 -- 2026-04-06

First release. 5 cross-compiled binaries (linux amd64/arm64/armv7, darwin
amd64/arm64) with cosign signatures, SPDX SBOMs, and build attestation.

### Scanners
- **Secrets** -- gitleaks v8, 800+ credential patterns with noise reduction
- **Supply chain** -- curl|bash, eval, reverse shell, crypto mining, typosquatting detection
- **CVE** -- osv.dev batch API across Go, npm, PyPI, Rust, Ruby, Maven (8 lockfile formats)
- **SKILL.md meta** -- declared vs actual permissions mismatch
- **Attestation** -- build provenance, cosign verification, SHA256SUMS (strict/paranoid only)

### Features
- CLI: `honeybadger scan <url>` with 5 paranoia levels (off/minimal/family/strict/paranoid)
- MCP server mode: `honeybadger --mcp-server` (JSON-RPC over stdio)
- NDJSON and human-readable text output
- LLM-assisted verdict (optional, any OpenAI-compatible endpoint)
- JSONL audit trail
- Fetch: GitHub API, GitLab API, tarball, local directory
- Offline mode: `--offline` for air-gapped environments
- LLM timeout: `--llm-timeout` flag and `HONEYBADGER_LLM_TIMEOUT` env var

### CI/CD
- govulncheck, CodeQL, dependabot
- GoReleaser with self-check gate (HoneyBadger scans itself before release)
- Cosign keyless signing (Sigstore), SPDX SBOMs via syft
- Build attestation via GitHub Actions

### Docs
- `docs/INSTALLATION.md` -- installation guide for FamClaw, OpenClaw, PicoClaw, NanoBot
- `docs/EXAMPLES.md` -- CLI and MCP usage examples, NDJSON event format
- `SKILL.md` -- AgentSkills manifest for skill registries
- `SECURITY.md` -- vulnerability reporting and binary verification

### Known issues
- armv7 SBOM named `arm` instead of `armv7` (fixed in code, will ship in v0.1.1)
