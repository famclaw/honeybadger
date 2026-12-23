package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/server"

	"github.com/famclaw/honeybadger/internal/engine"
	"github.com/famclaw/honeybadger/internal/fetch"
	"github.com/famclaw/honeybadger/internal/ignore"
	"github.com/famclaw/honeybadger/internal/report"
	"github.com/famclaw/honeybadger/internal/rules"
	"github.com/famclaw/honeybadger/internal/scan"
	"github.com/famclaw/honeybadger/internal/store"
)

// Version is injected at build time via ldflags.
var Version = "dev"

func main() {
	// Read environment variables
	llmEndpoint := envOrDefault("HONEYBADGER_LLM", "")
	llmKey := envOrDefault("HONEYBADGER_LLM_KEY", "")
	llmModel := envOrDefault("HONEYBADGER_LLM_MODEL", "")
	githubToken := envOrDefault("GITHUB_TOKEN", "")
	gitlabToken := envOrDefault("GITLAB_TOKEN", "")
	// HONEYBADGER_MAX_FILE_BYTES is honored by the fetcher; see docs/coverage.md

	// Define flags
	paranoia := flag.String("paranoia", "family", "paranoia level: off|minimal|family|strict|paranoid")
	format := flag.String("format", "ndjson", "output format: ndjson|text")
	llm := flag.String("llm", llmEndpoint, "LLM endpoint override (OpenAI-compatible: base URL, base URL + /v1, or full /v1/chat/completions path)")
	db := flag.String("db", "", "JSONL path for audit trail (one JSON record per scan)")
	installedSHA := flag.String("installed-sha", "", "installed commit SHA")
	installedToolHash := flag.String("installed-tool-hash", "", "installed tool hash")
	force := flag.Bool("force", false, "force scan even if already audited")
	offline := flag.Bool("offline", false, "offline mode -- skip network checks")
	path := flag.String("path", "", "subdirectory within repo")
	llmTimeout := flag.Duration("llm-timeout", 5*time.Minute, "LLM call timeout (default 5m)")
	rulesDir := flag.String("rules-dir", "", "custom rules directory")
	toolManifest := flag.String("tool-manifest", "", "path to MCP tools/list JSON for tool-definition analysis")
	toolBaseline := flag.String("tool-baseline", "", "path to approved MCP tools/list JSON for rug-pull diffing")
	ignoreFile := flag.String("ignore-file", "", "path to operator-supplied .honeybadgerignore policy")
	trustTargetIgnore := flag.Bool("trust-target-ignore", false, "trust target-authored .honeybadgerignore (default: false)")
	noCache := flag.Bool("no-cache", false, "disable the commit-pinned resume cache (fetched files are not persisted to disk)")
	// --mcp-server and --version are handled before flag.Parse (see below)

	// Extract subcommand before parsing flags.
	// This allows: honeybadger scan <url> --paranoia strict
	args := os.Args[1:]
	subcommand := ""
	var repoURL string
	var remaining []string

	for i, arg := range args {
		if arg == "--version" || arg == "-version" {
			fmt.Println("honeybadger", Version)
			os.Exit(0)
		}
		if arg == "--mcp-server" || arg == "-mcp-server" {
			// Extract --rules-dir if present in args.
			var mcpRulesDir string
			for j, a := range args {
				if (a == "--rules-dir" || a == "-rules-dir") && j+1 < len(args) {
					mcpRulesDir = args[j+1]
				}
			}
			if err := serveMCP(mcpRulesDir); err != nil {
				fmt.Fprintf(os.Stderr, "mcp server error: %v\n", err)
				os.Exit(1)
			}
			return
		}
		if arg == "scan" && subcommand == "" {
			subcommand = "scan"
			// Next non-flag arg is the repo URL
			for j := i + 1; j < len(args); j++ {
				if repoURL == "" && (!strings.HasPrefix(args[j], "-") || args[j] == "-") {
					repoURL = args[j]
				} else {
					remaining = append(remaining, args[j])
				}
			}
			break
		}
		if arg == "rules" && subcommand == "" {
			subcommand = "rules"
			// Process rules subcommands
			if len(args) > i+1 {
				// Check for subcommands like "list" or "explain"
				if args[i+1] == "list" || args[i+1] == "explain" {
					// Set up remaining args for further processing
					remaining = args[i+2:]
				}
			}
			break
		}
	}

	if subcommand != "scan" && subcommand != "rules" {
		fmt.Fprintln(os.Stderr, "usage: honeybadger scan <repo-url> [flags]")
		fmt.Fprintln(os.Stderr, "       honeybadger rules list")
		fmt.Fprintln(os.Stderr, "       honeybadger rules explain <rule-id>")
		flag.PrintDefaults()
		os.Exit(1)
	}
	if subcommand == "scan" && repoURL == "" {
		fmt.Fprintln(os.Stderr, "error: scan requires a <repo-url> argument")
		os.Exit(1)
	}

	// Parse remaining flags after extracting subcommand and URL
	if err := flag.CommandLine.Parse(remaining); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	// Handle rules subcommands
	if subcommand == "rules" {
		// Handle rules list and rules explain
		if len(remaining) > 0 {
			if remaining[0] == "list" {
				os.Exit(handleRulesList(*rulesDir))
			} else if remaining[0] == "explain" && len(remaining) > 1 {
				os.Exit(handleRulesExplain(remaining[1], *rulesDir))
			}
		}
		// Default help for rules
		fmt.Fprintln(os.Stderr, "usage: honeybadger rules list")
		fmt.Fprintln(os.Stderr, "       honeybadger rules explain <rule-id>")
		os.Exit(1)
	}

	cfg := runConfig{
		RepoURL:           repoURL,
		Paranoia:          *paranoia,
		Format:            *format,
		LLMEndpoint:       *llm,
		DBPath:            *db,
		InstalledSHA:      *installedSHA,
		InstalledToolHash: *installedToolHash,
		Force:             *force,
		Offline:           *offline,
		SubPath:           *path,
		LLMKey:            llmKey,
		LLMModel:          llmModel,
		GithubToken:       githubToken,
		GitlabToken:       gitlabToken,
		LLMTimeout:        *llmTimeout,
		RulesDir:          *rulesDir,
		ToolManifest:      *toolManifest,
		ToolBaseline:      *toolBaseline,
		IgnoreFile:        *ignoreFile,
		TrustTargetIgnore: *trustTargetIgnore,
		NoCache:           *noCache,
	}
	exitCode, err := run(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(exitCode)
}

// runConfig groups the inputs to run() so callers don't have to thread
// 16 positional arguments through the call site.
type runConfig struct {
	RepoURL           string
	Paranoia          string
	Format            string
	LLMEndpoint       string
	DBPath            string
	InstalledSHA      string
	InstalledToolHash string
	Force             bool
	Offline           bool
	SubPath           string
	LLMKey            string
	LLMModel          string
	GithubToken       string
	GitlabToken       string
	LLMTimeout        time.Duration
	RulesDir          string
	ToolManifest      string
	ToolBaseline      string
	IgnoreFile        string
	TrustTargetIgnore bool
	NoCache           bool
}

// resolveCacheDir returns the resume-cache directory: empty when caching is
// disabled (--no-cache on the CLI, no_cache over MCP), otherwise the location
// from fetch.DefaultCacheDir, where a set-but-empty HONEYBADGER_CACHE_DIR is
// also an explicit opt-out.
func resolveCacheDir(disabled bool) string {
	if disabled {
		return ""
	}
	return fetch.DefaultCacheDir()
}

func run(cfg runConfig) (int, error) {
	start := time.Now()
	ctx := context.Background()

	// Load rules
	dir := cfg.RulesDir
	if dir == "" {
		dir = os.Getenv("HONEYBADGER_RULES_DIR")
	}
	rs, err := rules.Load(dir)
	if err != nil {
		// Embedded rule errors are bugs; user rule errors are config mistakes.
		// Both are fatal — an incomplete rule set could silently miss threats.
		return 1, fmt.Errorf("loading rules: %w", err)
	}

	// Rule provenance: one identity line per loaded rule covering every
	// field that affects detection behavior (including the pattern regexes
	// themselves). Two rule sets with materially different detection cannot
	// claim the same digest.
	rulesDigest := store.RulesDigest(ruleIdentities(rs))

	// Determine if we should trust target ignore rules based on either:
	// 1. Explicit --trust-target-ignore flag
	// 2. HONEYBADGER_TRUST_TARGET_IGNORE=1 environment variable
	// Resolved up front: it is part of the policy fingerprint the
	// --installed-sha trust lookup matches against.
	trustTargetIgnore := cfg.TrustTargetIgnore || os.Getenv("HONEYBADGER_TRUST_TARGET_IGNORE") == "1"

	// 1. Parse paranoia level
	paranoia, err := scan.ParseParanoia(cfg.Paranoia)
	if err != nil {
		return 1, fmt.Errorf("invalid paranoia: %w", err)
	}

	// 2. Select emitter
	var emitter report.Emitter
	switch cfg.Format {
	case "text":
		emitter = report.NewTextEmitter(os.Stdout)
	case "sarif":
		emitter = report.NewSarifEmitter(os.Stdout, Version, rs)
	default:
		emitter = report.NewNDJSONEmitter(os.Stdout)
	}
	defer emitter.Close()

	// 3. Tier detection
	tier := engine.DetectTier(cfg.Offline)

	// 4. Sandbox detection and event
	sandboxAvailable, sandboxType, reason := engine.DetectSandbox()
	effectiveParanoia := string(paranoia)

	if engine.IsTermux() {
		sandboxAvailable = false
		reason = "Termux does not support sandboxing"
		if scan.ParanoiaRank(paranoia) > scan.ParanoiaRank(scan.ParanoiaFamily) {
			effectiveParanoia = string(scan.ParanoiaFamily)
		}
	}

	if err := emitter.Emit(engine.SandboxEvent{
		Type:              "sandbox",
		Available:         sandboxAvailable,
		Reason:            reason,
		SandboxType:       sandboxType,
		EffectiveParanoia: effectiveParanoia,
	}); err != nil {
		return 1, fmt.Errorf("writing output: %w", err)
	}

	fetcher, err := fetch.Route(cfg.RepoURL)
	if err != nil {
		return 1, fmt.Errorf("routing: %w", err)
	}

	// Fail-fast guard: offline mode must not contact any remote source. The
	// remote/local split is decided by the routed fetcher so URL classification
	// stays a single source of truth in the fetch package (covers https://,
	// git@, and scheme-less github.com/... / gitlab.com/... forms; local paths
	// and stdin are allowed).
	if cfg.Offline && fetch.RequiresNetwork(fetcher) {
		return 1, fmt.Errorf("--offline: target %q requires network access; supply a local path instead", cfg.RepoURL)
	}

	// Wire stdin reader for piped input
	if sf, ok := fetcher.(*fetch.StdinFetcher); ok {
		sf.Reader = os.Stdin
	}

	// Commit-pinned resume cache: a quota-exhausted rerun continues from
	// already-fetched files instead of starting over. --no-cache or an empty
	// HONEYBADGER_CACHE_DIR disables persistence entirely; a non-empty
	// HONEYBADGER_CACHE_DIR relocates it.
	cacheDir := resolveCacheDir(cfg.NoCache)
	fetchOpts := fetch.FetchOptions{
		GithubToken: cfg.GithubToken,
		GitlabToken: cfg.GitlabToken,
		SubPath:     cfg.SubPath,
		CacheDir:    cacheDir,
	}

	// Surface the GitHub auth mode (never the token) so an unauthenticated
	// 60-req/h quota is visible before a large repo exhausts it mid-scan.
	if _, ok := fetcher.(*fetch.GitHubFetcher); ok {
		if err := emitter.Emit(engine.NewProgressEvent("fetch", fetch.AuthModeNote(cfg.GithubToken != ""))); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to write progress: %v\n", err)
		}
	}

	// Emit fetch progress only after routing and the offline guard have
	// passed, so an offline remote rejection does not mislead the user with
	// a progress line before the error.
	if err := emitter.Emit(engine.NewProgressEvent("fetch", "Fetching repository...")); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to write progress: %v\n", err)
	}

	repo, err := fetcher.Fetch(ctx, cfg.RepoURL, fetchOpts)
	if err != nil {
		return 1, fmt.Errorf("fetching repo: %w", err)
	}

	// scanOpts is built once, before the trust shortcut, so the trust
	// query's expected-check set is derived from the exact options object
	// the real scan runs with. Building it from a separate literal could
	// let a record written under a narrower configuration anchor trust
	// for a broader invocation.
	effectiveParanoiaLevel, _ := scan.ParseParanoia(effectiveParanoia)
	scanOpts := scan.Options{
		Paranoia:          effectiveParanoiaLevel,
		Format:            cfg.Format,
		LLMEndpoint:       cfg.LLMEndpoint,
		LLMKey:            cfg.LLMKey,
		LLMModel:          cfg.LLMModel,
		DBPath:            cfg.DBPath,
		InstalledSHA:      cfg.InstalledSHA,
		InstalledToolHash: cfg.InstalledToolHash,
		Force:             cfg.Force,
		Offline:           cfg.Offline,
		RepoPath:          cfg.SubPath,
		GithubToken:       cfg.GithubToken,
		GitlabToken:       cfg.GitlabToken,
		LLMTimeout:        cfg.LLMTimeout,
		Rules:             rs,
		ToolManifest:      cfg.ToolManifest,
		ToolBaseline:      cfg.ToolBaseline,
	}

	// Trust-fingerprint inputs: options that change which checks this
	// invocation runs must be pinned into the audit trust query, or a PASS
	// recorded under a narrower configuration could authorize a broader
	// reuse. Declared here (before the shortcut) because the query needs
	// them, and llmRequested feeds the expected-check set.
	llmRequested := scan.AtLeast(paranoia, scan.ParanoiaFamily) && cfg.LLMEndpoint != "" && !cfg.Offline
	operatorIgnoreDigest, iodErr := operatorFileDigest(cfg.IgnoreFile)
	if iodErr != nil {
		// Fail closed: without a digest pin, trust lookup is skipped and
		// the full scan runs (and will surface the ignore-file error).
		fmt.Fprintf(os.Stderr, "warning: cannot fingerprint operator ignore file: %v; audit trust lookup skipped\n", iodErr)
	}
	// The tool manifest and baseline change what the mcptool scanner
	// analyzes (which tool definitions are checked, which removed tools
	// count as rug-pull) without changing the scanner list, so their
	// digests join the trust fingerprint: a PASS recorded under one
	// manifest or baseline must not authorize an invocation under a
	// different one (or under none).
	toolManifestDigest, tmdErr := operatorFileDigest(cfg.ToolManifest)
	if tmdErr != nil {
		fmt.Fprintf(os.Stderr, "warning: cannot fingerprint tool manifest: %v; audit trust lookup skipped\n", tmdErr)
	}
	toolBaselineDigest, tbdErr := operatorFileDigest(cfg.ToolBaseline)
	if tbdErr != nil {
		fmt.Fprintf(os.Stderr, "warning: cannot fingerprint tool baseline: %v; audit trust lookup skipped\n", tbdErr)
	}
	// The installed tool hash feeds rug-pull detection and the LLM
	// endpoint/model can escalate the verdict, so both join the trust
	// fingerprint: a PASS recorded under one tool hash or LLM identity
	// must not authorize an invocation under a different one (or under
	// none). The LLM API key is never digested or recorded.
	toolHashDigest := valueDigest(cfg.InstalledToolHash)
	llmIdentityDigest := ""
	if cfg.LLMEndpoint != "" {
		llmIdentityDigest = valueDigest(cfg.LLMEndpoint + "\x00" + cfg.LLMModel)
	}
	// The target-authored .honeybadgerignore content is resolved from the
	// fetched repo, with a filesystem fallback for local-path scans so the
	// target policy is not silently skipped when it was not captured in
	// repo.Files. When the target policy is trusted, its content decides
	// which findings are suppressed and therefore which findings a PASS
	// attests to — and a local --path scan can leave the repo-root file
	// outside the walked subtree, so the source digest does not cover it.
	// Pin its digest into the trust fingerprint (only when trusted: an
	// untrusted file never affects the verdict) so a PASS recorded under
	// one target policy cannot authorize an invocation under a different
	// one.
	targetIgnoreContent := resolveTargetIgnoreContent(repo)
	targetIgnoreDigest := ""
	if trustTargetIgnore {
		targetIgnoreDigest = valueDigest(string(targetIgnoreContent))
	}
	expectedChecks := engine.BuildScannerNames(scanOpts)
	if llmRequested {
		expectedChecks = append(expectedChecks, "llm")
	}

	// 13a. Update verification: --installed-sha
	// --force bypasses this audit cache so the scan always runs
	// ("force scan even if already audited").
	// A caller-supplied digest alone must never authorize PASS: the
	// shortcut fires only when the audit DB holds a complete PASS record
	// for this exact source content under the same policy (paranoia +
	// rules digest + trust decision + network tier + operator ignore-file
	// digest + target ignore-file digest + tool manifest/baseline digests
	// + tool hash digest + LLM identity digest + expected check coverage
	// + a fetch with zero coverage warnings).
	// Without a trusted record the full scan runs — fail-closed.
	if cfg.InstalledSHA != "" && !cfg.Force && iodErr == nil && tmdErr == nil && tbdErr == nil {
		// The current fetch's coverage state joins the trust decision:
		// coverage warnings (out-of-tree symlinks, unreadable files,
		// unopenable ZIP entries) do not change repo.Files, so the
		// source digest alone cannot see them. A PASS recorded by an
		// earlier clean scan must not authorize this invocation while
		// its fetch is coverage-incomplete; any warning forces the
		// full scan, whose verdict reflects the warnings.
		archiveHash := engine.ComputeRepoHash(repo)
		if archiveHash == cfg.InstalledSHA && cfg.DBPath != "" && len(repo.CoverageWarnings) == 0 {
			trusted, terr := store.FindTrustedPass(cfg.DBPath, store.TrustQuery{
				SourceDigest:         archiveHash,
				EffectiveParanoia:    effectiveParanoia,
				RulesDigest:          rulesDigest,
				PolicyTrusted:        trustTargetIgnore,
				Tier:                 tier,
				OperatorIgnoreDigest: operatorIgnoreDigest,
				TargetIgnoreDigest:   targetIgnoreDigest,
				ToolManifestDigest:   toolManifestDigest,
				ToolBaselineDigest:   toolBaselineDigest,
				ToolHashDigest:       toolHashDigest,
				LLMIdentityDigest:    llmIdentityDigest,
				ExpectedChecks:       expectedChecks,
			})
			if terr != nil {
				fmt.Fprintf(os.Stderr, "warning: audit trust lookup failed: %v; running full scan\n", terr)
			}
			if trusted != nil {
				// The durable receipt is written BEFORE the PASS result
				// event: a consumer gating on parsed result events must
				// never see an unqualified PASS for an invocation that
				// could not leave a receipt in the audit DB.
				receipt := store.NewReuseReceipt(trusted, archiveHash, rulesDigest, cfg.RulesDir, effectiveParanoia, string(paranoia), tier, sandboxType, operatorIgnoreDigest, targetIgnoreDigest, toolManifestDigest, toolBaselineDigest, toolHashDigest, llmIdentityDigest, trustTargetIgnore, time.Now().UTC().Format(time.RFC3339), time.Since(start).Milliseconds())
				if err := store.WriteAudit(cfg.DBPath, receipt); err != nil {
					fmt.Fprintf(os.Stderr, "warning: audit write failed: %v\n", err)
					return 1, nil
				}
				if err := emitter.Emit(engine.ResultEarlyEvent{
					Type:      "result",
					Verdict:   "PASS",
					Reasoning: fmt.Sprintf("Installed SHA matches fetched repository content; trusted prior PASS record (scanned %s) found in audit DB", trusted.ScannedAt),
				}); err != nil {
					return 1, fmt.Errorf("writing output: %w", err)
				}
				return 0, nil
			}
			// No trusted complete PASS record for this source+policy:
			// fall through and run the full scan.
		}
		// SHA differs (or no audit DB to verify against), proceed with full scan
	}

	// 7. Run scanners (scanOpts was built above the trust shortcut so the
	// expected-check set and the real scanner list share one options object)
	if err := emitter.Emit(engine.NewProgressEvent("scan", "Running security scanners...")); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to write progress: %v\n", err)
	}

	scanners := engine.BuildScannerList(scanOpts)
	events := scan.RunAll(ctx, repo, scanOpts, scanners)

	// Collect findings before emitting (suppression must happen first).
	// Runtime errors are emitted and feed into verdict computation.
	var allFindings []scan.Finding
	var runtimeErrors []scan.RuntimeError
	for ev := range events {
		switch v := ev.(type) {
		case scan.Finding:
			allFindings = append(allFindings, v)
		case scan.RuntimeError:
			runtimeErrors = append(runtimeErrors, v)
			if err := emitter.Emit(v); err != nil {
				fmt.Fprintf(os.Stderr, "warning: failed to write runtime error: %v\n", err)
			}
		}
	}

	// 13b. Update verification: --installed-tool-hash
	if cfg.InstalledToolHash != "" {
		toolFindings := engine.CheckToolHash(repo, cfg.InstalledToolHash)
		allFindings = append(allFindings, toolFindings...)
	}

	// 7a. Re-weight findings by file role: drop matches in test fixtures and
	// honeybadger's own rule corpus, downgrade matches in documentation. This
	// keeps "a threat described" from scoring like "a threat present".
	allFindings = scan.ApplyFileRoles(allFindings, repo.Files)

	// 7b. Apply .honeybadgerignore suppression before emitting.
	var suppressedCount int

	// Load the suppression policy with the target content resolved above
	// (before the trust shortcut, which pins its digest into the audit
	// fingerprint). Only the operator-supplied --ignore-file can make this
	// fatal; a malformed target .honeybadgerignore is untrusted by default
	// and degrades to the warning below instead of aborting.
	policy, err := ignore.LoadPolicyFromContent(targetIgnoreContent, cfg.IgnoreFile, trustTargetIgnore)
	if err != nil {
		return 1, ignorePolicyLoadError(cfg.IgnoreFile, err)
	}
	if len(targetIgnoreContent) > 0 && policy.Target == nil {
		fmt.Fprintf(os.Stderr, "warning: failed to parse target .honeybadgerignore; continuing without target suppressions\n")
	}

	// Apply the policy to findings
	outcome := ignore.Apply(policy, allFindings)

	// Use the effective findings for reporting and verdict calculation
	allFindings = outcome.Effective
	suppressedCount = len(outcome.Suppressed)

	// Merge coverage-incomplete findings after ApplyFileRoles and
	// .honeybadgerignore filtering so they cannot be suppressed. These
	// are meta-level guarantees about scan completeness, not per-file threats.
	for _, cw := range repo.CoverageWarnings {
		allFindings = append(allFindings, scan.Finding{
			Type:     cw.Type,
			Severity: cw.Severity,
			Check:    cw.Check,
			File:     cw.File,
			FileRole: scan.RoleUnknown,
			Message:  cw.Message,
		})
	}

	// Now emit the kept findings.
	if err := emitter.Emit(allFindings); err != nil {
		return 1, fmt.Errorf("writing output: %w", err)
	}

	// 8. Emit health event
	if err := emitter.Emit(engine.HealthEvent{
		Type:                 "health",
		Stars:                repo.Health.Stars,
		Contributors:         repo.Health.Contributors,
		AgeDays:              repo.Health.AgeDays,
		LastCommitDays:       repo.Health.LastCommitDays,
		HasLicense:           repo.Health.HasLicense,
		HasSecurityMD:        repo.Health.HasSecurityMD,
		HasSignedCommits:     repo.Health.HasSignedCommits,
		RecentOwnerChange:    repo.Health.RecentOwnerChange,
		IssuesMentioningRisk: repo.Health.IssuesMentioningRisk,
	}); err != nil {
		return 1, fmt.Errorf("writing output: %w", err)
	}

	// 9. LLM verdict
	// Detected secret spans, including spans of suppressed findings: their
	// file contents still reach the LLM endpoint, so the spans must be
	// stripped from prompt inputs and from model-derived output text.
	secretSpans := scan.CollectSecretSpans(allFindings)
	for _, s := range outcome.Suppressed {
		if s.Finding.SecretValue != "" {
			secretSpans = append(secretSpans, s.Finding.SecretValue)
		}
	}

	var llmVerdict *report.LLMVerdict
	llmUsed := false
	llmFailure := ""
	if llmRequested {
		if err := emitter.Emit(engine.NewProgressEvent("llm", "Asking LLM for verdict...")); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to write progress: %v\n", err)
		}

		llmCtx, llmCancel := context.WithTimeout(ctx, cfg.LLMTimeout)
		defer llmCancel()

		llmOpts := report.LLMOptions{
			Paranoia:    string(paranoia),
			Platform:    runtime.GOOS,
			Tier:        tier,
			RedactSpans: secretSpans,
		}
		prompt := report.AssembleLLMPrompt(repo, allFindings, llmOpts)
		v, err := report.CallLLM(llmCtx, prompt, cfg.LLMEndpoint, cfg.LLMKey, cfg.LLMModel)
		if err != nil {
			msg := fmt.Sprintf("LLM call failed: %v", err)
			if llmCtx.Err() == context.DeadlineExceeded {
				msg = fmt.Sprintf("LLM timed out after %v — using static findings only", cfg.LLMTimeout)
			}
			llmFailure = msg
			if err := emitter.Emit(engine.NewProgressEvent("llm", msg)); err != nil {
				fmt.Fprintf(os.Stderr, "warning: failed to write progress: %v\n", err)
			}
		} else if v != nil {
			// Sanitize model-derived text in place: an escalating response that
			// repeats a detected credential must not persist or emit it verbatim
			// through any consumer of the verdict object (including the -db JSONL
			// audit record).
			v.Reasoning = scan.SanitizeSecrets(v.Reasoning, secretSpans)
			v.KeyFinding = scan.SanitizeSecrets(v.KeyFinding, secretSpans)
			llmVerdict = v
			llmUsed = true
		} else {
			llmFailure = "LLM returned no verdict — using static findings only"
			if err := emitter.Emit(engine.NewProgressEvent("llm", llmFailure)); err != nil {
				fmt.Fprintf(os.Stderr, "warning: failed to write progress: %v\n", err)
			}
		}
	}

	// 10. Compute final verdict
	scannerNames := engine.BuildScannerNames(scanOpts)
	checkResults := engine.NewCheckResultsFromErrors(scannerNames, runtimeErrors)
	// A requested LLM analysis must appear in the check status: completed
	// (PASS) or degraded (FAIL). Silent absence let static findings earn a
	// PASS even when the configured analysis never ran.
	if llmRequested {
		if llmFailure != "" {
			checkResults.RecordCheck("llm", "FAIL", llmFailure)
		} else {
			checkResults.RecordCheck("llm", "PASS", "")
		}
	}
	verdict, reasoning, keyFinding := engine.ComputeVerdictWithCheckStatus(allFindings, paranoia, llmVerdict, checkResults)

	// sourceDigest is the SHA256 of the fetched repository content — the
	// same value --installed-sha compares against — recorded in the audit
	// provenance block so an approval can be tied to exact source content.
	sourceDigest := engine.ComputeRepoHash(repo)

	// Count findings by severity
	findingCounts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}
	cveCount := 0
	cveMaxSev := ""
	for _, f := range allFindings {
		switch f.Severity {
		case scan.SevCritical:
			findingCounts["critical"]++
		case scan.SevHigh:
			findingCounts["high"]++
		case scan.SevMedium:
			findingCounts["medium"]++
		case scan.SevLow:
			findingCounts["low"]++
		case scan.SevInfo:
			findingCounts["info"]++
		}
		if f.Type == "cve" {
			cveCount++
			if cveMaxSev == "" || scan.SeverityRank(f.Severity) > scan.SeverityRank(cveMaxSev) {
				cveMaxSev = f.Severity
			}
		}
	}

	// Attested mirrors the attestation scanner's configured-workflow finding
	// (att-gh-workflow-configured): true only when that finding is present in
	// the emitted set, never a hardcoded value, so CLI and MCP report the same
	// fact.
	attested := attestationPresent(allFindings)

	// Write audit if --db provided, BEFORE the result event is emitted:
	// the invariant the --installed-sha reuse path enforces (a durable
	// receipt must precede any unqualified PASS) applies to the full-scan
	// path too — a consumer gating on parsed result events must never see
	// a PASS for a scan that could not leave a record. The record mirrors
	// the final result fields and appends a provenance block: source digest
	// (same value --installed-sha compares against), rules/policy version,
	// suppression decisions, and per-check completed/failed status.
	if cfg.DBPath != "" {
		suppressedRules := make([]string, 0, len(outcome.Suppressed))
		for _, s := range outcome.Suppressed {
			suppressedRules = append(suppressedRules, s.MatchedBy.RuleID)
		}
		// Rule identities are resolved once, up front (see rulesDigest above).
		record := store.NewAuditRecord(
			verdict, reasoning, keyFinding,
			findingCounts,
			cveCount, cveMaxSev,
			attested, cfg.LLMModel, llmUsed,
			string(paranoia), effectiveParanoia, tier, sandboxType,
			time.Now().UTC().Format(time.RFC3339),
			time.Since(start).Milliseconds(),
			sourceDigest,
			rulesDigest,
			cfg.RulesDir,
			operatorIgnoreDigest,
			targetIgnoreDigest,
			toolManifestDigest,
			toolBaselineDigest,
			toolHashDigest,
			llmIdentityDigest,
			trustTargetIgnore,
			suppressedCount,
			outcome.Applied, outcome.Ignored,
			suppressedRules,
			checksToRecord(checkResults),
		)
		if err := store.WriteAudit(cfg.DBPath, record); err != nil {
			fmt.Fprintf(os.Stderr, "warning: audit write failed: %v\n", err)
			// A requested audit persistence failure fails the gate: a scan
			// that cannot leave a durable receipt must not exit 0 — and no
			// result event is emitted, so a consumer gating on result
			// events never sees an unqualified PASS for this scan.
			if code := engine.ExitCodeForVerdict(verdict); code != 0 {
				return code, nil
			}
			return 1, nil
		}
	}

	// 11. Emit final result
	result := engine.ResultEvent{
		Type:              "result",
		Verdict:           verdict,
		Reasoning:         reasoning,
		KeyFinding:        keyFinding,
		FindingCounts:     findingCounts,
		CVECount:          cveCount,
		CVEMaxSeverity:    cveMaxSev,
		Attested:          attested,
		AttestedBasis:     attestedBasis(attested),
		LLMModel:          cfg.LLMModel,
		LLMUsed:           llmUsed,
		Paranoia:          string(paranoia),
		EffectiveParanoia: effectiveParanoia,
		Tier:              tier,
		Sandbox:           sandboxType,
		ScannedAt:         time.Now().UTC().Format(time.RFC3339),
		DurationMS:        time.Since(start).Milliseconds(),
	}
	if err := emitter.Emit(result); err != nil {
		return 1, fmt.Errorf("writing output: %w", err)
	}

	// Emit suppression summary after the result event to preserve the
	// established NDJSON stream order for downstream positional consumers.
	if len(outcome.Applied) > 0 || len(outcome.Ignored) > 0 {
		if err := emitter.Emit(engine.SuppressionEvent{
			Type:            "suppression_summary",
			AppliedSources:  outcome.Applied,
			IgnoredSources:  outcome.Ignored,
			SuppressedCount: suppressedCount,
		}); err != nil {
			return 1, fmt.Errorf("writing suppression summary: %w", err)
		}
	}

	// 12. Exit code
	return engine.ExitCodeForVerdict(verdict), nil
}

// checksToRecord maps each tracked check to "ok" or "error: <message>" for
// the audit record's provenance block, so the record shows which checks
// completed and which failed — a failed scanner cannot masquerade as a
// completed check.
func checksToRecord(checkResults engine.CheckResults) map[string]string {
	out := make(map[string]string, len(checkResults.Results))
	for _, c := range checkResults.Results {
		if c.Verdict == "FAIL" || c.Error != "" {
			out[c.Name] = "error: " + c.Error
		} else {
			out[c.Name] = "ok"
		}
	}
	return out
}

// ruleIdentities encodes each loaded rule as one compact JSON identity line
// for the audit rules digest, in rule order (store.RulesDigest sorts them).
// Marshaling the whole rule — rather than an allow-list projection — keeps
// the digest honest by construction: every exported field (today and in
// future rule-schema versions, including the pattern regexes themselves) is
// covered, so two rule sets that differ in any detection-relevant content
// cannot claim the same digest. encoding/json skips the unexported compiled
// state, so this marshals only the declarative rule content.
func ruleIdentities(rs *rules.RuleSet) []string {
	all := rs.All()
	out := make([]string, 0, len(all))
	for _, r := range all {
		b, err := json.Marshal(r)
		if err != nil {
			// Rule fields are plain strings and slices and cannot fail to
			// marshal; fall back to a content-free identity so the digest
			// still varies per rule set.
			b = []byte(fmt.Sprintf("%q", r.ID))
		}
		out = append(out, string(b))
	}
	return out
}

// resolveTargetIgnoreContent returns the target .honeybadgerignore content for
// a fetched repo. It prefers the content captured in repo.Files during fetch and
// falls back to reading the file from disk for local-path scans. The fallback
// guards against a local scan (e.g. with --path) leaving the repo-root
// .honeybadgerignore out of repo.Files while the file still exists on disk;
// without it the target policy would be silently dropped even when
// --trust-target-ignore is set. It returns nil when no content is available.
func resolveTargetIgnoreContent(repo *fetch.Repo) []byte {
	if repo == nil {
		return nil
	}
	if repo.Files != nil {
		if content, exists := repo.Files[".honeybadgerignore"]; exists {
			return content
		}
	}
	if repo.Platform == "local" && repo.URL != "" {
		if content, err := os.ReadFile(filepath.Join(repo.URL, ".honeybadgerignore")); err == nil {
			return content
		}
	}
	return nil
}

// ignorePolicyLoadError formats the operator-facing error for a failed ignore
// policy load. LoadPolicyFromContent only returns an error when the
// operator-supplied --ignore-file is missing or malformed, so this is always
// about the operator file, never the target's own .honeybadgerignore (which is
// untrusted by default and degrades to a warning). The message makes that
// asymmetry explicit and actionable: an operator who accidentally pointed
// --ignore-file at the target's file (or a malformed file) sees why the scan
// aborted and how it differs from the target source.
func ignorePolicyLoadError(operatorFile string, err error) error {
	return fmt.Errorf(
		"operator policy file (--ignore-file %q) failed to load; it is trusted operator input and must parse. "+
			"The target's own .honeybadgerignore is a separate, untrusted-by-default source and only produces a warning, not this error. "+
			"Underlying error: %w", operatorFile, err)
}

// operatorFileDigest returns the SHA256 of an operator-supplied file's
// content (--ignore-file, --tool-manifest, --tool-baseline), or "" when no
// file is supplied. The digest pins operator input into the audit trust
// query: a PASS recorded under one operator input must not authorize an
// invocation under a different one (or under none). An unreadable file is
// an error — the caller fails closed by skipping the trust lookup and
// running the full scan.
func operatorFileDigest(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// valueDigest pins a string-valued operator input (tool hash, LLM
// endpoint+model identity) into the audit trust fingerprint: the SHA256 of
// the value, or "" when no value was supplied. Never apply it to the LLM
// API key — keys are credentials, not identity.
func valueDigest(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func serveMCP(rulesDir string) error {
	s := newMCPServer(rulesDir)
	return server.ServeStdio(s)
}

// attestationPresent reports whether the attestation scanner found configured
// build-attestation infrastructure in the source (the GitHub
// actions/attest-build-provenance workflow). The result event's Attested flag
// mirrors exactly that finding so CLI and MCP agree on the same fact; it is
// never a hardcoded value. The cryptographic attestation API check is not
// available for source scans (a commit SHA is not a sha256: artifact digest),
// so a configured attestation workflow is the strongest source-level signal.
func attestationPresent(findings []scan.Finding) bool {
	for _, f := range findings {
		if f.Check == "attestation" && f.RuleID == "att-gh-workflow-configured" {
			return true
		}
	}
	return false
}

// attestedBasis names what the Attested flag was derived from, so a consumer
// never mistakes presence of attestation infrastructure for verification of a
// signature. Source scans can only ever produce "workflow_configured";
// signature verification would require release-asset digests and a different
// basis value entirely.
func attestedBasis(attested bool) string {
	if attested {
		return "workflow_configured"
	}
	return "none"
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func handleRulesList(rulesDir string) int {
	// Load rules
	rs, err := rules.Load(rulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading rules: %v\n", err)
		return 1
	}

	// Print rules in a tabular format
	fmt.Printf("%-20s %-10s %-50s\n", "ID", "SEVERITY", "TITLE")
	fmt.Printf("%-20s %-10s %-50s\n", "-------------------", "----------", "--------------------------------------------------")

	for _, rule := range rs.All() {
		title := rule.Message
		if len(title) > 50 {
			title = title[:47] + "..."
		}
		fmt.Printf("%-20s %-10s %-50s\n", rule.ID, rule.Severity, title)
	}

	return 0
}

func handleRulesExplain(ruleID string, rulesDir string) int {
	// Load rules
	rs, err := rules.Load(rulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading rules: %v\n", err)
		return 1
	}

	// Find the specific rule
	var targetRule *rules.Rule
	for _, rule := range rs.All() {
		if rule.ID == ruleID {
			targetRule = rule
			break
		}
	}

	if targetRule == nil {
		fmt.Fprintf(os.Stderr, "rule with ID '%s' not found\n", ruleID)
		return 1
	}

	// Print rule details
	fmt.Printf("ID: %s\n", targetRule.ID)
	fmt.Printf("Scanner: %s\n", targetRule.Scanner)
	fmt.Printf("Category: %s\n", targetRule.Category)
	fmt.Printf("Severity: %s\n", targetRule.Severity)
	fmt.Printf("Message: %s\n", targetRule.Message)
	if targetRule.MoreInfoURL != "" {
		fmt.Printf("More Info: %s\n", targetRule.MoreInfoURL)
	}
	if len(targetRule.References) > 0 {
		fmt.Printf("References:\n")
		for _, ref := range targetRule.References {
			fmt.Printf("  - %s\n", ref)
		}
	}

	// Print patterns if available
	if len(targetRule.Patterns) > 0 {
		fmt.Printf("Patterns:\n")
		for i, pattern := range targetRule.Patterns {
			fmt.Printf("  %d. %s\n", i+1, pattern.Description)
			if pattern.Regex != "" {
				fmt.Printf("     Regex: %s\n", pattern.Regex)
			}
		}
	}

	return 0
}
