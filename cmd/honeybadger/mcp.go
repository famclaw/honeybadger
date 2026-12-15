package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/famclaw/honeybadger/internal/engine"
	"github.com/famclaw/honeybadger/internal/fetch"
	"github.com/famclaw/honeybadger/internal/ignore"
	"github.com/famclaw/honeybadger/internal/report"
	"github.com/famclaw/honeybadger/internal/rules"
	"github.com/famclaw/honeybadger/internal/scan"
)

// newMCPServer creates and configures the HoneyBadger MCP server with its tools.
func newMCPServer(rulesDir string) *server.MCPServer {
	s := server.NewMCPServer("honeybadger", Version,
		server.WithToolCapabilities(true),
	)

	tool := mcp.NewTool("honeybadger_scan",
		mcp.WithDescription("Scan a GitHub or GitLab repository for security issues before installation. Returns PASS/WARN/FAIL with detailed reasoning."),
		mcp.WithString("repo_url",
			mcp.Required(),
			mcp.Description("GitHub or GitLab repository URL"),
		),
		mcp.WithString("paranoia",
			mcp.Description("Paranoia level for scanning"),
			mcp.Enum("minimal", "family", "strict", "paranoid"),
		),
		mcp.WithString("installed_sha",
			mcp.Description("SHA256 of currently installed version archive"),
		),
		mcp.WithString("installed_tool_hash",
			mcp.Description("SHA256 of installed MCP tool definitions"),
		),
		mcp.WithString("path",
			mcp.Description("Subdirectory within repo to scan"),
		),
		mcp.WithBoolean("trust_target_ignore",
			mcp.Description("Trust a target-authored .honeybadgerignore (default false)"),
		),
		mcp.WithString("ignore_file",
			mcp.Description("Operator-supplied .honeybadgerignore policy path"),
		),
		mcp.WithBoolean("no_cache",
			mcp.Description("Disable the commit-pinned resume cache so fetched repository source is not persisted to disk (default false)"),
		),
	)

	s.AddTool(tool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return handleScan(ctx, req, rulesDir)
	})
	return s
}

// handleScan implements the honeybadger_scan MCP tool handler.
// It runs the same fetch -> scan -> report pipeline as the CLI.
func handleScan(ctx context.Context, req mcp.CallToolRequest, rulesDir string) (*mcp.CallToolResult, error) {
	repoURL := req.GetString("repo_url", "")
	if repoURL == "" {
		return mcp.NewToolResultError("repo_url is required"), nil
	}

	paranoiaStr := req.GetString("paranoia", "family")
	installedSHA := req.GetString("installed_sha", "")
	installedToolHash := req.GetString("installed_tool_hash", "")
	subPath := req.GetString("path", "")
	ignoreFile := req.GetString("ignore_file", "")
	trustTargetIgnore := req.GetBool("trust_target_ignore", false)
	noCache := req.GetBool("no_cache", false)

	githubToken := os.Getenv("GITHUB_TOKEN")
	gitlabToken := os.Getenv("GITLAB_TOKEN")
	llmEndpoint := os.Getenv("HONEYBADGER_LLM")
	llmKey := os.Getenv("HONEYBADGER_LLM_KEY")
	llmModel := os.Getenv("HONEYBADGER_LLM_MODEL")

	result, err := runScan(ctx, repoURL, paranoiaStr, installedSHA, installedToolHash, subPath, githubToken, gitlabToken, llmEndpoint, llmKey, llmModel, rulesDir, ignoreFile, trustTargetIgnore, noCache)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("scan failed: %v", err)), nil
	}

	resultJSON, err := json.Marshal(result)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("marshaling result: %v", err)), nil
	}

	return mcp.NewToolResultText(string(resultJSON)), nil
}

// runScan executes the full scan pipeline and returns the result map.
func runScan(ctx context.Context, repoURL, paranoiaStr, installedSHA, installedToolHash, subPath, githubToken, gitlabToken, llmEndpoint, llmKey, llmModel, rulesDir string, ignoreFile string, trustTargetIgnore, noCache bool) (map[string]any, error) {
	start := time.Now()

	// Load rules: flag > env var > default
	dir := rulesDir
	if dir == "" {
		dir = os.Getenv("HONEYBADGER_RULES_DIR")
	}
	rs, err := rules.Load(dir)
	if err != nil {
		return nil, fmt.Errorf("loading rules: %w", err)
	}

	// 1. Parse paranoia level
	paranoia, err := scan.ParseParanoia(paranoiaStr)
	if err != nil {
		return nil, fmt.Errorf("invalid paranoia: %w", err)
	}

	// 2. Fetch repo
	fetcher, err := fetch.Route(repoURL)
	if err != nil {
		return nil, fmt.Errorf("routing: %w", err)
	}

	fetchOpts := fetch.FetchOptions{
		GithubToken: githubToken,
		GitlabToken: gitlabToken,
		SubPath:     subPath,
		// no_cache (or an empty HONEYBADGER_CACHE_DIR) disables persistence of
		// fetched repository source; see resolveCacheDir.
		CacheDir: resolveCacheDir(noCache),
	}

	repo, err := fetcher.Fetch(ctx, repoURL, fetchOpts)
	if err != nil {
		return nil, fmt.Errorf("fetching repo: %w", err)
	}

	// 3. Update verification: installed SHA
	// MCP-server mode has no audit database, so a digest match cannot be
	// anchored to a trusted complete PASS record. The caller-supplied
	// installedSHA is therefore not allowed to shortcut the scan here — a
	// PASS must always be earned by running the scanners. (The CLI's
	// --installed-sha shortcut is likewise restricted to verified audit
	// records; see cmd/honeybadger/main.go.)

	// 4. Run scanners
	effectiveParanoia := string(paranoia)
	if engine.IsTermux() {
		if scan.ParanoiaRank(paranoia) > scan.ParanoiaRank(scan.ParanoiaFamily) {
			effectiveParanoia = string(scan.ParanoiaFamily)
		}
	}
	effectiveParanoiaLevel, _ := scan.ParseParanoia(effectiveParanoia)

	scanOpts := scan.Options{
		Paranoia:          effectiveParanoiaLevel,
		Format:            "ndjson",
		LLMEndpoint:       llmEndpoint,
		LLMKey:            llmKey,
		LLMModel:          llmModel,
		InstalledSHA:      installedSHA,
		InstalledToolHash: installedToolHash,
		RepoPath:          subPath,
		GithubToken:       githubToken,
		GitlabToken:       gitlabToken,
		Rules:             rs,
	}

	scanners := engine.BuildScannerList(scanOpts)
	events := scan.RunAll(ctx, repo, scanOpts, scanners)
	var allFindings []scan.Finding
	var runtimeErrors []scan.RuntimeError
	for ev := range events {
		switch v := ev.(type) {
		case scan.Finding:
			allFindings = append(allFindings, v)
		case scan.RuntimeError:
			runtimeErrors = append(runtimeErrors, v)
		}
	}

	// 5. Tool hash verification
	if installedToolHash != "" {
		toolFindings := engine.CheckToolHash(repo, installedToolHash)
		allFindings = append(allFindings, toolFindings...)
	}

	// 5a. Re-weight findings by file role: drop matches in test fixtures and
	// honeybadger's own rule corpus, downgrade matches in documentation. This
	// mirrors the CLI post-scan step so MCP results do not diverge from CLI.
	allFindings = scan.ApplyFileRoles(allFindings, repo.Files)

	// 5b. Apply .honeybadgerignore suppression using the same trust-gated
	// policy as the CLI. A target-authored .honeybadgerignore is untrusted by
	// default: it only suppresses findings when trustTargetIgnore is set. Only
	// the operator-supplied ignoreFile is trusted operator input; a malformed
	// target file degrades to policy.Target==nil rather than aborting.
	targetIgnoreContent := resolveTargetIgnoreContent(repo)
	policy, perr := ignore.LoadPolicyFromContent(targetIgnoreContent, ignoreFile, trustTargetIgnore)
	if perr != nil {
		return nil, ignorePolicyLoadError(ignoreFile, perr)
	}
	outcome := ignore.Apply(policy, allFindings)
	allFindings = outcome.Effective

	// 5c. Merge coverage-incomplete findings after suppression so they cannot
	// be suppressed, mirroring the CLI. These are meta-level guarantees about
	// scan completeness (truncated trees, unfetchable files, oversized files).
	for _, cw := range repo.CoverageWarnings {
		allFindings = append(allFindings, scan.Finding{
			Type:     cw.Type,
			Severity: cw.Severity,
			Check:    cw.Check,
			File:     cw.File,
			Message:  cw.Message,
		})
	}

	// 6. LLM verdict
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
	if scan.AtLeast(paranoia, scan.ParanoiaFamily) && llmEndpoint != "" {
		llmTimeout := parseLLMTimeout(os.Getenv("HONEYBADGER_LLM_TIMEOUT"))
		llmCtx, llmCancel := context.WithTimeout(ctx, llmTimeout)
		defer llmCancel()

		llmOpts := report.LLMOptions{
			Paranoia:    string(paranoia),
			Platform:    runtime.GOOS,
			Tier:        "online",
			RedactSpans: secretSpans,
		}
		prompt := report.AssembleLLMPrompt(repo, allFindings, llmOpts)
		v, err := report.CallLLM(llmCtx, prompt, llmEndpoint, llmKey, llmModel)
		if err == nil && v != nil {
			// Sanitize model-derived text in place so an escalating response that
			// repeats a detected credential cannot emit it verbatim through any
			// consumer of the verdict object.
			v.Reasoning = scan.SanitizeSecrets(v.Reasoning, secretSpans)
			v.KeyFinding = scan.SanitizeSecrets(v.KeyFinding, secretSpans)
			llmVerdict = v
			llmUsed = true
		}
	}

	// 7. Compute final verdict
	scannerNames := engine.BuildScannerNames(scanOpts)
	checkResults := engine.NewCheckResultsFromErrors(scannerNames, runtimeErrors)
	verdict, reasoning, keyFinding := engine.ComputeVerdictWithCheckStatus(allFindings, paranoia, llmVerdict, checkResults)

	// 8. Count findings by severity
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

	// 9. Build result
	// Attested mirrors the attestation scanner's configured-workflow finding
	// (att-gh-workflow-configured): true only when that finding is present in
	// the emitted set, never hardcoded.
	attested := attestationPresent(allFindings)
	result := map[string]any{
		"type":               "result",
		"verdict":            verdict,
		"reasoning":          reasoning,
		"key_finding":        keyFinding,
		"finding_counts":     findingCounts,
		"cve_count":          cveCount,
		"cve_max_severity":   cveMaxSev,
		"attested":           attested,
		"attested_basis":     attestedBasis(attested),
		"llm_model":          llmModel,
		"llm_used":           llmUsed,
		"paranoia":           string(paranoia),
		"effective_paranoia": effectiveParanoia,
		"scanned_at":         time.Now().UTC().Format(time.RFC3339),
		"duration_ms":        time.Since(start).Milliseconds(),
	}

	if len(runtimeErrors) > 0 {
		result["runtime_errors"] = runtimeErrors
	}

	// Report which suppression sources were applied vs ignored so an operator
	// can audit that a target-authored .honeybadgerignore did not silently
	// suppress findings without trust. Mirrors the CLI suppression_summary.
	if len(outcome.Applied) > 0 || len(outcome.Ignored) > 0 {
		result["suppression_summary"] = map[string]any{
			"applied":          outcome.Applied,
			"ignored":          outcome.Ignored,
			"suppressed_count": len(outcome.Suppressed),
		}
	}

	return result, nil
}

// parseLLMTimeout parses a duration string, defaulting to 5 minutes.
func parseLLMTimeout(s string) time.Duration {
	if s == "" {
		return 5 * time.Minute
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 5 * time.Minute
	}
	return d
}
