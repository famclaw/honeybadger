package secrets

import (
	"context"
	"path"
	"strings"

	"github.com/famclaw/honeybadger/internal/fetch"
	"github.com/famclaw/honeybadger/internal/scan"
	"github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/report"
	"github.com/zricethezav/gitleaks/v8/sources"
)

// Run scans repository files for hardcoded secrets using gitleaks.
func Run(ctx context.Context, repo *fetch.Repo, opts scan.Options, out chan<- scan.Finding, errs chan<- scan.RuntimeError) {
	// Create gitleaks detector with default config (800+ credential patterns).
	detector, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		errs <- scan.NewRuntimeError("secrets", "failed to load gitleaks config: "+err.Error())
		return
	}

	// Scan each file by constructing in-memory fragments.
	for relPath, content := range repo.Files {
		select {
		case <-ctx.Done():
			return
		default:
		}

		fragment := sources.Fragment{
			Raw:      string(content),
			FilePath: relPath,
		}

		findings := detector.Detect(detect.Fragment(fragment))
		for _, f := range findings {
			converted, ok := convertFinding(f, relPath)
			if ok {
				out <- converted
			}
		}
	}
}

// convertFinding converts a gitleaks report.Finding to a HoneyBadger Finding,
// applying noise-reduction rules. Returns false if the finding should be skipped.
func convertFinding(gf report.Finding, relPath string) (scan.Finding, bool) {
	line := gf.Line
	secret := gf.Secret
	match := gf.Match

	// Skip env var references — these are correct usage, not leaks.
	// Exclusions apply to the matched credential span only, not the whole
	// line: an unrelated env reference or placeholder elsewhere on the line
	// must not discard a genuine detector match.
	if isEnvVarRef(secret) || isEnvVarRef(match) {
		return scan.Finding{}, false
	}

	// Skip placeholder values.
	if scan.IsPlaceholder(secret) || scan.IsPlaceholder(match) {
		return scan.Finding{}, false
	}

	// Map severity.
	sev := mapSeverity(gf)

	// Reduce severity for test files.
	if isTestFile(relPath) {
		sev = reduceSeverity(sev)
	}

	// Pin/checksum/snapshot files carry content pins (digests, snapshot
	// tokens), not credentials. A generic high-entropy hit there is downgraded
	// to INFO: still reported and annotated, never verdict-escalating.
	// Package-manager lockfiles are excluded (see isLockfile): they can carry
	// embedded registry credentials and keep full severity.
	// Provider-specific rules (AWS, Stripe, …) keep their severity — a real
	// leaked key in a pins file is still a leak.
	if sev != scan.SevInfo && isGenericKeyFinding(gf) && isPinOrChecksumFile(relPath) && !isLockfile(relPath) {
		sev = scan.SevInfo
	}

	// Remove the detector's exact spans from the line before building the
	// snippet, so a detected credential can never appear in emitted output
	// even when it consists of runs shorter than Redact's 30-char heuristic.
	snippetLine := scan.RedactSpan(scan.RedactSpan(line, match), secret)

	return scan.Finding{
		Type:     "finding",
		Severity: sev,
		Check:    "secrets",
		File:     relPath,
		Line:     gf.StartLine,
		Message:  gf.Description,
		Snippet:  scan.Redact(snippetLine, 100),

		// Carried for redaction at output boundaries (LLM prompts, audit);
		// never serialized (json:"-").
		SecretValue: secret,
	}, true
}

// isEnvVarRef returns true if the value looks like an environment variable
// reference rather than a hardcoded secret.
func isEnvVarRef(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(lower, "os.getenv(") {
		return true
	}
	if strings.Contains(lower, "process.env.") {
		return true
	}
	// ${VAR_NAME} patterns — template/env references.
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") {
		return true
	}
	return false
}

// mapSeverity maps a gitleaks finding to a HoneyBadger severity level.
func mapSeverity(gf report.Finding) string {
	desc := strings.ToLower(gf.Description)
	ruleID := strings.ToLower(gf.RuleID)

	// Critical patterns.
	for _, kw := range []string{"private key", "aws", "stripe"} {
		if strings.Contains(desc, kw) || strings.Contains(ruleID, kw) {
			return scan.SevCritical
		}
	}
	return scan.SevHigh
}

// isTestFile returns true if the file path indicates test code.
func isTestFile(path string) bool {
	if strings.HasSuffix(path, "_test.go") {
		return true
	}
	lower := strings.ToLower(path)
	for _, seg := range []string{"testdata/", "test/", "fixtures/", "testdata\\", "test\\", "fixtures\\"} {
		if strings.Contains(lower, seg) {
			return true
		}
	}
	return false
}

// isGenericKeyFinding reports whether the gitleaks finding came from a
// generic high-entropy credential rule (e.g. generic-api-key) rather than a
// provider-specific rule with a distinctive shape (AWS, Stripe, PEM, …).
func isGenericKeyFinding(gf report.Finding) bool {
	ruleID := strings.ToLower(gf.RuleID)
	desc := strings.ToLower(gf.Description)
	return strings.Contains(ruleID, "generic") || strings.Contains(desc, "generic api key")
}

// lockfileBases are package-manager lockfiles. They can carry embedded
// registry credentials — npm resolved URLs of the form
// https://<user>:<token>@host, or tokens written by private-feed tooling —
// so generic hits inside them are never downgraded; they keep full severity.
var lockfileBases = map[string]bool{
	"package-lock.json": true, "yarn.lock": true, "cargo.lock": true,
	"pnpm-lock.yaml": true, "pnpm-lock.yml": true, "composer.lock": true,
	"gemfile.lock": true, "poetry.lock": true, "uv.lock": true,
	"go.sum": true, "mix.lock": true, "pubspec.lock": true,
	"gradle.lockfile": true, "conan.lock": true,
}

// isLockfile reports whether relPath names a package-manager lockfile.
func isLockfile(relPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, "\\", "/")))
	return lockfileBases[base]
}

// pinFileSegments are path segments that mark a file as carrying content
// pins — digests, checksums, snapshot tokens — rather than credentials.
var pinFileSegments = map[string]bool{
	"pins": true, "pin": true, "checksums": true, "checksum": true,
	"shasums": true, "sha256sums": true, "snapshots": true, "snapshot": true,
	"locks": true, "lock": true, "integrity": true,
}

// pinArtifactExts are the extensions of machine-generated pin artifacts.
// Source files (snapshot.go, lock.ts, pins.rs, …) are excluded: application
// code that hardcodes a generic high-entropy credential is a real leak and
// must keep full severity. Extensionless artifacts (SHA256SUMS) qualify.
var pinArtifactExts = map[string]bool{
	".json": true, ".lock": true, ".sums": true, ".txt": true,
	".yaml": true, ".yml": true, ".toml": true, "": true,
}

// isPinOrChecksumFile reports whether the file is a pin/checksum/snapshot/lock
// artifact whose high-entropy values are content pins, not secrets (e.g.
// tear.pins.json, package-lock.json, SHA256SUMS, Cargo.lock). The extension
// must be a machine-generated data file; the basename must still carry a
// pin-ish segment. Provider-specific rules are never downgraded here.
func isPinOrChecksumFile(relPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, "\\", "/")))
	if !pinArtifactExts[path.Ext(base)] {
		return false
	}
	for _, seg := range strings.FieldsFunc(base, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	}) {
		if pinFileSegments[seg] {
			return true
		}
	}
	return false
}

// reduceSeverity lowers severity by one level.
func reduceSeverity(sev string) string {
	switch sev {
	case scan.SevCritical:
		return scan.SevHigh
	case scan.SevHigh:
		return scan.SevMedium
	case scan.SevMedium:
		return scan.SevLow
	case scan.SevLow:
		return scan.SevInfo
	default:
		return sev
	}
}
