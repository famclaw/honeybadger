//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/famclaw/honeybadger/internal/engine"
	"github.com/famclaw/honeybadger/internal/fetch"
	"github.com/famclaw/honeybadger/internal/testfixture"
)

var testBinary string

func TestMain(m *testing.M) {
	// Build binary to temp location
	dir, err := os.MkdirTemp("", "honeybadger-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create temp dir: %v\n", err)
		os.Exit(1)
	}
	bin := filepath.Join(dir, "honeybadger")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, "./")
	cmd.Dir = "."
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %s\n%s", err, out)
		os.Exit(1)
	}
	testBinary = bin
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

func findResultEvent(t *testing.T, output []byte) map[string]any {
	t.Helper()
	for _, line := range bytes.Split(output, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var event map[string]any
		if json.Unmarshal(line, &event) == nil {
			if event["type"] == "result" {
				return event
			}
		}
	}
	t.Fatalf("no result event found in output:\n%s", output)
	return nil
}

func countFindings(t *testing.T, output []byte) int {
	t.Helper()
	count := 0
	for _, line := range bytes.Split(output, []byte("\n")) {
		var event map[string]any
		if json.Unmarshal(line, &event) == nil {
			if event["type"] == "finding" || event["type"] == "cve" {
				count++
			}
		}
	}
	return count
}

// ---------------------------------------------------------------------------
// CLI subprocess tests — table-driven
// ---------------------------------------------------------------------------

func TestCLI_ScanVerdicts(t *testing.T) {
	tests := []struct {
		name        string
		repo        *fetch.Repo
		paranoia    string
		wantVerdict string // PASS, WARN, or FAIL; empty = don't assert
		wantExit    int    // expected exit code; -1 = don't assert
		minFindings int
	}{
		{"clean at family", testfixture.CleanRepo(), "family", "PASS", 0, 0},
		{"clean at strict", testfixture.CleanRepo(), "strict", "FAIL", 2, 1}, // missing SKILL.md triggers MEDIUM finding at strict
		{"secrets at family", testfixture.SecretsRepo(), "family", "FAIL", 2, 1},
		{"secrets at minimal", testfixture.SecretsRepo(), "minimal", "FAIL", 2, 1},
		{"supplychain at minimal", testfixture.SupplyChainRepo(), "minimal", "PASS", 0, 0},
		{"supplychain at family", testfixture.SupplyChainRepo(), "family", "FAIL", 2, 1},
		{"meta mismatch at family", testfixture.MetaMismatchRepo(), "family", "", -1, 1},
		{"attestation at family", testfixture.AttestationRepo(), "family", "PASS", 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := testfixture.WriteToDir(t, tt.repo)

			cmd := exec.Command(testBinary, "scan", dir, "--paranoia", tt.paranoia, "--format", "ndjson", "--offline")
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatalf("honeybadger binary did not start: %v\noutput: %s", err, out)
			}
			exitCode := cmd.ProcessState.ExitCode()

			result := findResultEvent(t, out)

			if tt.wantVerdict != "" {
				verdict, _ := result["verdict"].(string)
				if verdict != tt.wantVerdict {
					t.Errorf("verdict = %q, want %q\noutput: %s", verdict, tt.wantVerdict, out)
				}
			}
			if tt.wantExit >= 0 && exitCode != tt.wantExit {
				t.Errorf("exit code = %d, want %d\noutput: %s", exitCode, tt.wantExit, out)
			}
			if findings := countFindings(t, out); findings < tt.minFindings {
				t.Errorf("findings = %d, want >= %d\noutput: %s", findings, tt.minFindings, out)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// CLI special mode tests
// ---------------------------------------------------------------------------

// Regression for issue #82: `honeybadger scan --force` must NOT bypass
// analysis and report VERDICT: PASS.
//
// Previously the --force short-circuit emitted a bare PASS result with zero
// findings and zero duration after performing no work at all -- indistinguishable
// from a clean scan and strictly wrong for a security gate. The flag's own help
// text reads "force scan even if already audited", so --force must run the
// scanners. This test scans a repo containing a hardcoded secret: with --force
// the scan must still run and FAIL. It FAILS against the buggy code (PASS, 0
// findings, 0ms) and PASSES once the short-circuit is removed.
func TestCLI_ForceFlagRunsAnalysis(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.SecretsRepo())

	cmd := exec.Command(testBinary, "scan", dir,
		"--force", "--paranoia", "family", "--format", "ndjson", "--offline")
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatalf("honeybadger binary did not start: %v\noutput: %s", err, out)
	}
	result := findResultEvent(t, out)

	verdict, _ := result["verdict"].(string)

	// A repo with a hardcoded secret must never report PASS -- especially via
	// --force, which is required to run the analysis.
	if verdict == "PASS" {
		t.Errorf("--force reported PASS for a repo containing secrets; "+
			"analysis was bypassed\n%s", out)
	}

	// Real findings must be present -- the scan actually executed.
	if findings := countFindings(t, out); findings == 0 {
		t.Errorf("--force produced 0 findings; analysis did not run\n%s", out)
	}

	// A real scan takes a measurable amount of time. The buggy short-circuit
	// emitted no duration_ms at all (Duration: 0ms).
	if dur, ok := result["duration_ms"].(float64); !ok || dur == 0 {
		t.Errorf("--force duration_ms = %v, expected > 0 (analysis did not run)\n%s",
			result["duration_ms"], out)
	}

	// Exit code must reflect the real verdict, never a silent 0 pass. Since this
	// repo contains a hardcoded secret, the scan must FAIL and the exit code must
	// be non-zero. The check is on the exit code directly — not gated on
	// `verdict != "PASS"` — because the --force bypass bug is itself what
	// produces verdict "PASS"; gating on that clause would make this assertion
	// dead (false exactly when the bug re-emerges).
	if exit := cmd.ProcessState.ExitCode(); exit == 0 {
		t.Errorf("--force exited 0 despite a repo containing secrets; expected non-zero\n%s", out)
	}
}

// Regression (finding #1): a caller-supplied --installed-sha digest alone
// must never authorize PASS. Without a trusted complete PASS record in the
// audit DB for the same source content and policy, the scan runs for real
// (this repo contains a secret => non-PASS). --force likewise defeats any
// reuse and forces the scan to run.
func TestCLI_ForceFlagBYPASSSSHACache(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.SecretsRepo())
	installedSHA := engine.ComputeRepoHash(testfixture.SecretsRepo())

	// Without --force and without an audit DB there is nothing to trust:
	// the scan must run for real and must not report PASS.
	cmd := exec.Command(testBinary, "scan", dir,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out, _ := cmd.CombinedOutput()
	result := findResultEvent(t, out)
	if verdict, _ := result["verdict"].(string); verdict == "PASS" {
		t.Errorf("matching --installed-sha without a trusted audit record reported PASS; "+
			"a caller-supplied digest alone must not authorize PASS\n%s", out)
	}

	// With --force the scan runs even against an existing audit record.
	cmdForced := exec.Command(testBinary, "scan", dir,
		"--force", "--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	outF, _ := cmdForced.CombinedOutput()
	resultF := findResultEvent(t, outF)
	if verdict, _ := resultF["verdict"].(string); verdict == "PASS" {
		t.Errorf("--force with matching --installed-sha reported PASS; "+
			"the audit reuse should have been bypassed\n%s", outF)
	}
}

// Regression (finding #1): the --installed-sha shortcut fires only when the
// audit DB holds a complete PASS record for the same source content under the
// same policy. The first scan records that PASS; the second run (matching
// digest, same policy) short-circuits via the record and leaves an
// audit_reused receipt. Changing the policy (paranoia) invalidates the trust
// and forces a full scan.
func TestCLI_InstalledSHARequiresTrustedRecord(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
	dbPath := filepath.Join(t.TempDir(), "audit.jsonl")
	installedSHA := engine.ComputeRepoHash(testfixture.CleanRepo())

	// First scan: full scan of the clean repo records a trusted PASS.
	cmd1 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out1, _ := cmd1.CombinedOutput()
	if verdict, _ := findResultEvent(t, out1)["verdict"].(string); verdict != "PASS" {
		t.Fatalf("first scan verdict = %q, want PASS\n%s", verdict, out1)
	}

	// Second run: matching digest + same policy => trusted reuse, and the
	// receipt is durably recorded.
	cmd2 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out2, _ := cmd2.CombinedOutput()
	result2 := findResultEvent(t, out2)
	if verdict, _ := result2["verdict"].(string); verdict != "PASS" {
		t.Fatalf("trusted-reuse verdict = %q, want PASS\n%s", verdict, out2)
	}
	if exit := cmd2.ProcessState.ExitCode(); exit != 0 {
		t.Errorf("trusted-reuse exit = %d, want 0\n%s", exit, out2)
	}
	if reasoning, _ := result2["reasoning"].(string); !strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("reuse reasoning does not cite the trusted record: %q\n%s", reasoning, out2)
	}
	receipt := readLastAuditRecord(t, dbPath)
	if reused, _ := receipt["audit_reused"].(bool); !reused {
		t.Errorf("audit DB has no audit_reused receipt after trusted reuse:\n%s", string(mustReadFile(t, dbPath)))
	}

	// Third run: policy change (strict) invalidates the recorded trust, so
	// the shortcut must not fire and the scan runs for real.
	cmd3 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "strict", "--format", "ndjson", "--offline")
	out3, _ := cmd3.CombinedOutput()
	result3 := findResultEvent(t, out3)
	if reasoning, _ := result3["reasoning"].(string); strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("policy change reused a PASS recorded under a different policy: %q\n%s", reasoning, out3)
	}
}

// Regression (finding #15): a requested audit write that fails must fail the
// gate — a passing scan that cannot leave a durable receipt must not exit 0.
// Regression (review of 42b9f82): the durable receipt write must also precede
// the result event, so a consumer gating on result events never sees an
// unqualified PASS for a scan that left no record.
func TestCLI_AuditWriteFailureFailsGate(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(blocker, "audit.jsonl")

	cmd := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out, _ := cmd.CombinedOutput()
	// No result event may be emitted when the durable audit write failed:
	// an unqualified PASS on the stream would outrank the non-zero exit for
	// consumers that gate on parsed result events.
	for _, line := range bytes.Split(out, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event map[string]any
		if json.Unmarshal(line, &event) == nil && event["type"] == "result" {
			t.Errorf("result event emitted despite audit write failure: %v\n%s", event, out)
		}
	}
	if exit := cmd.ProcessState.ExitCode(); exit == 0 {
		t.Errorf("audit write failure exited 0; expected non-zero\n%s", out)
	}
	if !strings.Contains(string(out), "audit write failed") {
		t.Errorf("missing audit-write warning on stderr\n%s", out)
	}
}

// Regression: a reused PASS must leave its durable receipt BEFORE the PASS
// result event is emitted. If the receipt write fails (read-only audit DB),
// the invocation fails without emitting an unqualified PASS — a consumer
// gating on result events must never see a PASS for an invocation that
// could not leave a record.
func TestCLI_ReuseReceiptPrecedesPassEvent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: read-only file simulation is ineffective")
	}
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
	dbPath := filepath.Join(t.TempDir(), "audit.jsonl")
	installedSHA := engine.ComputeRepoHash(testfixture.CleanRepo())

	// First scan records the trusted PASS.
	cmd1 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out1, _ := cmd1.CombinedOutput()
	if verdict, _ := findResultEvent(t, out1)["verdict"].(string); verdict != "PASS" {
		t.Fatalf("first scan verdict = %q, want PASS\n%s", verdict, out1)
	}

	// Make the audit DB read-only: the reuse receipt write must fail.
	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dbPath, 0o644)

	cmd2 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out2, _ := cmd2.CombinedOutput()
	if exit := cmd2.ProcessState.ExitCode(); exit == 0 {
		t.Errorf("receipt write failure exited 0; expected non-zero\n%s", out2)
	}
	if !strings.Contains(string(out2), "audit write failed") {
		t.Errorf("missing audit-write warning on stderr\n%s", out2)
	}
	// No result event may be emitted when the durable receipt failed.
	for _, line := range bytes.Split(out2, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event map[string]any
		if json.Unmarshal(line, &event) == nil && event["type"] == "result" {
			t.Errorf("result event emitted despite receipt write failure: %v\n%s", event, out2)
		}
	}
}

// Regression: the current fetch's coverage state is part of the trust
// decision. Coverage warnings do not change repo.Files, so the source
// digest alone cannot see them: a PASS recorded by an earlier clean scan
// must not authorize a later invocation whose fetch is
// coverage-incomplete. Reuse must be refused and the full scan must run,
// degrading the verdict.
func TestCLI_ReuseRefusedOnCoverageWarnings(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
	dbPath := filepath.Join(t.TempDir(), "audit.jsonl")
	installedSHA := engine.ComputeRepoHash(testfixture.CleanRepo())

	// First scan records the trusted PASS from a clean fetch.
	cmd1 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out1, _ := cmd1.CombinedOutput()
	if verdict, _ := findResultEvent(t, out1)["verdict"].(string); verdict != "PASS" {
		t.Fatalf("first scan verdict = %q, want PASS\n%s", verdict, out1)
	}

	// Add an out-of-tree symlink: the linked content lives outside the
	// scanned tree, so the fetch is coverage-incomplete even though
	// repo.Files (and therefore the source digest) is unchanged.
	outside := filepath.Join(filepath.Dir(dir), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside: true"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	cmd2 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out2, _ := cmd2.CombinedOutput()
	if verdict, _ := findResultEvent(t, out2)["verdict"].(string); verdict == "PASS" {
		t.Errorf("stale clean-scan PASS authorized a coverage-incomplete fetch\n%s", out2)
	}
	if !strings.Contains(string(out2), "coverage-incomplete") {
		t.Errorf("missing coverage-incomplete warning in output\n%s", out2)
	}
}

// Regression: the operator --ignore-file is part of the audit trust
// fingerprint. A PASS recorded under an operator suppression policy must
// not authorize an invocation without it (or under a different policy),
// and the same policy must still anchor reuse.
func TestCLI_OperatorIgnoreFilePinsTrust(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
	dbPath := filepath.Join(t.TempDir(), "audit.jsonl")
	installedSHA := engine.ComputeRepoHash(testfixture.CleanRepo())
	ignorePath := filepath.Join(t.TempDir(), "operator.honeybadgerignore")
	ignoreContent := "# operator policy\nSECRET_IN_CODE\n"
	if err := os.WriteFile(ignorePath, []byte(ignoreContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Run 1: full scan under the operator policy records a pinned PASS.
	cmd1 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--ignore-file", ignorePath,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out1, _ := cmd1.CombinedOutput()
	if verdict, _ := findResultEvent(t, out1)["verdict"].(string); verdict != "PASS" {
		t.Fatalf("run1 verdict = %q, want PASS\n%s", verdict, out1)
	}

	// Run 2: same digest but no operator ignore file => trust must not
	// fire; the full scan runs (clean repo still PASSes, without reuse).
	cmd2 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out2, _ := cmd2.CombinedOutput()
	result2 := findResultEvent(t, out2)
	if reasoning, _ := result2["reasoning"].(string); strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("PASS reused across a missing operator ignore file: %q\n%s", reasoning, out2)
	}

	// Run 3: same operator ignore file => trust fires and reuse is cited.
	cmd3 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--ignore-file", ignorePath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out3, _ := cmd3.CombinedOutput()
	result3 := findResultEvent(t, out3)
	if reasoning, _ := result3["reasoning"].(string); !strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("same operator policy did not anchor reuse: %q\n%s", reasoning, out3)
	}
	if exit := cmd3.ProcessState.ExitCode(); exit != 0 {
		t.Errorf("reuse exit = %d, want 0\n%s", exit, out3)
	}
}

// Regression: a trusted target-authored .honeybadgerignore is part of the
// audit trust fingerprint. A local --path scan walks only the subtree, so
// the repo-root ignore file is applied from disk but is invisible to the
// source digest: without pinning, editing it between runs would let a stale
// PASS authorize an invocation under a different target suppression policy.
func TestCLI_TargetIgnoreFilePinsTrust(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "note.txt"), []byte("nothing to see here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ignorePath := filepath.Join(dir, ".honeybadgerignore")
	ignoreContent := "SECRET_IN_CODE\n"
	if err := os.WriteFile(ignorePath, []byte(ignoreContent), 0o644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "audit.jsonl")

	// Run 1: full scan of the subtree under the trusted target policy
	// records a pinned PASS. The source digest covers only the walked
	// subtree (files keyed sub/...), so the value --installed-sha compares
	// against is read back from the record instead of precomputed.
	cmd1 := exec.Command(testBinary, "scan", dir,
		"--path", "sub",
		"--trust-target-ignore",
		"--db", dbPath,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out1, _ := cmd1.CombinedOutput()
	if verdict, _ := findResultEvent(t, out1)["verdict"].(string); verdict != "PASS" {
		t.Fatalf("run1 verdict = %q, want PASS\n%s", verdict, out1)
	}
	prov, _ := readLastAuditRecord(t, dbPath)["provenance"].(map[string]any)
	installedSHA, _ := prov["source_digest"].(string)
	if installedSHA == "" {
		t.Fatalf("run1 record carries no source digest\n%s", out1)
	}

	// Run 2: same source digest but the repo-root ignore file was edited
	// => trust must not fire; the full scan runs (clean subtree still
	// PASSes, without reuse).
	edited := "SECRET_IN_CODE\nEXFIL_IN_PROMPT\n"
	if err := os.WriteFile(ignorePath, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd2 := exec.Command(testBinary, "scan", dir,
		"--path", "sub",
		"--trust-target-ignore",
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out2, _ := cmd2.CombinedOutput()
	result2 := findResultEvent(t, out2)
	if reasoning, _ := result2["reasoning"].(string); strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("PASS reused across an edited target ignore file: %q\n%s", reasoning, out2)
	}

	// Run 3: original ignore file content restored => trust fires and
	// reuse is cited.
	if err := os.WriteFile(ignorePath, []byte(ignoreContent), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd3 := exec.Command(testBinary, "scan", dir,
		"--path", "sub",
		"--trust-target-ignore",
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out3, _ := cmd3.CombinedOutput()
	result3 := findResultEvent(t, out3)
	if reasoning, _ := result3["reasoning"].(string); !strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("same target policy did not anchor reuse: %q\n%s", reasoning, out3)
	}
	if exit := cmd3.ProcessState.ExitCode(); exit != 0 {
		t.Errorf("reuse exit = %d, want 0\n%s", exit, out3)
	}
}

// Regression: the operator --tool-manifest and --tool-baseline are part of
// the audit trust fingerprint. They change what the mcptool scanner
// analyzes (which tool definitions are checked, which removed tools count
// as rug-pull) without changing the scanner list, so a PASS recorded under
// one tool input must not authorize an invocation under a different one
// (or under none).
func TestCLI_ToolInputsPinTrust(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
	dbPath := filepath.Join(t.TempDir(), "audit.jsonl")
	installedSHA := engine.ComputeRepoHash(testfixture.CleanRepo())
	manifestPath := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(manifestPath, []byte(`{"tools":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	baselinePath := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baselinePath, []byte(`{"tools":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Run 1: full scan under the tool baseline records a pinned PASS.
	cmd1 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--tool-baseline", baselinePath,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out1, _ := cmd1.CombinedOutput()
	if verdict, _ := findResultEvent(t, out1)["verdict"].(string); verdict != "PASS" {
		t.Fatalf("run1 verdict = %q, want PASS\n%s", verdict, out1)
	}

	// Run 2: same digest but no baseline => trust must not fire; the full
	// scan runs (clean repo still PASSes, without reuse).
	cmd2 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out2, _ := cmd2.CombinedOutput()
	result2 := findResultEvent(t, out2)
	if reasoning, _ := result2["reasoning"].(string); strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("PASS reused across a missing tool baseline: %q\n%s", reasoning, out2)
	}

	// Run 3: same baseline => trust fires and reuse is cited.
	cmd3 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--tool-baseline", baselinePath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out3, _ := cmd3.CombinedOutput()
	result3 := findResultEvent(t, out3)
	if reasoning, _ := result3["reasoning"].(string); !strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("same tool baseline did not anchor reuse: %q\n%s", reasoning, out3)
	}
	if exit := cmd3.ProcessState.ExitCode(); exit != 0 {
		t.Errorf("reuse exit = %d, want 0\n%s", exit, out3)
	}

	// Run 4: the recorded PASS was written under a baseline, so an
	// invocation supplying a tool manifest instead (a different digest
	// pin) must not reuse it either.
	cmd4 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--tool-manifest", manifestPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out4, _ := cmd4.CombinedOutput()
	result4 := findResultEvent(t, out4)
	if reasoning, _ := result4["reasoning"].(string); strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("PASS recorded under a tool baseline anchored a manifest invocation: %q\n%s", reasoning, out4)
	}

	// Run 5: the recorded PASS carries no --installed-tool-hash pin, so an
	// invocation supplying one must not reuse it — the shortcut would emit
	// PASS without running the rug-pull comparison this invocation expects.
	cmd5 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--tool-baseline", baselinePath,
		"--installed-tool-hash", "installed-tool-hash-value",
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out5, _ := cmd5.CombinedOutput()
	result5 := findResultEvent(t, out5)
	if reasoning, _ := result5["reasoning"].(string); strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("PASS recorded without a tool hash anchored a tool-hash invocation: %q\n%s", reasoning, out5)
	}

	// Run 6: the recorded PASS carries no LLM identity pin, so an
	// invocation supplying an LLM endpoint must not reuse it — the LLM
	// verdict can escalate the result. (--offline keeps the endpoint from
	// being contacted; only the identity digest is pinned.)
	cmd6 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--tool-baseline", baselinePath,
		"--llm", "http://127.0.0.1:1/v1/chat/completions",
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out6, _ := cmd6.CombinedOutput()
	result6 := findResultEvent(t, out6)
	if reasoning, _ := result6["reasoning"].(string); strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("PASS recorded without an LLM identity anchored an LLM invocation: %q\n%s", reasoning, out6)
	}
}

// Regression: the trust query's expected-check set must be derived from the
// same options object the real scan runs with, and a recorded PASS that is
// missing any expected check must not anchor reuse.
func TestCLI_RecordMissingExpectedCheckNotTrusted(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
	dbPath := filepath.Join(t.TempDir(), "audit.jsonl")
	installedSHA := engine.ComputeRepoHash(testfixture.CleanRepo())

	// Run 1: full scan records a trusted PASS with every expected check.
	cmd1 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out1, _ := cmd1.CombinedOutput()
	if verdict, _ := findResultEvent(t, out1)["verdict"].(string); verdict != "PASS" {
		t.Fatalf("run1 verdict = %q, want PASS\n%s", verdict, out1)
	}

	// Strip one expected check from the recorded provenance: the record is
	// no longer complete for a family-paranoia invocation.
	data := mustReadFile(t, dbPath)
	var rec map[string]any
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("audit record is not JSON: %v\n%s", err, data)
	}
	prov, _ := rec["provenance"].(map[string]any)
	checks, _ := prov["checks"].(map[string]any)
	if len(checks) == 0 {
		t.Fatalf("record has no provenance checks: %s", data)
	}
	for k := range checks {
		delete(checks, k)
		break
	}
	edited, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, append(edited, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	// Run 2: matching digest but the record is missing an expected check,
	// so trust must not fire and the scan must run for real.
	cmd2 := exec.Command(testBinary, "scan", dir,
		"--db", dbPath,
		"--installed-sha", installedSHA,
		"--paranoia", "family", "--format", "ndjson", "--offline")
	out2, _ := cmd2.CombinedOutput()
	result2 := findResultEvent(t, out2)
	if reasoning, _ := result2["reasoning"].(string); strings.Contains(reasoning, "trusted prior PASS record") {
		t.Errorf("record missing an expected check anchored reuse: %q\n%s", reasoning, out2)
	}
}

// Regression (finding #13): a requested LLM analysis that fails must be
// tracked as a failed check, downgrading the verdict to INCOMPLETE (exit 4)
// instead of letting static findings earn an unqualified PASS.
func TestCLI_LLMFailureDowngradesVerdict(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())

	// Port 1 refuses connections immediately, so the LLM call fails fast.
	cmd := exec.Command(testBinary, "scan", dir,
		"--paranoia", "family", "--format", "ndjson",
		"--llm", "http://127.0.0.1:1", "--llm-timeout", "5s")
	out, _ := cmd.CombinedOutput()

	var llmProgress string
	for _, line := range bytes.Split(out, []byte("\n")) {
		var event map[string]any
		if json.Unmarshal(line, &event) != nil {
			continue
		}
		if event["type"] == "progress" && event["phase"] == "llm" {
			llmProgress, _ = event["message"].(string)
		}
	}
	if !strings.Contains(llmProgress, "LLM") {
		t.Fatalf("no LLM failure progress event emitted\n%s", out)
	}
	result := findResultEvent(t, out)
	if verdict, _ := result["verdict"].(string); verdict != "INCOMPLETE" {
		t.Errorf("verdict = %q, want INCOMPLETE after LLM failure\n%s", verdict, out)
	}
	if exit := cmd.ProcessState.ExitCode(); exit != 4 {
		t.Errorf("exit = %d, want 4 (INCOMPLETE)\n%s", exit, out)
	}
}

func readLastAuditRecord(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading audit DB: %v", err)
	}
	var last map[string]any
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var rec map[string]any
		if json.Unmarshal(line, &rec) == nil {
			last = rec
		}
	}
	if last == nil {
		t.Fatalf("audit DB %s holds no decodable record", path)
	}
	return last
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return []byte(fmt.Sprintf("<unreadable: %v>", err))
	}
	return data
}

// HB-05: "attested" must be self-describing. A source scan cannot verify
// artifact signatures, so the result event carries attested_basis stating
// what the flag was derived from. End-to-end over local targets the flag can
// only be false (the workflow-configured check is gated on the github fetch
// platform), so the basis must be present and "none" — never absent. The
// "workflow_configured" value itself is pinned by TestAttestedBasis.
func TestCLI_ResultCarriesAttestedBasis(t *testing.T) {
	for _, tt := range []struct {
		name  string
		repo  *fetch.Repo
		tier  string
		extra []string
	}{
		{"family", testfixture.SecretsRepo(), "family", nil},
		{"strict", testfixture.SecretsRepo(), "strict", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := testfixture.WriteToDir(t, tt.repo)
			args := append([]string{"scan", dir, "--paranoia", tt.tier, "--format", "ndjson", "--offline"}, tt.extra...)
			cmd := exec.Command(testBinary, args...)
			out, _ := cmd.CombinedOutput()
			result := findResultEvent(t, out)
			basis, present := result["attested_basis"].(string)
			if !present {
				t.Fatalf("attested_basis missing from result event\noutput: %s", out)
			}
			att, _ := result["attested"].(bool)
			if want := attestedBasis(att); basis != want {
				t.Errorf("attested_basis = %q, want %q (attested=%v)\noutput: %s", basis, want, att, out)
			}
		})
	}
}

// HB-05 (MCP path): the honeybadger_scan tool response must carry the same
// attested_basis field as the CLI result event. A local-directory target can
// never be attested (the workflow check is github-platform-gated), so the
// basis must be present and consistent with the flag value.
func TestMCP_ResponseCarriesAttestedBasis(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.SecretsRepo())

	s := newMCPServer("")
	c, err := mcpclient.NewInProcessClient(s)
	if err != nil {
		t.Fatalf("NewInProcessClient: %v", err)
	}
	defer c.Close()

	ctx := context.Background()
	initReq := mcp.InitializeRequest{}
	initReq.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	initReq.Params.ClientInfo = mcp.Implementation{Name: "integration-test", Version: "1.0"}
	if _, err := c.Initialize(ctx, initReq); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	callReq := mcp.CallToolRequest{}
	callReq.Params.Name = "honeybadger_scan"
	callReq.Params.Arguments = map[string]any{
		"repo_url": dir,
		"paranoia": "family",
	}
	result, err := c.CallTool(ctx, callReq)
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("tool returned error: %+v", result.Content)
	}
	if len(result.Content) == 0 {
		t.Fatal("expected non-empty content")
	}
	text, ok := mcp.AsTextContent(result.Content[0])
	if !ok {
		t.Fatalf("expected TextContent, got %T", result.Content[0])
	}
	var resultMap map[string]any
	if err := json.Unmarshal([]byte(text.Text), &resultMap); err != nil {
		t.Fatalf("failed to parse result JSON: %v\nraw: %s", err, text.Text)
	}
	basis, present := resultMap["attested_basis"].(string)
	if !present {
		t.Fatalf("attested_basis missing from MCP scan response\nresult: %s", text.Text)
	}
	att, _ := resultMap["attested"].(bool)
	if want := attestedBasis(att); basis != want {
		t.Errorf("MCP attested_basis = %q, want %q (attested=%v)\nresult: %s", basis, want, att, text.Text)
	}
}

func TestCLI_Version(t *testing.T) {
	cmd := exec.Command(testBinary, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--version failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "honeybadger") {
		t.Errorf("--version output %q does not contain 'honeybadger'", string(out))
	}
}

func TestCLI_TextFormat(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
	cmd := exec.Command(testBinary, "scan", dir, "--format", "text", "--offline")
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "VERDICT") {
		t.Errorf("text output should contain VERDICT block, got:\n%s", out)
	}
}

// Regression: text format verdict block showed "0 critical, 0 high, 0 medium, 0 low"
// even when there were actual findings, because the emitter read the wrong key.
func TestCLI_TextFormatFindingCounts(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.SecretsRepo())
	cmd := exec.Command(testBinary, "scan", dir, "--format", "text", "--paranoia", "family", "--offline")
	out, _ := cmd.CombinedOutput()
	output := string(out)

	if !strings.Contains(output, "VERDICT") {
		t.Fatalf("text output should contain VERDICT block, got:\n%s", output)
	}
	// The secrets fixture produces at least one finding. The verdict block must NOT
	// show all-zero counts, which was the symptom of the bug.
	if strings.Contains(output, "0 critical, 0 high, 0 medium, 0 low") {
		t.Errorf("finding counts are all zero in verdict block — regression: finding_counts key mismatch\noutput:\n%s", output)
	}
}

// ---------------------------------------------------------------------------
// MCP in-process tests
// ---------------------------------------------------------------------------

func TestMCP_ScanVerdicts(t *testing.T) {
	for _, key := range []string{"HONEYBADGER_LLM", "HONEYBADGER_LLM_KEY", "HONEYBADGER_LLM_MODEL"} {
		t.Setenv(key, "")
	}

	tests := []struct {
		name        string
		repo        *fetch.Repo
		paranoia    string
		wantVerdict string
	}{
		{"clean via MCP", testfixture.CleanRepo(), "family", "PASS"},
		{"secrets via MCP", testfixture.SecretsRepo(), "family", "FAIL"},
		{"supplychain via MCP", testfixture.SupplyChainRepo(), "family", "FAIL"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := testfixture.WriteToDir(t, tt.repo)

			s := newMCPServer("")
			c, err := mcpclient.NewInProcessClient(s)
			if err != nil {
				t.Fatalf("NewInProcessClient: %v", err)
			}
			defer c.Close()

			ctx := context.Background()
			initReq := mcp.InitializeRequest{}
			initReq.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
			initReq.Params.ClientInfo = mcp.Implementation{Name: "integration-test", Version: "1.0"}
			if _, err := c.Initialize(ctx, initReq); err != nil {
				t.Fatalf("Initialize: %v", err)
			}

			callReq := mcp.CallToolRequest{}
			callReq.Params.Name = "honeybadger_scan"
			callReq.Params.Arguments = map[string]any{
				"repo_url": dir,
				"paranoia": tt.paranoia,
			}

			result, err := c.CallTool(ctx, callReq)
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			if result.IsError {
				t.Fatalf("tool returned error: %+v", result.Content)
			}
			if len(result.Content) == 0 {
				t.Fatal("expected non-empty content")
			}

			text, ok := mcp.AsTextContent(result.Content[0])
			if !ok {
				t.Fatalf("expected TextContent, got %T", result.Content[0])
			}

			var resultMap map[string]any
			if err := json.Unmarshal([]byte(text.Text), &resultMap); err != nil {
				t.Fatalf("failed to parse result JSON: %v\nraw: %s", err, text.Text)
			}

			verdict, _ := resultMap["verdict"].(string)
			if verdict != tt.wantVerdict {
				t.Errorf("verdict = %q, want %q\nresult: %s", verdict, tt.wantVerdict, text.Text)
			}
		})
	}
}

// TestCLI_SelfScanNoFalsePositive is the regression guard for the self-check
// false-positive fix. honeybadger's own repository is a clean reference repo:
// it must not FAIL its own scan at any paranoia tier. A clean reference repo
// that FAILs strips all discriminating signal from the FAIL verdict — the
// graduated-paranoia design depends on this invariant holding.
func TestCLI_SelfScanNoFalsePositive(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolving repo root: %v", err)
	}
	for _, tier := range []string{"family", "strict", "paranoid"} {
		t.Run(tier, func(t *testing.T) {
			cmd := exec.Command(testBinary, "scan", repoRoot,
				"--paranoia", tier, "--format", "ndjson", "--offline")
			out, _ := cmd.CombinedOutput()
			result := findResultEvent(t, out)
			if verdict, _ := result["verdict"].(string); verdict == "FAIL" {
				t.Errorf("self-scan at --paranoia %s returned FAIL; honeybadger "+
					"must pass its own scan\noutput: %s", tier, out)
			}
		})
	}
}

// Regression: the offline guard must reject every remote form that
// fetch.Route routes to a network fetcher, not just URLs that happen to
// contain "://" or start with "git@". The old string heuristic
// (strings.Contains(url, "://") || strings.HasPrefix(url, "git@")) let
// scheme-less github.com/owner/repo and gitlab.com/owner/repo through
// even though fetch.Route routes them to remote fetchers. The guard must
// route first and reject offline mode whenever the concrete fetcher is
// remote, without ever calling Fetch on a remote in offline mode.
func TestCLI_OfflineRejectsRemoteTarget(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{"https github", "https://github.com/famclaw/honeybadger"},
		{"git ssh github", "git@github.com:famclaw/honeybadger.git"},
		{"scheme-less github", "github.com/famclaw/honeybadger"},
		{"scheme-less gitlab", "gitlab.com/famclaw/honeybadger"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(testBinary, "scan", tt.url, "--offline", "--format", "ndjson")
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatalf("honeybadger binary did not start: %v\noutput: %s", err, out)
			}

			// Should exit with code 1
			if exitCode := cmd.ProcessState.ExitCode(); exitCode != 1 {
				t.Errorf("expected exit code 1, got %d\noutput: %s", exitCode, out)
			}

			// Should contain error message about network access
			outputStr := string(out)
			if !strings.Contains(outputStr, "requires network access") {
				t.Errorf("expected output to contain 'requires network access', got: %s", outputStr)
			}

			// Should not contain any verdict NDJSON event
			if strings.Contains(outputStr, `"type":"result"`) {
				t.Errorf("expected no verdict NDJSON event, but found one in output: %s", outputStr)
			}
		})
	}
}

// Regression: `scan <remote> --offline` used to emit "Fetching repository..."
// before fetch.Route and the offline RequiresNetwork guard ran, so the user
// saw a misleading fetch-progress line before the "requires network access"
// error. The fetch progress event must only be emitted after routing and the
// guard pass (i.e. right before an actual fetch). An offline scan of a local
// path is allowed and must keep emitting the progress line.
func TestCLI_OfflineRemoteDoesNotEmitFetchProgress(t *testing.T) {
	const progress = "Fetching repository"

	t.Run("remote offline reports error without fetch progress", func(t *testing.T) {
		cmd := exec.Command(testBinary, "scan", "github.com/famclaw/honeybadger", "--offline", "--format", "text")
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil {
			t.Fatalf("honeybadger binary did not start: %v\noutput: %s", err, out)
		}
		if exitCode := cmd.ProcessState.ExitCode(); exitCode != 1 {
			t.Errorf("expected exit code 1, got %d\noutput: %s", exitCode, out)
		}
		outputStr := string(out)
		if !strings.Contains(outputStr, "requires network access") {
			t.Errorf("expected 'requires network access' in output, got: %s", outputStr)
		}
		if strings.Contains(outputStr, progress) {
			t.Errorf("offline remote scan must not emit fetch progress before failing, got: %s", outputStr)
		}
	})

	t.Run("local offline preserves fetch progress", func(t *testing.T) {
		dir := testfixture.WriteToDir(t, testfixture.CleanRepo())
		cmd := exec.Command(testBinary, "scan", dir, "--offline", "--format", "text")
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil {
			t.Fatalf("honeybadger binary did not start: %v\noutput: %s", err, out)
		}
		outputStr := string(out)
		if !strings.Contains(outputStr, progress) {
			t.Errorf("offline local-path scan should still emit fetch progress, got: %s", outputStr)
		}
	})
}

// Companion to TestCLI_OfflineRejectsRemoteTarget: the offline guard must
// only reject remote targets. An offline scan of a local path is the
// intended offline workflow and must complete with a verdict.
func TestCLI_OfflineLocalPathSucceeds(t *testing.T) {
	dir := testfixture.WriteToDir(t, testfixture.CleanRepo())

	cmd := exec.Command(testBinary, "scan", dir, "--offline", "--paranoia", "family", "--format", "ndjson")
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatalf("honeybadger binary did not start: %v\noutput: %s", err, out)
	}

	outputStr := string(out)
	if strings.Contains(outputStr, "requires network access") {
		t.Errorf("offline scan of a local path must not be rejected, got: %s", out)
	}

	result := findResultEvent(t, out)
	if verdict, _ := result["verdict"].(string); verdict == "" {
		t.Errorf("expected a verdict for local-path offline scan, got: %s", out)
	}
}

func TestCLI_OfflineWithLLM(t *testing.T) {
	// Test local directory scan with --offline, --paranoia strict, --llm-endpoint
	// Should not ask LLM for verdict but still produce a verdict

	// Create a temporary directory with some content
	tempDir, err := os.MkdirTemp("", "test-repo-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Create a simple go.mod file to make it look like a Go project
	goModContent := `module test
go 1.19
`
	err = os.WriteFile(filepath.Join(tempDir, "go.mod"), []byte(goModContent), 0644)
	if err != nil {
		t.Fatalf("Failed to write go.mod: %v", err)
	}

	cmd := exec.Command(testBinary, "scan", tempDir, "--offline", "--paranoia", "strict", "--llm", "http://127.0.0.1:9", "--format", "ndjson")
	out, err := cmd.CombinedOutput()
	outputStr := string(out)

	// Should not contain "Asking LLM for verdict"
	if strings.Contains(outputStr, "Asking LLM for verdict") {
		t.Errorf("Expected output to not contain \"Asking LLM for verdict\", but found it in: %s", outputStr)
	}

	// Should still produce a verdict
	if !strings.Contains(outputStr, "\"type\":\"result\"") {
		t.Errorf("Expected output to contain verdict NDJSON event, but found none in: %s", outputStr)
	}
}
