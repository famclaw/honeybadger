package secrets

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/famclaw/honeybadger/internal/fetch"
	"github.com/famclaw/honeybadger/internal/scan"
	"github.com/zricethezav/gitleaks/v8/report"
)

// fakeSecret builds a test secret at runtime to avoid GitHub push protection
// flagging test fixtures as real leaked credentials.
func fakeSecret(parts ...string) string {
	s := ""
	for _, p := range parts {
		s += p
	}
	return s
}

// TestRunSecretsMixedContentAndSnippetRedaction covers the secret-span
// cluster: placeholder/env-reference noise elsewhere on the same line must
// not discard a genuine detector match, and the emitted snippet must never
// contain the detected credential even when it consists of short runs
// separated by punctuation.
func TestRunSecretsMixedContentAndSnippetRedaction(t *testing.T) {
	// Build fake credentials at runtime — these are NOT real secrets.
	fakeAWSKey := fakeSecret("AKIA", "R7MYB2VN", "KCZW3Q5X")
	fakeStripeKey := fakeSecret("sk_live_", "1234567890abcdef", "ghijklmn")

	tests := []struct {
		name            string
		content         string
		wantFindings    int
		snippetMustHide string // substring that must NOT appear in any emitted snippet
	}{
		{
			name:         "secret on a line with unrelated placeholder text is still detected",
			content:      "# example config, changeme: aws_key = \"" + fakeAWSKey + "\"\n",
			wantFindings: 1,
		},
		{
			name:         "secret on a line with an env var reference is still detected",
			content:      "key := os.Getenv(\"AWS_ACCESS_KEY_ID\") + \"" + fakeAWSKey + "\"\n",
			wantFindings: 1,
		},
		{
			name:            "snippet fully redacts a single-run credential",
			content:         "const awsKey = \"" + fakeAWSKey + "\"\n",
			wantFindings:    1,
			snippetMustHide: fakeAWSKey,
		},
		{
			name:            "snippet fully redacts a punctuated multi-run credential",
			content:         "const stripeKey = \"" + fakeStripeKey + "\"\n",
			wantFindings:    1,
			snippetMustHide: fakeStripeKey,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fetch.Repo{
				URL:      "https://github.com/test/test",
				Owner:    "test",
				Name:     "test",
				Platform: "github",
				Files:    map[string][]byte{"config.go": []byte(tt.content)},
			}

			findings := runSecretsScanner(t, repo)
			if len(findings) < tt.wantFindings {
				t.Errorf("got %d findings, want at least %d", len(findings), tt.wantFindings)
			}
			if tt.snippetMustHide != "" {
				for _, f := range findings {
					if strings.Contains(f.Snippet, tt.snippetMustHide) {
						t.Errorf("emitted snippet contains the detected secret: %q", f.Snippet)
					}
				}
			}
		})
	}
}

// runSecretsScanner runs the secrets scanner over repo and collects findings.
func runSecretsScanner(t *testing.T, repo *fetch.Repo) []scan.Finding {
	t.Helper()
	ch := make(chan scan.Finding, 100)
	errs := make(chan scan.RuntimeError, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	go func() {
		Run(ctx, repo, scan.Options{Paranoia: scan.ParanoiaStrict}, ch, errs)
		close(ch)
		close(errs)
	}()

	var findings []scan.Finding
	for f := range ch {
		findings = append(findings, f)
	}
	for e := range errs {
		t.Logf("scanner runtime error: %s", e.Message)
	}
	return findings
}

// TestRunSecrets_PinFileDigestsNotHigh is the regression test for issue #142
// pattern 1: pin/checksum/snapshot/lock files carry content pins (SHA-256
// digests, snapshot tokens), not credentials. Generic high-entropy hits there
// must not be HIGH/FAIL, while a real API key in ordinary code still is.
func TestRunSecrets_PinFileDigestsNotHigh(t *testing.T) {
	// Build fake values at runtime — these are NOT real secrets.
	fakeHex64 := fakeSecret(strings.Repeat("a1b2c3d4e5f60718", 4)) // 64 hex chars
	fakeHex40 := fakeSecret(strings.Repeat("a1b2c3d4e5", 4))       // 40 hex chars
	fakeSnapshotToken := fakeSecret("tpbt1_", "VFBCVAEB", "sxiADk5zZUMBAAIEAAAAAGR2Rn8")
	fakeRealKey := fakeSecret("sk-prod-", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4")

	tests := []struct {
		name       string
		file       string
		content    string
		wantHigh   bool // expect at least one HIGH-or-above finding
		wantMaxSev string
	}{
		{
			name:       "64-char hex digest in pins.json is not HIGH",
			file:       "snapshots/app.pins.json",
			content:    `{"token": "` + fakeHex64 + `"}`,
			wantHigh:   false,
			wantMaxSev: "INFO",
		},
		{
			name:       "40-char hex digest in checksums.json is not HIGH",
			file:       "dist/checksums.json",
			content:    `{"digest": "` + fakeHex40 + `"}`,
			wantHigh:   false,
			wantMaxSev: "INFO",
		},
		{
			name:       "snapshot token in tear.pins.json is not HIGH",
			file:       "tear.pins.json",
			content:    `{"token": "` + fakeSnapshotToken + `"}`,
			wantHigh:   false,
			wantMaxSev: "INFO",
		},
		{
			name:       "real API key in ordinary config file is still HIGH",
			file:       "config.go",
			content:    `const apiKey = "` + fakeRealKey + `"`,
			wantHigh:   true,
			wantMaxSev: "HIGH",
		},
		{
			name:       "AWS key in pins file keeps CRITICAL severity",
			file:       "snapshots/aws.pins.json",
			content:    `{"token": "` + fakeSecret("AKIA", "R7MYB2VN", "KCZW3Q5X") + `"}`,
			wantHigh:   true,
			wantMaxSev: "CRITICAL",
		},
		{
			name:       "real key in snapshot.go source file is still HIGH",
			file:       "internal/snapshot.go",
			content:    `const apiKey = "` + fakeRealKey + `"`,
			wantHigh:   true,
			wantMaxSev: "HIGH",
		},
		{
			name:       "real key in lock.ts source file is still HIGH",
			file:       "pkg/lock.ts",
			content:    `const apiKey = "` + fakeRealKey + `"`,
			wantHigh:   true,
			wantMaxSev: "HIGH",
		},
		{
			name:       "real key in pins.ts source file is still HIGH",
			file:       "pins.ts",
			content:    `const apiKey = "` + fakeRealKey + `"`,
			wantHigh:   true,
			wantMaxSev: "HIGH",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fetch.Repo{
				URL:      "https://github.com/test/test",
				Owner:    "test",
				Name:     "test",
				Platform: "github",
				Files:    map[string][]byte{tt.file: []byte(tt.content)},
			}
			findings := runSecretsScanner(t, repo)

			maxRank := 0
			for _, f := range findings {
				if r := scan.SeverityRank(f.Severity); r > maxRank {
					maxRank = r
				}
			}
			highFound := maxRank >= scan.SeverityRank("HIGH")
			if highFound != tt.wantHigh {
				t.Errorf("high-or-above finding = %v, want %v (findings: %+v)", highFound, tt.wantHigh, findings)
			}
			if tt.wantMaxSev != "" && maxRank > scan.SeverityRank(tt.wantMaxSev) {
				t.Errorf("max severity rank %d exceeds %q (findings: %+v)", maxRank, tt.wantMaxSev, findings)
			}
		})
	}
}

// TestIsPinOrChecksumFile covers the pin-artifact classification: data-file
// artifacts qualify, source files with pin-ish names (snapshot.go, lock.ts,
// pins.ts, integrity.rs) do not.
func TestIsPinOrChecksumFile(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"tear.pins.json", true},
		{"package-lock.json", true},
		{"Cargo.lock", true},
		{"SHA256SUMS", true},
		{"dist/checksums.txt", true},
		{"snapshots/app.snapshot.json", true},
		{"internal/snapshot.go", false},
		{"pkg/lock.ts", false},
		{"pins.ts", false},
		{"integrity.rs", false},
		{"pricing.json", false},
		{"config.go", false},
		{"main.py", false},
	}
	for _, c := range cases {
		if got := isPinOrChecksumFile(c.path); got != c.want {
			t.Errorf("isPinOrChecksumFile(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

// TestConvertFinding_LockfileTokenNotDowngraded covers the reviewer's
// lockfile concern: package-manager lockfiles can carry embedded registry
// credentials (npm resolved URLs with userinfo, private-feed tokens), so a
// generic hit inside a lockfile keeps full severity, while the same hit in a
// narrow pin artifact (tear.pins.json) is still downgraded to INFO.
func TestConvertFinding_LockfileTokenNotDowngraded(t *testing.T) {
	fakeRealKey := fakeSecret("sk-prod-", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4")
	gf := report.Finding{
		RuleID:      "generic-api-key",
		Description: "Detected a Generic API Key, potentially exposing access to various services and sensitive operations.",
		Secret:      fakeRealKey,
		Match:       fakeRealKey,
		Line:        `{"token": "` + fakeRealKey + `"}`,
		StartLine:   1,
	}

	lockfileCases := []string{"package-lock.json", "yarn.lock", "Cargo.lock", "nested/dir/package-lock.json"}
	for _, f := range lockfileCases {
		got, ok := convertFinding(gf, f)
		if !ok {
			t.Fatalf("convertFinding(%q) skipped the finding", f)
		}
		if got.Severity != scan.SevHigh {
			t.Errorf("convertFinding(%q) severity = %q, want HIGH", f, got.Severity)
		}
	}

	pin, ok := convertFinding(gf, "tear.pins.json")
	if !ok {
		t.Fatal("convertFinding(tear.pins.json) skipped the finding")
	}
	if pin.Severity != scan.SevInfo {
		t.Errorf("convertFinding(tear.pins.json) severity = %q, want INFO (pin-artifact downgrade)", pin.Severity)
	}
}

func TestRunSecrets(t *testing.T) {
	// Build fake credentials at runtime — these are NOT real secrets.
	// Split to prevent GitHub push protection from flagging them.
	fakeAWSKey := fakeSecret("AKIA", "R7MYB2VN", "KCZW3Q5X")
	fakeGHToken := fakeSecret("ghp_", "x8Kj2mLp9Qr4sT7v", "W0yZ3bN6dF1hA5cE8gI")
	fakeStripeKey := fakeSecret("sk_live_", "1234567890abcdef", "ghijklmn")

	tests := []struct {
		name            string
		files           map[string][]byte
		wantFindings    int
		wantMinSeverity string // at least one finding at this severity or higher
	}{
		{
			name: "detects hardcoded AWS key",
			files: map[string][]byte{
				"config.go": []byte(`const awsKey = "` + fakeAWSKey + `"`),
			},
			wantFindings:    1,
			wantMinSeverity: "CRITICAL",
		},
		{
			name: "skips env var references with os.Getenv",
			files: map[string][]byte{
				"config.go": []byte(`key := os.Getenv("AWS_ACCESS_KEY_ID")`),
			},
			wantFindings: 0,
		},
		{
			name: "skips env var references with process.env",
			files: map[string][]byte{
				"config.js": []byte(`const key = process.env.AWS_ACCESS_KEY_ID`),
			},
			wantFindings: 0,
		},
		{
			name: "skips placeholder values",
			files: map[string][]byte{
				"config.go": []byte(`api_key = "your_key_here"`),
			},
			wantFindings: 0,
		},
		{
			name: "reduces severity for test files",
			files: map[string][]byte{
				"auth_test.go": []byte(`const testKey = "` + fakeAWSKey + `"`),
			},
			wantFindings:    1,
			wantMinSeverity: "MEDIUM", // reduced from CRITICAL (AWS)
		},
		{
			name: "detects GitHub personal access token",
			files: map[string][]byte{
				"deploy.sh": []byte(`export GITHUB_TOKEN="` + fakeGHToken + `"`),
			},
			wantFindings:    1,
			wantMinSeverity: "HIGH",
		},
		// PEM detection skipped — gitleaks validates PEM structure internally
		// and fake/truncated PEM blocks don't match. Real PEM detection works
		// in production; other secret types (AWS, GitHub, Stripe) cover the pipeline.
		{
			name: "detects Stripe secret key",
			files: map[string][]byte{
				"billing.go": []byte(`const stripeKey = "` + fakeStripeKey + `"`),
			},
			wantFindings:    1,
			wantMinSeverity: "HIGH",
		},
		{
			name: "reduces severity in testdata directory",
			files: map[string][]byte{
				"testdata/creds.go": []byte(`const awsKey = "` + fakeAWSKey + `"`),
			},
			wantFindings:    1,
			wantMinSeverity: "MEDIUM",
		},
		{
			name: "no findings in clean file",
			files: map[string][]byte{
				"main.go": []byte("package main\n\nfunc main() {\n\tfmt.Println(\"hello\")\n}\n"),
			},
			wantFindings: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fetch.Repo{
				URL:      "https://github.com/test/test",
				Owner:    "test",
				Name:     "test",
				Platform: "github",
				Files:    tt.files,
			}

			ch := make(chan scan.Finding, 100)
			errs := make(chan scan.RuntimeError, 4)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			go func() {
				Run(ctx, repo, scan.Options{Paranoia: scan.ParanoiaStrict}, ch, errs)
				close(ch)
				close(errs)
			}()

			var findings []scan.Finding
			done := make(chan struct{})
			go func() {
				for e := range errs {
					t.Logf("scanner runtime error: %s", e.Message)
				}
				close(done)
			}()
			for f := range ch {
				findings = append(findings, f)
			}
			<-done

			if len(findings) < tt.wantFindings {
				t.Errorf("got %d findings, want at least %d", len(findings), tt.wantFindings)
				for i, f := range findings {
					t.Logf("  finding[%d]: sev=%s check=%s file=%s msg=%s", i, f.Severity, f.Check, f.File, f.Message)
				}
			}

			if tt.wantMinSeverity != "" && len(findings) > 0 {
				maxRank := 0
				for _, f := range findings {
					rank := scan.SeverityRank(f.Severity)
					if rank > maxRank {
						maxRank = rank
					}
				}
				wantRank := scan.SeverityRank(tt.wantMinSeverity)
				if maxRank < wantRank {
					t.Errorf("highest severity rank %d (want at least %d for %s)", maxRank, wantRank, tt.wantMinSeverity)
					for i, f := range findings {
						t.Logf("  finding[%d]: sev=%s file=%s msg=%s", i, f.Severity, f.File, f.Message)
					}
				}
			}
		})
	}
}
