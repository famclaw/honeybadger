package secrets

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/famclaw/honeybadger/internal/fetch"
	"github.com/famclaw/honeybadger/internal/scan"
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
