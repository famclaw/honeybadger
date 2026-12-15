package scan

import (
	"strings"
	"testing"
)

func TestRedactSpan(t *testing.T) {
	secret := "SECRET" + "VALUE1234567890abcdef"
	tests := []struct {
		name string
		text string
		span string
		want string
	}{
		{
			name: "replaces the exact span",
			text: `key = "` + secret + `"`,
			span: secret,
			want: `key = "[REDACTED]"`,
		},
		{
			name: "replaces every occurrence",
			text: secret + "+" + secret,
			span: secret,
			want: "[REDACTED]+[REDACTED]",
		},
		{
			name: "empty span is a no-op",
			text: "unchanged line",
			span: "",
			want: "unchanged line",
		},
		{
			name: "absent span is a no-op",
			text: "nothing to see",
			span: secret,
			want: "nothing to see",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RedactSpan(tt.text, tt.span); got != tt.want {
				t.Errorf("RedactSpan(%q, %q) = %q, want %q", tt.text, tt.span, got, tt.want)
			}
		})
	}
}

func TestReplaceSpans(t *testing.T) {
	s1 := "FIRST" + "SECRETaaaabbbbccccdddd"
	s2 := "SECOND" + "SECRETaaaabbbbccccdddd"
	shortSpan := "CRED" + "aaaaaaaa"           // nested inside longSpan
	longSpan := shortSpan + "bbbbbbbbEXTRAEND" // contains shortSpan as a prefix
	tests := []struct {
		name  string
		text  string
		spans []string
		want  string
	}{
		{
			name:  "replaces multiple distinct spans",
			text:  s1 + " and " + s2,
			spans: []string{s1, s2},
			want:  "[REDACTED] and [REDACTED]",
		},
		{
			name:  "duplicate and empty spans are handled",
			text:  s1 + "/" + s1,
			spans: []string{s1, s1, ""},
			want:  "[REDACTED]/[REDACTED]",
		},
		{
			name:  "nil spans is a no-op",
			text:  "plain text",
			spans: nil,
			want:  "plain text",
		},
		{
			name:  "nested spans leave no residue (longest wins regardless of order)",
			text:  "token=" + longSpan + " end",
			spans: []string{shortSpan, longSpan},
			want:  "token=[REDACTED] end",
		},
		{
			name:  "nested spans in reverse span order",
			text:  "token=" + longSpan + " end",
			spans: []string{longSpan, shortSpan},
			want:  "token=[REDACTED] end",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ReplaceSpans(tt.text, tt.spans); got != tt.want {
				t.Errorf("ReplaceSpans(%q, %v) = %q, want %q", tt.text, tt.spans, got, tt.want)
			}
		})
	}
}

func TestCollectSecretSpans(t *testing.T) {
	s1 := "ALPHA" + "1111222233334444"
	s2 := "BETA" + "5555666677778888"
	findings := []Finding{
		{SecretValue: s1},
		{SecretValue: s1}, // duplicate
		{SecretValue: ""}, // empty
		{SecretValue: s2},
		{},
	}
	got := CollectSecretSpans(findings)
	if len(got) != 2 {
		t.Fatalf("CollectSecretSpans returned %d spans, want 2: %v", len(got), got)
	}
	seen := map[string]bool{got[0]: true, got[1]: true}
	if !seen[s1] || !seen[s2] {
		t.Errorf("CollectSecretSpans = %v, want both distinct non-empty spans", got)
	}
}

func TestSanitizeSecrets(t *testing.T) {
	known := "KNOWN" + "SECRETaaaabbbbccccdddd"
	longRun := "OPAQUE" + "0123456789abcdefghijklmnopqrstuvwxyz" // 30+ alnum run
	tests := []struct {
		name         string
		text         string
		spans        []string
		wantContains []string
		wantOmits    []string
	}{
		{
			name:         "removes known secret spans",
			text:         "credential " + known + " rejected",
			spans:        []string{known},
			wantContains: []string{"[REDACTED]", "credential", "rejected"},
			wantOmits:    []string{known},
		},
		{
			name:         "masks long runs the model echoed back",
			text:         "token " + longRun + " found",
			spans:        nil,
			wantContains: []string{"token", "found", "*"},
			wantOmits:    []string{longRun},
		},
		{
			name:         "leaves short prose untouched",
			text:         "Finding at CRITICAL severity meets or exceeds HIGH threshold",
			spans:        nil,
			wantContains: []string{"Finding at CRITICAL severity meets or exceeds HIGH threshold"},
			wantOmits:    nil,
		},
		{
			name: "preserves labeled hex runs (commit SHA, sha256 digest)",
			text: "commit abc123def4567890abc123def4567890abc123def and sha256:" +
				"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			spans:        nil,
			wantContains: []string{"abc123def4567890abc123def4567890abc123def", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
			wantOmits:    nil,
		},
		{
			name:         "masks bare hex runs (possible hex-encoded keys)",
			text:         "token abc123def4567890abc123def4567890abc123def found",
			spans:        nil,
			wantContains: []string{"token", "found", "*"},
			wantOmits:    []string{"abc123def4567890abc123def4567890abc123def"},
		},
		{
			name:         "still masks non-hex long runs even when labeled hex runs are present",
			text:         "run " + longRun + " sha abc123def4567890abc123def4567890abc123def",
			spans:        nil,
			wantContains: []string{"*", "abc123def4567890abc123def4567890abc123def"},
			wantOmits:    []string{longRun},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeSecrets(tt.text, tt.spans)
			for _, w := range tt.wantContains {
				if !strings.Contains(got, w) {
					t.Errorf("SanitizeSecrets(%q) = %q, want it to contain %q", tt.text, got, w)
				}
			}
			for _, o := range tt.wantOmits {
				if strings.Contains(got, o) {
					t.Errorf("SanitizeSecrets(%q) = %q, want it to omit %q", tt.text, got, o)
				}
			}
		})
	}
}
