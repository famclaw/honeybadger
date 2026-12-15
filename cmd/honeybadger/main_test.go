package main

import (
	"testing"

	"github.com/famclaw/honeybadger/internal/scan"
)

func TestAttestationPresent(t *testing.T) {
	tests := []struct {
		name     string
		findings []scan.Finding
		want     bool
	}{
		{
			name: "workflow configured finding sets attested",
			findings: []scan.Finding{
				{
					Type:     "finding",
					Severity: scan.SevInfo,
					Check:    "attestation",
					RuleID:   "att-gh-workflow-configured",
					Message:  "Build attestation workflow configured (actions/attest-build-provenance)",
				},
			},
			want: true,
		},
		{
			name: "skipped finding does not set attested",
			findings: []scan.Finding{
				{
					Type:     "finding",
					Severity: scan.SevInfo,
					Check:    "attestation",
					RuleID:   "att-gh-attestation-skipped",
					Message:  "attestation digest unavailable, skipping cryptographic check",
				},
			},
			want: false,
		},
		{
			name:     "empty findings returns false",
			findings: []scan.Finding{},
			want:     false,
		},
		{
			name: "non-attestation check with same RuleID does not set attested",
			findings: []scan.Finding{
				{
					Type:     "finding",
					Severity: scan.SevInfo,
					Check:    "supplychain",
					RuleID:   "att-gh-workflow-configured",
					Message:  "irrelevant",
				},
			},
			want: false,
		},
		{
			name: "mixed findings with workflow configured",
			findings: []scan.Finding{
				{
					Type:     "finding",
					Severity: scan.SevInfo,
					Check:    "attestation",
					RuleID:   "att-gh-attestation-skipped",
					Message:  "attestation digest unavailable, skipping cryptographic check",
				},
				{
					Type:     "finding",
					Severity: scan.SevInfo,
					Check:    "attestation",
					RuleID:   "att-gh-workflow-configured",
					Message:  "Build attestation workflow configured (actions/attest-build-provenance)",
				},
				{
					Type:     "finding",
					Severity: scan.SevHigh,
					Check:    "secrets",
					RuleID:   "sec-aws-key",
					Message:  "AWS key found",
				},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := attestationPresent(tt.findings)
			if got != tt.want {
				t.Errorf("attestationPresent() = %v, want %v", got, tt.want)
			}
		})
	}
}

// attested must never be read as "signature verified": the basis field states
// what it was derived from. Source scans can only ever say workflow_configured.
func TestAttestedBasis(t *testing.T) {
	if got := attestedBasis(true); got != "workflow_configured" {
		t.Errorf("attestedBasis(true) = %q, want workflow_configured", got)
	}
	if got := attestedBasis(false); got != "none" {
		t.Errorf("attestedBasis(false) = %q, want none", got)
	}
}

func TestResolveCacheDir(t *testing.T) {
	custom := t.TempDir()
	t.Setenv("HONEYBADGER_CACHE_DIR", custom)
	if got := resolveCacheDir(false); got != custom {
		t.Errorf("resolveCacheDir(false) = %q, want %q", got, custom)
	}
	if got := resolveCacheDir(true); got != "" {
		t.Errorf("resolveCacheDir(true) = %q, want empty (disabled)", got)
	}
	t.Setenv("HONEYBADGER_CACHE_DIR", "")
	if got := resolveCacheDir(false); got != "" {
		t.Errorf("set-but-empty HONEYBADGER_CACHE_DIR must disable the cache, got %q", got)
	}
}
