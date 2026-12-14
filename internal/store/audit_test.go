package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestWriteAudit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	// Write first entry
	result1 := map[string]any{
		"type":    "result",
		"verdict": "PASS",
	}
	if err := WriteAudit(path, result1); err != nil {
		t.Fatalf("WriteAudit #1: %v", err)
	}

	// Write second entry
	result2 := map[string]any{
		"type":    "result",
		"verdict": "FAIL",
	}
	if err := WriteAudit(path, result2); err != nil {
		t.Fatalf("WriteAudit #2: %v", err)
	}

	// Read and verify
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	lines := splitNonEmpty(string(data))
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d: %q", len(lines), string(data))
	}

	var m1, m2 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &m1); err != nil {
		t.Fatalf("unmarshal line 1: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &m2); err != nil {
		t.Fatalf("unmarshal line 2: %v", err)
	}

	if m1["verdict"] != "PASS" {
		t.Errorf("line 1 verdict = %v, want PASS", m1["verdict"])
	}
	if m2["verdict"] != "FAIL" {
		t.Errorf("line 2 verdict = %v, want FAIL", m2["verdict"])
	}
}

func TestWriteAuditCreatesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subdir", "audit.jsonl")

	// Should fail because subdir doesn't exist
	err := WriteAudit(path, map[string]any{"test": true})
	if err == nil {
		t.Error("expected error when directory doesn't exist")
	}
}

// TestNewAuditRecordCarriesProvenance asserts the audit record carries a
// populated provenance block with real values: source digest, rules digest,
// policy trust decision, suppression decisions, and per-check status.
func TestNewAuditRecordCarriesProvenance(t *testing.T) {
	// Real source digest: SHA256 over path+content, the same construction
	// engine.ComputeRepoHash uses for --installed-sha.
	sum := sha256.Sum256([]byte("SKILL.mdhello-world"))
	sourceDigest := hex.EncodeToString(sum[:])

	identities := []string{"sc-curl-bash|CRITICAL|1", "SECRET_IN_CODE|HIGH|3"}
	rulesDigest := RulesDigest(identities)

	checks := map[string]string{
		"secrets": "ok",
		"cve":     "error: osv.dev unreachable",
	}

	record := NewAuditRecord(
		"FAIL",
		"Finding at HIGH severity meets or exceeds HIGH threshold",
		"secret-like value in config",
		map[string]int{"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
		2, "HIGH",
		false, "gpt-4o", true,
		"family", "family", "online", "docker",
		"2026-10-12T10:00:00Z", 1234,
		sourceDigest, rulesDigest, "/home/op/.honeybadger/rules", "operator-ignore-digest",
		"target-ignore-digest",
		"tool-manifest-digest", "tool-baseline-digest", "tool-hash-digest", "llm-identity-digest",
		true,
		1,
		[]string{"target"}, nil,
		[]string{"SECRET_IN_CODE"},
		checks,
	)

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := WriteAudit(path, record); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var got AuditRecord
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal audit record: %v", err)
	}

	if got.Type != "result" {
		t.Errorf("type = %q, want result", got.Type)
	}
	if got.Verdict != "FAIL" || got.KeyFinding != "secret-like value in config" {
		t.Errorf("verdict/key_finding = %q/%q, not the values passed in", got.Verdict, got.KeyFinding)
	}
	if got.CVEMaxSeverity != "HIGH" {
		t.Errorf("cve_max_severity = %q, want HIGH", got.CVEMaxSeverity)
	}
	p := got.Provenance
	if p.SourceDigest != sourceDigest {
		t.Errorf("source_digest = %q, want %q", p.SourceDigest, sourceDigest)
	}
	if p.RulesDigest != rulesDigest {
		t.Errorf("rules_digest = %q, want %q", p.RulesDigest, rulesDigest)
	}
	if p.RulesDir != "/home/op/.honeybadger/rules" {
		t.Errorf("rules_dir = %q, want the user rules dir", p.RulesDir)
	}
	if p.OperatorIgnoreDigest != "operator-ignore-digest" {
		t.Errorf("operator_ignore_digest = %q, want the supplied digest", p.OperatorIgnoreDigest)
	}
	if p.TargetIgnoreDigest != "target-ignore-digest" {
		t.Errorf("target_ignore_digest = %q, want the supplied digest", p.TargetIgnoreDigest)
	}
	if p.ToolManifestDigest != "tool-manifest-digest" {
		t.Errorf("tool_manifest_digest = %q, want the supplied digest", p.ToolManifestDigest)
	}
	if p.ToolBaselineDigest != "tool-baseline-digest" {
		t.Errorf("tool_baseline_digest = %q, want the supplied digest", p.ToolBaselineDigest)
	}
	if p.ToolHashDigest != "tool-hash-digest" {
		t.Errorf("tool_hash_digest = %q, want the supplied digest", p.ToolHashDigest)
	}
	if p.LLMIdentityDigest != "llm-identity-digest" {
		t.Errorf("llm_identity_digest = %q, want the supplied digest", p.LLMIdentityDigest)
	}
	if !p.PolicyTrusted {
		t.Error("policy_trusted = false, want true")
	}
	if p.Suppress.SuppressedCount != 1 {
		t.Errorf("suppress.suppressed_count = %d, want 1", p.Suppress.SuppressedCount)
	}
	if !reflect.DeepEqual(p.Suppress.Applied, []string{"target"}) {
		t.Errorf("suppress.applied = %v, want [target]", p.Suppress.Applied)
	}
	if len(p.Suppress.Ignored) != 0 {
		t.Errorf("suppress.ignored = %v, want empty", p.Suppress.Ignored)
	}
	if !reflect.DeepEqual(p.Suppress.SuppressedRules, []string{"SECRET_IN_CODE"}) {
		t.Errorf("suppress.suppressed_rules = %v, want [SECRET_IN_CODE]", p.Suppress.SuppressedRules)
	}
	if p.Checks["secrets"] != "ok" {
		t.Errorf("checks[secrets] = %q, want ok", p.Checks["secrets"])
	}
	if p.Checks["cve"] != "error: osv.dev unreachable" {
		t.Errorf("checks[cve] = %q, want the failure to be recorded", p.Checks["cve"])
	}
}

// TestNewAuditRecordNormalizesEmptyCVESeverity asserts the record never leaves
// cve_max_severity ambiguous: no CVEs decodes as "none", not "".
func TestNewAuditRecordNormalizesEmptyCVESeverity(t *testing.T) {
	record := NewAuditRecord("PASS", "r", "", map[string]int{}, 0, "", false, "", false,
		"family", "family", "online", "", "2026-10-12T10:00:00Z", 1,
		"deadbeef", "cafebabe", "", "", "", "", "", "", "", false, 0, nil, nil, nil, nil)
	if record.CVEMaxSeverity != "none" {
		t.Errorf("cve_max_severity = %q, want none", record.CVEMaxSeverity)
	}
	if record.Provenance.SourceDigest != "deadbeef" || record.Provenance.RulesDigest != "cafebabe" {
		t.Error("digest fields must round-trip through the record")
	}
}

// TestAuditRecordBackwardCompatible asserts a pre-provenance record (the old
// on-disk shape, a serialized result event) still decodes, and that a new
// record keeps every old JSON field name plus the additive provenance block.
func TestAuditRecordBackwardCompatible(t *testing.T) {
	old := `{"type":"result","verdict":"PASS","reasoning":"No findings at or above threshold","key_finding":"","finding_counts":{"critical":0,"high":0,"medium":0,"low":0,"info":0},"cve_count":0,"cve_max_severity":"","attested":false,"llm_model":"","llm_used":false,"paranoia":"family","effective_paranoia":"family","tier":"online","sandbox":"","scanned_at":"2026-01-01T00:00:00Z","duration_ms":42}`
	var got AuditRecord
	if err := json.Unmarshal([]byte(old), &got); err != nil {
		t.Fatalf("pre-provenance record must still decode: %v", err)
	}
	if got.Verdict != "PASS" || got.Provenance.SourceDigest != "" {
		t.Error("old record must decode to its old fields with zero provenance")
	}

	record := NewAuditRecord("WARN", "r", "", map[string]int{"low": 1}, 0, "", false, "", false,
		"family", "family", "online", "", "2026-01-01T00:00:00Z", 42,
		"deadbeef", "cafebabe", "", "", "", "", "", "", "", false, 0, nil, nil, nil, nil)
	b, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal new record: %v", err)
	}
	for _, field := range []string{
		`"type":"result"`, `"verdict"`, `"reasoning"`, `"key_finding"`,
		`"finding_counts"`, `"cve_count"`, `"cve_max_severity"`, `"attested"`,
		`"llm_model"`, `"llm_used"`, `"paranoia"`, `"effective_paranoia"`,
		`"tier"`, `"sandbox"`, `"scanned_at"`, `"duration_ms"`,
	} {
		if !strings.Contains(string(b), field) {
			t.Errorf("new record lost old field %q — on-disk shape is no longer a superset", field)
		}
	}
	if !strings.Contains(string(b), `"provenance"`) {
		t.Error("new record must carry the additive provenance block")
	}
}

// TestRulesDigest asserts the rules digest is a pure, order-insensitive
// function of the rule identities in effect.
func TestRulesDigest(t *testing.T) {
	a := RulesDigest([]string{"b|HIGH|2", "a|CRITICAL|1"})
	b := RulesDigest([]string{"a|CRITICAL|1", "b|HIGH|2"})
	if a != b {
		t.Error("digest must not depend on input order")
	}
	if len(a) != 64 {
		t.Errorf("digest must be sha256 hex (64 chars), got %d", len(a))
	}
	if a == RulesDigest([]string{"a|CRITICAL|2", "b|HIGH|2"}) {
		t.Error("digest must change when a rule identity changes")
	}
}

func splitNonEmpty(s string) []string {
	var result []string
	for _, line := range splitLines(s) {
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

// --- FindTrustedPass / NewReuseReceipt (--installed-sha trust, finding #1) ---

// passRecordOpts writes a PASS record with full control over the trust
// fingerprint fields (tier, operator ignore digest) and check statuses.
// Tool manifest/baseline digests are empty; passRecordToolDigests covers
// the pinned-digest cases.
func passRecordOpts(t *testing.T, path, sourceDigest, rulesDigest, paranoia string, policyTrusted bool, tier, operatorIgnoreDigest string, checks map[string]string) *AuditRecord {
	t.Helper()
	rec := NewAuditRecord(
		"PASS", "clean", "", map[string]int{},
		0, "", false, "", false,
		paranoia, paranoia, tier, "none",
		"2026-01-01T00:00:00Z", 42,
		sourceDigest, rulesDigest, "", operatorIgnoreDigest, "", "", "", "", "", policyTrusted,
		0, nil, nil, nil,
		checks,
	)
	if err := WriteAudit(path, rec); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	return rec
}

func passRecordWith(t *testing.T, path, sourceDigest, rulesDigest, paranoia string, policyTrusted bool, checks map[string]string) *AuditRecord {
	return passRecordOpts(t, path, sourceDigest, rulesDigest, paranoia, policyTrusted, "offline", "", checks)
}

// passRecordToolDigests writes a PASS record with the tool manifest/baseline
// digests pinned, for the trust-fingerprint pinning cases.
func passRecordToolDigests(t *testing.T, path, sourceDigest, rulesDigest, paranoia, toolManifestDigest, toolBaselineDigest string, checks map[string]string) *AuditRecord {
	t.Helper()
	rec := NewAuditRecord(
		"PASS", "clean", "", map[string]int{},
		0, "", false, "", false,
		paranoia, paranoia, "offline", "none",
		"2026-01-01T00:00:00Z", 42,
		sourceDigest, rulesDigest, "", "", "",
		toolManifestDigest, toolBaselineDigest, "", "",
		false,
		0, nil, nil, nil,
		checks,
	)
	if err := WriteAudit(path, rec); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	return rec
}

// passRecordValueDigests writes a PASS record with the tool-hash and LLM
// identity digests pinned, for the trust-fingerprint pinning cases.
func passRecordValueDigests(t *testing.T, path, sourceDigest, rulesDigest, paranoia, toolHashDigest, llmIdentityDigest string, checks map[string]string) *AuditRecord {
	t.Helper()
	rec := NewAuditRecord(
		"PASS", "clean", "", map[string]int{},
		0, "", false, "", false,
		paranoia, paranoia, "offline", "none",
		"2026-01-01T00:00:00Z", 42,
		sourceDigest, rulesDigest, "", "", "",
		"", "",
		toolHashDigest, llmIdentityDigest,
		false,
		0, nil, nil, nil,
		checks,
	)
	if err := WriteAudit(path, rec); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	return rec
}

// passRecordTargetIgnore writes a PASS record with the target ignore digest
// pinned and the target policy trusted — the only case in which a target
// digest is non-empty — for the trust-fingerprint pinning cases.
func passRecordTargetIgnore(t *testing.T, path, sourceDigest, rulesDigest, paranoia, targetIgnoreDigest string, checks map[string]string) *AuditRecord {
	t.Helper()
	rec := NewAuditRecord(
		"PASS", "clean", "", map[string]int{},
		0, "", false, "", false,
		paranoia, paranoia, "offline", "none",
		"2026-01-01T00:00:00Z", 42,
		sourceDigest, rulesDigest, "", "", targetIgnoreDigest, "", "", "", "",
		true,
		0, nil, nil, nil,
		checks,
	)
	if err := WriteAudit(path, rec); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	return rec
}

func TestFindTrustedPass(t *testing.T) {
	const (
		srcDigest = "src-digest"
		rulesDig  = "rules-digest"
		paranoia  = "family"
	)

	tests := []struct {
		name    string
		seed    func(t *testing.T, path string)
		query   TrustQuery
		wantHit bool
	}{
		{
			name:    "missing file yields no trust, no error",
			seed:    func(t *testing.T, path string) {},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: false,
		},
		{
			name: "matching complete PASS record anchors trust",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: true,
		},
		{
			name: "FAIL record never anchors trust",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, nil)
				failed := NewAuditRecord(
					"FAIL", "secret found", "", nil,
					0, "", false, "", false,
					paranoia, paranoia, "offline", "none",
					"2026-01-01T00:00:00Z", 42,
					srcDigest, rulesDig, "", "", "", "", "", "", "", false,
					0, nil, nil, nil,
					map[string]string{"secrets": "ok"},
				)
				if err := WriteAudit(path, failed); err != nil {
					t.Fatalf("WriteAudit: %v", err)
				}
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: true, // the earlier PASS record still anchors trust
		},
		{
			name: "different source digest does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, "other-digest", rulesDig, paranoia, false, nil)
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: false,
		},
		{
			name: "different rules digest does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, "other-rules", paranoia, false, nil)
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: false,
		},
		{
			name: "different paranoia does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, "strict", false, nil)
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: false,
		},
		{
			name: "different trust decision does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, true, nil)
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: false,
		},
		{
			name: "PASS record with a failed check does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"cve": "error: osv unreachable"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: false,
		},
		{
			name: "offline record cannot anchor an online invocation",
			seed: func(t *testing.T, path string) {
				passRecordOpts(t, path, srcDigest, rulesDig, paranoia, false, "offline", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, Tier: "online"},
			wantHit: false,
		},
		{
			name: "online record can anchor an offline invocation",
			seed: func(t *testing.T, path string) {
				passRecordOpts(t, path, srcDigest, rulesDig, paranoia, false, "online", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, Tier: "offline"},
			wantHit: true,
		},
		{
			name: "online record anchors an online invocation",
			seed: func(t *testing.T, path string) {
				passRecordOpts(t, path, srcDigest, rulesDig, paranoia, false, "online", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, Tier: "online"},
			wantHit: true,
		},
		{
			name: "operator ignore digest mismatch does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordOpts(t, path, srcDigest, rulesDig, paranoia, false, "offline", "digest-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, OperatorIgnoreDigest: "digest-b"},
			wantHit: false,
		},
		{
			name: "matching operator ignore digest anchors trust",
			seed: func(t *testing.T, path string) {
				passRecordOpts(t, path, srcDigest, rulesDig, paranoia, false, "offline", "digest-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, OperatorIgnoreDigest: "digest-a"},
			wantHit: true,
		},
		{
			name: "record without operator digest cannot anchor a digest-pinned query",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, OperatorIgnoreDigest: "digest-a"},
			wantHit: false,
		},
		{
			name: "target ignore digest mismatch does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordTargetIgnore(t, path, srcDigest, rulesDig, paranoia, "target-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, PolicyTrusted: true, TargetIgnoreDigest: "target-b"},
			wantHit: false,
		},
		{
			name: "matching target ignore digest anchors trust",
			seed: func(t *testing.T, path string) {
				passRecordTargetIgnore(t, path, srcDigest, rulesDig, paranoia, "target-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, PolicyTrusted: true, TargetIgnoreDigest: "target-a"},
			wantHit: true,
		},
		{
			name: "trusted record without target digest cannot anchor a digest-pinned query",
			seed: func(t *testing.T, path string) {
				passRecordOpts(t, path, srcDigest, rulesDig, paranoia, true, "offline", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, PolicyTrusted: true, TargetIgnoreDigest: "target-a"},
			wantHit: false,
		},
		{
			name: "trusted record with target digest cannot anchor a query without one",
			seed: func(t *testing.T, path string) {
				passRecordTargetIgnore(t, path, srcDigest, rulesDig, paranoia, "target-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, PolicyTrusted: true},
			wantHit: false,
		},
		{
			name: "tool baseline digest mismatch does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordToolDigests(t, path, srcDigest, rulesDig, paranoia, "", "baseline-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ToolBaselineDigest: "baseline-b"},
			wantHit: false,
		},
		{
			name: "matching tool baseline digest anchors trust",
			seed: func(t *testing.T, path string) {
				passRecordToolDigests(t, path, srcDigest, rulesDig, paranoia, "", "baseline-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ToolBaselineDigest: "baseline-a"},
			wantHit: true,
		},
		{
			name: "record without tool baseline digest cannot anchor a digest-pinned query",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ToolBaselineDigest: "baseline-a"},
			wantHit: false,
		},
		{
			name: "record with tool baseline digest cannot anchor a query without one",
			seed: func(t *testing.T, path string) {
				passRecordToolDigests(t, path, srcDigest, rulesDig, paranoia, "", "baseline-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: false,
		},
		{
			name: "tool manifest digest mismatch does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordToolDigests(t, path, srcDigest, rulesDig, paranoia, "manifest-a", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ToolManifestDigest: "manifest-b"},
			wantHit: false,
		},
		{
			name: "tool hash digest mismatch does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordValueDigests(t, path, srcDigest, rulesDig, paranoia, "hash-a", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ToolHashDigest: "hash-b"},
			wantHit: false,
		},
		{
			name: "matching tool hash digest anchors trust",
			seed: func(t *testing.T, path string) {
				passRecordValueDigests(t, path, srcDigest, rulesDig, paranoia, "hash-a", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ToolHashDigest: "hash-a"},
			wantHit: true,
		},
		{
			name: "record without tool hash digest cannot anchor a digest-pinned query",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ToolHashDigest: "hash-a"},
			wantHit: false,
		},
		{
			name: "record with tool hash digest cannot anchor a query without one",
			seed: func(t *testing.T, path string) {
				passRecordValueDigests(t, path, srcDigest, rulesDig, paranoia, "hash-a", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: false,
		},
		{
			name: "llm identity mismatch does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordValueDigests(t, path, srcDigest, rulesDig, paranoia, "", "llm-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, LLMIdentityDigest: "llm-b"},
			wantHit: false,
		},
		{
			name: "matching llm identity anchors trust",
			seed: func(t *testing.T, path string) {
				passRecordValueDigests(t, path, srcDigest, rulesDig, paranoia, "", "llm-a", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, LLMIdentityDigest: "llm-a"},
			wantHit: true,
		},
		{
			name: "record without llm identity cannot anchor an llm-pinned query",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, LLMIdentityDigest: "llm-a"},
			wantHit: false,
		},
		{
			name: "matching tool manifest digest anchors trust",
			seed: func(t *testing.T, path string) {
				passRecordToolDigests(t, path, srcDigest, rulesDig, paranoia, "manifest-a", "", map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ToolManifestDigest: "manifest-a"},
			wantHit: true,
		},
		{
			name: "record missing an expected check does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"secrets": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ExpectedChecks: []string{"secrets", "cve"}},
			wantHit: false,
		},
		{
			name: "record covering all expected checks anchors",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"secrets": "ok", "cve": "ok"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ExpectedChecks: []string{"secrets"}},
			wantHit: true,
		},
		{
			name: "failed expected check does not anchor",
			seed: func(t *testing.T, path string) {
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, map[string]string{"cve": "error: osv.dev unreachable"})
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia, ExpectedChecks: []string{"cve"}},
			wantHit: false,
		},
		{
			name: "malformed lines are skipped without inventing trust",
			seed: func(t *testing.T, path string) {
				if err := writeFileLines(path, "{not json,,,", `{"type":"result"`); err != nil {
					t.Fatal(err)
				}
				passRecordWith(t, path, srcDigest, rulesDig, paranoia, false, nil)
			},
			query:   TrustQuery{SourceDigest: srcDigest, RulesDigest: rulesDig, EffectiveParanoia: paranoia},
			wantHit: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			tt.seed(t, path)
			rec, err := FindTrustedPass(path, tt.query)
			if err != nil {
				t.Fatalf("FindTrustedPass: %v", err)
			}
			if tt.wantHit && rec == nil {
				t.Fatal("FindTrustedPass = nil, want a trusted PASS record")
			}
			if !tt.wantHit && rec != nil {
				t.Fatalf("FindTrustedPass anchored trust on %+v, want none", rec)
			}
		})
	}
}

func TestFindTrustedPass_UnreadableFileErrors(t *testing.T) {
	// A path whose parent is a regular file cannot be opened (ENOTDIR).
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec, err := FindTrustedPass(filepath.Join(blocker, "audit.jsonl"), TrustQuery{})
	if err == nil {
		t.Fatal("FindTrustedPass on unreadable path returned no error")
	}
	if rec != nil {
		t.Errorf("FindTrustedPass returned a record despite error: %+v", rec)
	}
}

func TestFindTrustedPass_SkipsOverlongLines(t *testing.T) {
	// WriteAudit has no size limit, so a record with a huge suppressed-rules
	// list can exceed the per-line cap. An over-long line must be skipped,
	// not abort the lookup: a valid PASS record later in the file must still
	// anchor trust, and an all-overlong file must yield (nil, nil).
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	overlong := strings.Repeat("x", maxAuditLineBytes+1024)
	if err := writeFileLines(path, overlong); err != nil {
		t.Fatal(err)
	}
	passRecordWith(t, path, "src", "rules", "family", false, map[string]string{"secrets": "ok"})
	rec, err := FindTrustedPass(path, TrustQuery{SourceDigest: "src", RulesDigest: "rules", EffectiveParanoia: "family"})
	if err != nil {
		t.Fatalf("FindTrustedPass aborted on over-long line: %v", err)
	}
	if rec == nil {
		t.Fatal("FindTrustedPass did not find the valid record after an over-long line")
	}

	overlongOnly := filepath.Join(dir, "overlong-only.jsonl")
	if err := writeFileLines(overlongOnly, overlong, strings.Repeat("y", maxAuditLineBytes+2048)); err != nil {
		t.Fatal(err)
	}
	rec, err = FindTrustedPass(overlongOnly, TrustQuery{SourceDigest: "src", RulesDigest: "rules", EffectiveParanoia: "family"})
	if err != nil {
		t.Fatalf("FindTrustedPass aborted on over-long-only file: %v", err)
	}
	if rec != nil {
		t.Errorf("FindTrustedPass returned %+v from an all-overlong file, want nil", rec)
	}
}

// TestWriteAuditIndexesPassRecords pins the offset sidecar index contract:
// every PASS AuditRecord written through WriteAudit gets one index entry
// whose offset locates that record's line in the audit file, while FAIL
// records and non-record payloads get none. The fast path must return the
// record at the indexed offset.
func TestWriteAuditIndexesPassRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	passRecordWith(t, path, "src-digest-1", "rules-digest", "family", false, map[string]string{"secrets": "ok"})
	passRecordWith(t, path, "src-digest-2", "rules-digest", "family", false, map[string]string{"secrets": "ok"})
	failed := NewAuditRecord(
		"FAIL", "secret found", "", nil,
		0, "", false, "", false,
		"family", "family", "offline", "none",
		"2026-01-01T00:00:00Z", 42,
		"src-digest-1", "rules-digest", "", "", "", "", "", "", "", false,
		0, nil, nil, nil,
		map[string]string{"secrets": "ok"},
	)
	if err := WriteAudit(path, failed); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	if err := WriteAudit(path, map[string]any{"type": "result"}); err != nil {
		t.Fatalf("WriteAudit map: %v", err)
	}

	idxData, err := os.ReadFile(auditIndexPath(path))
	if err != nil {
		t.Fatalf("reading sidecar index: %v", err)
	}
	entries := splitNonEmpty(string(idxData))
	if len(entries) != 2 {
		t.Fatalf("index has %d entries, want 2 (only PASS AuditRecords are indexed): %q", len(entries), string(idxData))
	}
	var e1, e2 auditIndexEntry
	if err := json.Unmarshal([]byte(entries[0]), &e1); err != nil {
		t.Fatalf("unmarshaling index entry 1: %v", err)
	}
	if err := json.Unmarshal([]byte(entries[1]), &e2); err != nil {
		t.Fatalf("unmarshaling index entry 2: %v", err)
	}
	if e1.Offset != 0 || e1.SourceDigest != "src-digest-1" {
		t.Errorf("index entry 1 = %+v, want {Offset:0, SourceDigest:src-digest-1}", e1)
	}

	// The second entry's offset must be the byte length of the first line
	// including its newline — the position of the second record's line.
	auditData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := splitLines(string(auditData))
	if len(lines) < 2 {
		t.Fatalf("audit file has %d lines, want at least 2", len(lines))
	}
	secondOffset := int64(len(lines[0]) + 1)
	if e2.Offset != secondOffset || e2.SourceDigest != "src-digest-2" {
		t.Errorf("index entry 2 = %+v, want {Offset:%d, SourceDigest:src-digest-2}", e2, secondOffset)
	}

	// The fast path must locate the second record at its indexed offset.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rec, ok := findTrustedPassIndexed(f, path, TrustQuery{SourceDigest: "src-digest-2", RulesDigest: "rules-digest", EffectiveParanoia: "family"})
	if !ok || rec == nil {
		t.Fatalf("findTrustedPassIndexed = (%+v, %v), want the second PASS record", rec, ok)
	}
	if rec.Provenance.SourceDigest != "src-digest-2" {
		t.Errorf("fast path returned record for %q, want src-digest-2", rec.Provenance.SourceDigest)
	}
}

// TestFindTrustedPass_IndexIsAdvisory pins the safety contract of the offset
// sidecar index: it may only ever accelerate FindTrustedPass. A missing,
// corrupt, or stale index falls back to the full forward scan, and a forged
// entry naming a line that fails the trust predicate never anchors trust.
func TestFindTrustedPass_IndexIsAdvisory(t *testing.T) {
	q := TrustQuery{SourceDigest: "src-digest", RulesDigest: "rules-digest", EffectiveParanoia: "family"}

	seeded := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		passRecordWith(t, path, "src-digest", "rules-digest", "family", false, map[string]string{"secrets": "ok"})
		return path
	}
	wantHit := func(t *testing.T, path string) {
		t.Helper()
		rec, err := FindTrustedPass(path, q)
		if err != nil {
			t.Fatalf("FindTrustedPass: %v", err)
		}
		if rec == nil {
			t.Fatal("FindTrustedPass = nil, want the trusted PASS record")
		}
	}

	t.Run("valid index anchors trust", func(t *testing.T) {
		wantHit(t, seeded(t))
	})
	t.Run("missing index falls back to the full scan", func(t *testing.T) {
		path := seeded(t)
		if err := os.Remove(auditIndexPath(path)); err != nil {
			t.Fatal(err)
		}
		wantHit(t, path)
	})
	t.Run("corrupt index falls back to the full scan", func(t *testing.T) {
		path := seeded(t)
		if err := os.WriteFile(auditIndexPath(path), []byte("not json\n{{{\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		wantHit(t, path)
	})
	t.Run("stale offsets fall back to the full scan", func(t *testing.T) {
		path := seeded(t)
		stale := `{"offset":999999,"source_digest":"src-digest"}` + "\n" +
			`{"offset":-1,"source_digest":"src-digest"}` + "\n" +
			`{"offset":0,"source_digest":"other-digest"}` + "\n"
		if err := os.WriteFile(auditIndexPath(path), []byte(stale), 0o644); err != nil {
			t.Fatal(err)
		}
		wantHit(t, path)
	})
	t.Run("forged entry naming a FAIL record never anchors trust", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		failed := NewAuditRecord(
			"FAIL", "secret found", "", nil,
			0, "", false, "", false,
			"family", "family", "offline", "none",
			"2026-01-01T00:00:00Z", 42,
			"src-digest", "rules-digest", "", "", "", "", "", "", "", false,
			0, nil, nil, nil,
			map[string]string{"secrets": "ok"},
		)
		if err := WriteAudit(path, failed); err != nil {
			t.Fatalf("WriteAudit: %v", err)
		}
		forged := `{"offset":0,"source_digest":"src-digest"}` + "\n"
		if err := os.WriteFile(auditIndexPath(path), []byte(forged), 0o644); err != nil {
			t.Fatal(err)
		}
		rec, err := FindTrustedPass(path, q)
		if err != nil {
			t.Fatalf("FindTrustedPass: %v", err)
		}
		if rec != nil {
			t.Fatalf("FindTrustedPass anchored trust via forged index entry: %+v", rec)
		}
	})
}

func writeFileLines(path string, lines ...string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			return err
		}
	}
	return nil
}

func TestNewReuseReceipt(t *testing.T) {
	trusted := &AuditRecord{
		ScannedAt:      "2026-01-01T00:00:00Z",
		FindingCounts:  map[string]int{"high": 2},
		CVECount:       3,
		CVEMaxSeverity: "high",
		KeyFinding:     "prior key finding",
		Attested:       true,
		LLMModel:       "llm-x",
		LLMUsed:        true,
	}
	rec := NewReuseReceipt(trusted, "src", "rules", "/rules/dir", "family", "strict", "offline", "sandbox", "op-digest", "target-digest", "manifest-digest", "baseline-digest", "tool-hash-digest", "llm-identity-digest", false, "2026-01-02T00:00:00Z", 17)
	if !rec.AuditReused {
		t.Error("reuse receipt not marked AuditReused")
	}
	if rec.Verdict != "PASS" {
		t.Errorf("reuse receipt verdict = %q, want PASS", rec.Verdict)
	}
	if rec.Provenance.SourceDigest != "src" || rec.Provenance.RulesDigest != "rules" || rec.EffectiveParanoia != "family" {
		t.Errorf("reuse receipt provenance mismatch: %+v", rec.Provenance)
	}
	// The receipt must fill the invocation-descriptive fields a full-scan
	// record would carry, so audit-DB consumers filtering by paranoia,
	// sandbox, rules dir, or duration see comparable rows.
	if rec.Paranoia != "strict" {
		t.Errorf("reuse receipt paranoia = %q, want strict", rec.Paranoia)
	}
	if rec.Provenance.RulesDir != "/rules/dir" {
		t.Errorf("reuse receipt rules_dir = %q, want /rules/dir", rec.Provenance.RulesDir)
	}
	if rec.Sandbox != "sandbox" {
		t.Errorf("reuse receipt sandbox = %q, want sandbox", rec.Sandbox)
	}
	if rec.DurationMS != 17 {
		t.Errorf("reuse receipt duration_ms = %d, want 17", rec.DurationMS)
	}
	// Result-descriptive fields must be zeroed: the reuse run produced no
	// findings of its own, and copying the prior record's results would
	// make consumers aggregating over the audit DB double-count the same
	// content once per reuse.
	if rec.FindingCounts == nil || len(rec.FindingCounts) != 0 {
		t.Errorf("reuse receipt finding_counts = %v, want empty non-nil map", rec.FindingCounts)
	}
	if rec.CVECount != 0 || rec.CVEMaxSeverity != "none" {
		t.Errorf("reuse receipt CVE fields = (%d, %q), want (0, none)", rec.CVECount, rec.CVEMaxSeverity)
	}
	if rec.Attested || rec.LLMUsed {
		t.Errorf("reuse receipt copied attestation/LLM usage from prior record: %+v", rec)
	}
	// The prior record's key finding and LLM model name are carried over as
	// provenance context, not aggregated results.
	if rec.KeyFinding != "prior key finding" || rec.LLMModel != "llm-x" {
		t.Errorf("reuse receipt did not carry prior key finding/LLM model: %+v", rec)
	}
	// A prior record with nil finding counts must not produce a receipt
	// with nil counts.
	nilCounts := &AuditRecord{ScannedAt: "2026-01-01T00:00:00Z"}
	nilReceipt := NewReuseReceipt(nilCounts, "src", "rules", "", "family", "family", "offline", "none", "", "", "", "", "", "", false, "2026-01-02T00:00:00Z", 0)
	if nilReceipt.FindingCounts == nil {
		t.Error("receipt with nil prior counts has nil finding_counts, want empty map")
	}
	// The receipt must pin the invocation's tier and operator ignore digest,
	// so a later invocation queries the same fingerprint fields.
	if rec.Tier != "offline" {
		t.Errorf("reuse receipt tier = %q, want offline", rec.Tier)
	}
	if rec.Provenance.OperatorIgnoreDigest != "op-digest" {
		t.Errorf("reuse receipt operator_ignore_digest = %q, want op-digest", rec.Provenance.OperatorIgnoreDigest)
	}
	if rec.Provenance.TargetIgnoreDigest != "target-digest" {
		t.Errorf("reuse receipt target_ignore_digest = %q, want target-digest", rec.Provenance.TargetIgnoreDigest)
	}
	// The receipt must also pin the tool manifest/baseline digests, so a
	// later invocation queries the same fingerprint fields.
	if rec.Provenance.ToolManifestDigest != "manifest-digest" {
		t.Errorf("reuse receipt tool_manifest_digest = %q, want manifest-digest", rec.Provenance.ToolManifestDigest)
	}
	if rec.Provenance.ToolBaselineDigest != "baseline-digest" {
		t.Errorf("reuse receipt tool_baseline_digest = %q, want baseline-digest", rec.Provenance.ToolBaselineDigest)
	}
	if rec.Provenance.ToolHashDigest != "tool-hash-digest" {
		t.Errorf("reuse receipt tool_hash_digest = %q, want tool-hash-digest", rec.Provenance.ToolHashDigest)
	}
	if rec.Provenance.LLMIdentityDigest != "llm-identity-digest" {
		t.Errorf("reuse receipt llm_identity_digest = %q, want llm-identity-digest", rec.Provenance.LLMIdentityDigest)
	}
	if !strings.Contains(rec.Reasoning, "2026-01-01T00:00:00Z") {
		t.Errorf("reuse receipt reasoning does not cite prior record: %q", rec.Reasoning)
	}

	// The receipt must round-trip through WriteAudit and still anchor trust
	// for the same policy (a reuse is a complete PASS record too).
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := WriteAudit(path, rec); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	got, err := FindTrustedPass(path, TrustQuery{SourceDigest: "src", RulesDigest: "rules", EffectiveParanoia: "family", OperatorIgnoreDigest: "op-digest", TargetIgnoreDigest: "target-digest", ToolManifestDigest: "manifest-digest", ToolBaselineDigest: "baseline-digest", ToolHashDigest: "tool-hash-digest", LLMIdentityDigest: "llm-identity-digest"})
	if err != nil {
		t.Fatalf("FindTrustedPass: %v", err)
	}
	if got == nil || !got.AuditReused {
		t.Fatalf("receipt not readable as trusted record: %+v", got)
	}
}
