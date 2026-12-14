package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/famclaw/honeybadger/internal/rules"
	"github.com/famclaw/honeybadger/internal/store"
)

// ruleYAML builds a minimal valid pattern rule with the given ID and regex.
func ruleYAML(id, regex string) string {
	return "id: " + id + "\n" +
		"kind: pattern\n" +
		"scanner: secrets\n" +
		"category: credential\n" +
		"severity: HIGH\n" +
		"message: probe rule\n" +
		"patterns:\n" +
		"  - regex: '" + regex + "'\n" +
		"    description: probe\n"
}

func loadRulesFromDir(t *testing.T, yamlBody string) *rules.RuleSet {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe.yaml"), []byte(yamlBody), 0o644); err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Load(dir)
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}
	return rs
}

// Regression (finding #14): the provenance rules digest must change when a
// detection regex changes. The old identity ("id|severity|pattern count")
// was blind to pattern content, so two rule sets that detect materially
// different things claimed the same digest.
func TestRulesDigest_CoversPatternContent(t *testing.T) {
	base := loadRulesFromDir(t, ruleYAML("probe-rule-digest", `AKIA[0-9A-Z]{16}`))
	changed := loadRulesFromDir(t, ruleYAML("probe-rule-digest", `AKIA[0-9A-Z]{8}`))
	same := loadRulesFromDir(t, ruleYAML("probe-rule-digest", `AKIA[0-9A-Z]{16}`))

	baseDigest := store.RulesDigest(ruleIdentities(base))
	changedDigest := store.RulesDigest(ruleIdentities(changed))
	sameDigest := store.RulesDigest(ruleIdentities(same))

	if baseDigest == changedDigest {
		t.Error("digest unchanged after a detection regex changed; identities do not cover pattern content")
	}
	if baseDigest != sameDigest {
		t.Error("digest unstable for identical rule sets")
	}
}

// The digest must also react to changes in other detection-affecting fields
// (severity, message), not just the regex.
func TestRulesDigest_CoversOtherRuleFields(t *testing.T) {
	base := loadRulesFromDir(t, ruleYAML("probe-rule-fields", `secret-pattern`))

	severityChanged := loadRulesFromDir(t,
		"id: probe-rule-fields\nkind: pattern\nscanner: secrets\ncategory: credential\nseverity: CRITICAL\nmessage: probe rule\npatterns:\n  - regex: 'secret-pattern'\n")
	messageChanged := loadRulesFromDir(t,
		"id: probe-rule-fields\nkind: pattern\nscanner: secrets\ncategory: credential\nseverity: HIGH\nmessage: a different message entirely\npatterns:\n  - regex: 'secret-pattern'\n")

	baseDigest := store.RulesDigest(ruleIdentities(base))
	if baseDigest == store.RulesDigest(ruleIdentities(severityChanged)) {
		t.Error("digest unchanged after severity change")
	}
	if baseDigest == store.RulesDigest(ruleIdentities(messageChanged)) {
		t.Error("digest unchanged after message change")
	}
}

// fullRuleYAMLBody is a valid pattern rule whose every YAML-settable field
// carries a distinct sentinel value, so TestRulesDigest_CoversEveryRuleField
// can mutate exactly one field at a time.
const fullRuleYAMLBody = `id: sentinel-id
kind: pattern
scanner: secrets
category: sentinel-category
severity: HIGH
signal: sentinel-signal
message: sentinel message
more_info_url: https://example.invalid/sentinel-info
references:
  - https://example.invalid/sentinel-ref
packages:
  - sentinel-package
patterns:
  - regex: 'sentinel-regex'
    description: sentinel description
`

// TestRulesDigest_CoversEveryRuleField pins the requirement that rule
// identity covers the full rule struct: mutating any single YAML-settable
// field must change the digest. A future regression to a partial
// allow-list projection (which could silently drop a newly added field)
// fails here.
func TestRulesDigest_CoversEveryRuleField(t *testing.T) {
	base := loadRulesFromDir(t, fullRuleYAMLBody)
	baseDigest := store.RulesDigest(ruleIdentities(base))

	mutations := []struct{ from, to string }{
		{"sentinel-id", "changed-id"},
		{"kind: pattern", "kind: dictionary"},
		{"scanner: secrets", "scanner: supplychain"},
		{"sentinel-category", "changed-category"},
		{"severity: HIGH", "severity: CRITICAL"},
		{"sentinel-signal", "changed-signal"},
		{"sentinel message", "changed message"},
		{"sentinel-info", "changed-info"},
		{"sentinel-ref", "changed-ref"},
		{"sentinel-package", "changed-package"},
		{"sentinel-regex", "changed-regex"},
		{"sentinel description", "changed description"},
	}
	for _, m := range mutations {
		body := strings.Replace(fullRuleYAMLBody, m.from, m.to, 1)
		if body == fullRuleYAMLBody {
			t.Fatalf("mutation %q -> %q did not apply to the rule body", m.from, m.to)
		}
		rs := loadRulesFromDir(t, body)
		if d := store.RulesDigest(ruleIdentities(rs)); d == baseDigest {
			t.Errorf("digest unchanged after changing %q to %q; identity does not cover this field", m.from, m.to)
		}
	}
}
