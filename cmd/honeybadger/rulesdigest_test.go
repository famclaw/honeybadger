package main

import (
	"os"
	"path/filepath"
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
