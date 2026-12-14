package scan

import (
	"sort"
	"strings"
)

// redactionMarker replaces a detected secret span in emitted text.
const redactionMarker = "[REDACTED]"

// RedactSpan replaces every occurrence of span in text with the redaction
// marker. An empty span is a no-op.
func RedactSpan(text, span string) string {
	if span == "" {
		return text
	}
	return strings.ReplaceAll(text, span, redactionMarker)
}

// ReplaceSpans replaces each distinct non-empty span in text with the
// redaction marker in a single pass. Longer spans are ordered first so a
// short span nested inside a longer credential never leaves residue.
func ReplaceSpans(text string, spans []string) string {
	seen := make(map[string]bool, len(spans))
	old := make([]string, 0, len(spans))
	for _, s := range spans {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		old = append(old, s)
	}
	if len(old) == 0 {
		return text
	}
	// Longest first: strings.Replacer takes the first match at a position,
	// so a short span nested inside a longer credential must come later
	// to avoid leaving residue.
	sort.SliceStable(old, func(i, j int) bool { return len(old[i]) > len(old[j]) })
	pairs := make([]string, 0, 2*len(old))
	for _, s := range old {
		pairs = append(pairs, s, redactionMarker)
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// CollectSecretSpans returns the deduplicated set of exact credential values
// detected across findings, for redaction at output boundaries such as LLM
// prompt inputs and model-derived audit text.
func CollectSecretSpans(findings []Finding) []string {
	seen := make(map[string]bool)
	var spans []string
	for _, f := range findings {
		if f.SecretValue == "" || seen[f.SecretValue] {
			continue
		}
		seen[f.SecretValue] = true
		spans = append(spans, f.SecretValue)
	}
	return spans
}

// SanitizeSecrets removes known detected secret spans from text and masks
// any remaining long alphanumeric runs, so model-derived prose that echoes a
// credential cannot persist in emitted output or the audit trail.
func SanitizeSecrets(text string, spans []string) string {
	return maskLongRuns(ReplaceSpans(text, spans))
}
