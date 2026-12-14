package store

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// Provenance is the machine-readable provenance block appended to every
// audit record. It lets a downstream approver or auditor answer, from the
// record alone: what exactly was scanned (SourceDigest), which rule set was
// in effect (RulesDigest / RulesDir), how suppression was decided
// (PolicyTrusted / Suppress), and which checks completed versus failed
// (Checks). All fields are additive — an old consumer that reads only the
// verdict fields ignores the block.
type Provenance struct {
	// SourceDigest is the SHA256 of the scanned repository content
	// (engine.ComputeRepoHash), identical to the value --installed-sha
	// compares against.
	SourceDigest string `json:"source_digest"`
	// RulesDigest is the SHA256 of the loaded rule set: one canonical
	// identity line per rule covering every field that affects detection
	// behavior (id, kind, scanner, category, severity, signal, the pattern
	// regexes themselves, packages, message), sorted and hashed. Two rule
	// sets with materially different detection cannot share a digest.
	RulesDigest string `json:"rules_digest"`
	// RulesDir is the user rule directory that was merged over the
	// embedded rules; empty when only embedded rules were in effect.
	RulesDir string `json:"rules_dir,omitempty"`
	// PolicyTrusted records the trust decision for the target-authored
	// .honeybadgerignore (the --trust-target-ignore flag or
	// HONEYBADGER_TRUST_TARGET_IGNORE=1).
	PolicyTrusted bool `json:"policy_trusted"`
	// OperatorIgnoreDigest is the SHA256 of the operator-supplied
	// --ignore-file content in effect when this record was written (empty
	// when no operator ignore file was supplied). Operator suppressions
	// change which findings a PASS attests to, and the file lives outside
	// the scanned repo, so the source digest does not cover it: pinning
	// its digest keeps a PASS recorded under one operator policy from
	// authorizing an invocation under a different one (or under none).
	OperatorIgnoreDigest string `json:"operator_ignore_digest,omitempty"`
	// TargetIgnoreDigest is the SHA256 of the target-authored
	// .honeybadgerignore content in effect when this record was written
	// (empty when no target policy was in effect — no file was found, or
	// the file was not trusted). Target suppressions change which findings
	// a PASS attests to, and a local --path scan can leave the repo-root
	// file outside the walked subtree, so the source digest does not cover
	// it: pinning its digest keeps a PASS recorded under one target policy
	// from authorizing an invocation under a different one.
	TargetIgnoreDigest string `json:"target_ignore_digest,omitempty"`
	// ToolManifestDigest is the SHA256 of the operator-supplied
	// --tool-manifest content in effect when this record was written
	// (empty when none was supplied). The manifest decides which MCP tool
	// definitions the mcptool scanner analyzes, so it changes what a
	// completed check attests to without changing the scanner list:
	// pinning its digest keeps a PASS recorded under one tool manifest
	// from authorizing an invocation under a different one (or under
	// none). Same trust-boundary rationale as OperatorIgnoreDigest — the
	// file lives outside the scanned repo.
	ToolManifestDigest string `json:"tool_manifest_digest,omitempty"`
	// ToolBaselineDigest is the SHA256 of the operator-supplied
	// --tool-baseline content in effect when this record was written
	// (empty when none was supplied). The baseline feeds rug-pull
	// detection; pinning its digest keeps a PASS recorded under one
	// baseline from authorizing an invocation under a different one (or
	// under none).
	ToolBaselineDigest string `json:"tool_baseline_digest,omitempty"`
	// ToolHashDigest is the SHA256 of the operator-supplied
	// --installed-tool-hash value in effect when this record was written
	// (empty when none was supplied). The tool hash feeds rug-pull
	// detection: a PASS recorded under one tool hash (or under none) must
	// not authorize an invocation under a different one, or the shortcut
	// would emit PASS without running the rug-pull comparison the caller
	// expects.
	ToolHashDigest string `json:"tool_hash_digest,omitempty"`
	// LLMIdentityDigest is the SHA256 of the LLM endpoint and model in
	// effect when this record was written (empty when no endpoint was
	// supplied). The LLM verdict can escalate the result, so a PASS
	// produced under one endpoint/model must not authorize an invocation
	// under a different one. The API key is never recorded or digested.
	LLMIdentityDigest string `json:"llm_identity_digest,omitempty"`
	// Suppress captures the suppression decisions applied to findings.
	Suppress SuppressDecision `json:"suppress"`
	// Checks maps scanner name to "ok" or "error: <message>". Every
	// scanner in the scanner list appears; a failed scanner therefore
	// cannot masquerade as a completed check.
	Checks map[string]string `json:"checks"`
}

// SuppressDecision records what .honeybadgerignore did to the findings.
type SuppressDecision struct {
	// SuppressedCount is the number of findings removed by suppression.
	SuppressedCount int `json:"suppressed_count"`
	// Applied lists suppression sources that took effect (e.g. "target",
	// "operator").
	Applied []string `json:"applied,omitempty"`
	// Ignored lists suppression sources that were present but not trusted
	// (e.g. a target .honeybadgerignore without --trust-target-ignore).
	Ignored []string `json:"ignored,omitempty"`
	// SuppressedRules lists the rule IDs (or glob/sha256 patterns) of the
	// suppression rules that actually matched findings, in first-match
	// order.
	SuppressedRules []string `json:"suppressed_rules,omitempty"`
}

// AuditRecord is the on-disk JSONL audit record. The leading fields mirror
// engine.ResultEvent field-for-field (same names, same tags) so the on-disk
// shape is a strict superset of the pre-provenance record: records written
// before the provenance block was added remain decodable and readable by
// existing consumers, and new records keep "type":"result" so consumers that
// key on that field are unaffected. Provenance is the additive block.
type AuditRecord struct {
	Type              string         `json:"type"` // always "result"
	Verdict           string         `json:"verdict"`
	Reasoning         string         `json:"reasoning"`
	KeyFinding        string         `json:"key_finding"`
	FindingCounts     map[string]int `json:"finding_counts"`
	CVECount          int            `json:"cve_count"`
	CVEMaxSeverity    string         `json:"cve_max_severity"`
	Attested          bool           `json:"attested"`
	LLMModel          string         `json:"llm_model"`
	LLMUsed           bool           `json:"llm_used"`
	Paranoia          string         `json:"paranoia"`
	EffectiveParanoia string         `json:"effective_paranoia"`
	Tier              string         `json:"tier"`
	Sandbox           string         `json:"sandbox"`
	ScannedAt         string         `json:"scanned_at"`
	DurationMS        int64          `json:"duration_ms"`
	// AuditReused marks a record written by the --installed-sha shortcut:
	// the scan did not run because a complete PASS record for the same
	// source content and policy already existed in this audit file. The
	// field is additive (omitempty); full-scan records never carry it.
	AuditReused bool `json:"audit_reused,omitempty"`
	// Provenance is the additive provenance block (see Provenance).
	Provenance Provenance `json:"provenance"`
}

// NewAuditRecord builds an AuditRecord from the final-result values (the
// same values that populate engine.ResultEvent) plus the provenance inputs
// gathered during the scan. The returned record is ready for WriteAudit.
func NewAuditRecord(
	verdict, reasoning, keyFinding string,
	findingCounts map[string]int,
	cveCount int, cveMaxSeverity string,
	attested bool, llmModel string, llmUsed bool,
	paranoia, effectiveParanoia, tier, sandbox string,
	scannedAt string, durationMS int64,
	sourceDigest, rulesDigest, rulesDir, operatorIgnoreDigest, targetIgnoreDigest string,
	toolManifestDigest, toolBaselineDigest, toolHashDigest, llmIdentityDigest string,
	policyTrusted bool,
	suppressedCount int,
	applied, ignored []string,
	suppressedRules []string,
	checks map[string]string,
) *AuditRecord {
	if suppressedRules == nil {
		suppressedRules = []string{}
	}
	if checks == nil {
		checks = map[string]string{}
	}
	return &AuditRecord{
		Type:              "result",
		Verdict:           verdict,
		Reasoning:         reasoning,
		KeyFinding:        keyFinding,
		FindingCounts:     findingCounts,
		CVECount:          cveCount,
		CVEMaxSeverity:    cveMaxSev(cveMaxSeverity),
		Attested:          attested,
		LLMModel:          llmModel,
		LLMUsed:           llmUsed,
		Paranoia:          paranoia,
		EffectiveParanoia: effectiveParanoia,
		Tier:              tier,
		Sandbox:           sandbox,
		ScannedAt:         scannedAt,
		DurationMS:        durationMS,
		Provenance: Provenance{
			SourceDigest:         sourceDigest,
			RulesDigest:          rulesDigest,
			RulesDir:             rulesDir,
			PolicyTrusted:        policyTrusted,
			OperatorIgnoreDigest: operatorIgnoreDigest,
			TargetIgnoreDigest:   targetIgnoreDigest,
			ToolManifestDigest:   toolManifestDigest,
			ToolBaselineDigest:   toolBaselineDigest,
			ToolHashDigest:       toolHashDigest,
			LLMIdentityDigest:    llmIdentityDigest,
			Suppress: SuppressDecision{
				SuppressedCount: suppressedCount,
				Applied:         applied,
				Ignored:         ignored,
				SuppressedRules: suppressedRules,
			},
			Checks: checks,
		},
	}
}

// cveMaxSev normalizes the empty-string "no CVEs" case into an explicit
// value so the record never leaves the field ambiguous.
func cveMaxSev(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// RulesDigest computes the provenance rules digest from a rule set: one
// identity line per rule, sorted and SHA256-hashed. The identity lines are
// built by the caller from the loaded RuleSet (store must not depend on the
// rules package); they must cover every field that affects detection
// behavior — including the pattern regexes themselves — so two rule sets
// with materially different detection cannot claim the same digest.
func RulesDigest(identities []string) string {
	sorted := make([]string, len(identities))
	copy(sorted, identities)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])
}

// TrustQuery identifies the source content and policy whose previously
// recorded PASS may be reused by the --installed-sha shortcut.
type TrustQuery struct {
	// SourceDigest is the content digest of the fetched repository
	// (engine.ComputeRepoHash).
	SourceDigest string
	// EffectiveParanoia is the paranoia level in effect.
	EffectiveParanoia string
	// RulesDigest is the digest of the loaded rule set.
	RulesDigest string
	// PolicyTrusted records whether the target-authored .honeybadgerignore
	// was trusted for the prior scan.
	PolicyTrusted bool
	// Tier is the network tier of the invocation seeking reuse. An
	// offline-tier record skipped network-dependent checks (e.g. the CVE
	// query under --offline) and must never authorize an online
	// invocation; an online record proves strictly more and may anchor an
	// offline one.
	Tier string
	// OperatorIgnoreDigest is the SHA256 of the operator --ignore-file
	// content in effect for this invocation (empty when none was
	// supplied). Only a record written under the same operator
	// suppression policy can anchor trust.
	OperatorIgnoreDigest string
	// TargetIgnoreDigest is the SHA256 of the target-authored
	// .honeybadgerignore content in effect for this invocation (empty
	// when no target policy is trusted or none was supplied). Target
	// suppressions change which findings a PASS attests to, so only a
	// record written under the same target policy can anchor trust.
	TargetIgnoreDigest string
	// ToolManifestDigest is the SHA256 of the operator --tool-manifest
	// content in effect for this invocation (empty when none was
	// supplied). The manifest changes which MCP tool definitions the
	// mcptool scanner analyzes, so only a record written under the same
	// manifest can anchor trust.
	ToolManifestDigest string
	// ToolBaselineDigest is the SHA256 of the operator --tool-baseline
	// content in effect for this invocation (empty when none was
	// supplied). The baseline feeds rug-pull detection, so only a record
	// written under the same baseline can anchor trust.
	ToolBaselineDigest string
	// ToolHashDigest is the SHA256 of the operator --installed-tool-hash
	// value in effect for this invocation (empty when none was supplied).
	// The tool hash feeds rug-pull detection, so only a record written
	// under the same tool hash can anchor trust.
	ToolHashDigest string
	// LLMIdentityDigest is the SHA256 of the LLM endpoint and model in
	// effect for this invocation (empty when no endpoint was supplied).
	// The LLM verdict can escalate the result, so only a record produced
	// under the same endpoint/model can anchor trust.
	LLMIdentityDigest string
	// ExpectedChecks lists the checks this invocation would run (every
	// scanner for the effective paranoia, plus "llm" when LLM analysis
	// was requested). A record anchors trust only when every expected
	// check is present and completed — a record from a narrower
	// invocation cannot authorize a broader one.
	ExpectedChecks []string
}

// maxAuditLineBytes caps how large a single audit record line
// FindTrustedPass will parse. WriteAudit has no size limit — records carry
// unbounded lists (suppression decisions) — so a legitimately large record
// can exceed any fixed cap. Over-long lines are skipped, never fatal: an
// unparseable line cannot anchor trust anyway, and skipping it only reduces
// trust, while aborting would break reuse for every well-formed record in
// the file.
const maxAuditLineBytes = 8 * 1024 * 1024

// auditLineReader yields newline-delimited lines from a reader with a hard
// per-line size cap. It exists because bufio.Scanner dies permanently on
// over-long lines (ErrTooLong), which would abort the whole trust lookup;
// this reader consumes and skips the over-long line and continues with the
// next one.
type auditLineReader struct {
	rd      *bufio.Reader
	pending []byte
}

// next returns the next line without its trailing newline. It reports
// io.EOF when the input is exhausted (a final line without a trailing
// newline is returned first). Over-long lines are consumed and skipped
// without being returned.
func (r *auditLineReader) next() ([]byte, error) {
	for {
		if i := bytes.IndexByte(r.pending, '\n'); i >= 0 {
			line := r.pending[:i]
			r.pending = append([]byte(nil), r.pending[i+1:]...)
			return line, nil
		}
		if len(r.pending) > maxAuditLineBytes {
			r.pending = r.pending[:0]
			r.skipOversized()
			continue
		}
		chunk := make([]byte, 32*1024)
		n, err := r.rd.Read(chunk)
		r.pending = append(r.pending, chunk[:n]...)
		if err != nil {
			if err == io.EOF {
				if len(r.pending) > 0 {
					line := r.pending
					r.pending = nil
					return line, nil
				}
				return nil, io.EOF
			}
			return nil, err
		}
	}
}

// skipOversized consumes and discards input until the next newline,
// keeping any bytes after it as the start of the next line.
func (r *auditLineReader) skipOversized() {
	chunk := make([]byte, 32*1024)
	for {
		n, err := r.rd.Read(chunk)
		if n > 0 {
			if i := bytes.IndexByte(chunk[:n], '\n'); i >= 0 {
				r.pending = append(r.pending[:0], chunk[i+1:n]...)
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// FindTrustedPass reports the audit record that authorizes reusing a prior
// PASS for sourceDigest under the queried policy, or nil when no such record
// exists. A record anchors trust only when it is a complete PASS for the
// exact same source content and policy: verdict PASS, matching provenance
// digests and trust decision (including the operator and target ignore-file,
// tool manifest/baseline, tool-hash and LLM identity digests), a tier that
// covers the checks this invocation would run, no failed check, and every
// expected check present and completed.
//
// When the offset sidecar index (auditIndexPath) exists and is readable,
// FindTrustedPass seeks directly to the candidate lines it names for the
// queried source digest instead of parsing every record in the file. The
// index is advisory only: every candidate line is decoded and put through
// the full trust predicate, and a missing, corrupt, or stale index falls
// back to the full forward scan — so it can at most forgo the fast path,
// never invent trust.
//
// A missing or unreadable audit file yields (nil, nil)/(nil, err) — never
// trust — so the caller falls through to a full scan. Malformed and
// over-long lines are skipped: they cannot anchor trust.
func FindTrustedPass(path string, q TrustQuery) (*AuditRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("opening audit file: %w", err)
	}
	defer f.Close()

	if rec, ok := findTrustedPassIndexed(f, path, q); ok {
		return rec, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewinding audit file: %w", err)
	}

	lines := &auditLineReader{rd: bufio.NewReader(f)}
	for {
		raw, err := lines.next()
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("reading audit file: %w", err)
		}
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		rec := &AuditRecord{}
		if err := json.Unmarshal(line, rec); err != nil {
			// Malformed lines cannot anchor trust; skipping them only ever
			// reduces trust, never invents it.
			continue
		}
		if trustSatisfied(rec, q) {
			return rec, nil
		}
	}
	return nil, nil
}

// trustSatisfied reports whether rec is a complete PASS for the exact source
// content and policy named by q. It is the single trust predicate shared by
// the indexed fast path and the full forward scan, so a record can never
// anchor trust through one path but not the other.
func trustSatisfied(rec *AuditRecord, q TrustQuery) bool {
	if rec.Verdict != "PASS" {
		return false
	}
	if rec.Provenance.SourceDigest != q.SourceDigest ||
		rec.Provenance.RulesDigest != q.RulesDigest ||
		rec.Provenance.PolicyTrusted != q.PolicyTrusted ||
		rec.Provenance.OperatorIgnoreDigest != q.OperatorIgnoreDigest ||
		rec.Provenance.TargetIgnoreDigest != q.TargetIgnoreDigest ||
		rec.Provenance.ToolManifestDigest != q.ToolManifestDigest ||
		rec.Provenance.ToolBaselineDigest != q.ToolBaselineDigest ||
		rec.Provenance.ToolHashDigest != q.ToolHashDigest ||
		rec.Provenance.LLMIdentityDigest != q.LLMIdentityDigest ||
		rec.EffectiveParanoia != q.EffectiveParanoia {
		return false
	}
	// An offline-tier record never ran the network-dependent checks
	// (e.g. the CVE query under --offline), so it must not authorize
	// an online invocation that would run them. An online record
	// proves strictly more and may anchor an offline one.
	if q.Tier == "online" && rec.Tier != "online" {
		return false
	}
	for _, status := range rec.Provenance.Checks {
		if strings.HasPrefix(status, "error:") {
			return false
		}
	}
	// Every check this invocation expects must be present and
	// completed in the record; a missing check means the record was
	// written under a narrower configuration and cannot anchor trust.
	for _, name := range q.ExpectedChecks {
		status, ok := rec.Provenance.Checks[name]
		if !ok || strings.HasPrefix(status, "error:") {
			return false
		}
	}
	return true
}

// auditIndexEntry is one line of the offset sidecar index: the byte offset
// of a PASS record's line in the audit file, plus the source digest that
// record attests to. It is a locator only — FindTrustedPass decodes and
// fully re-checks the line it names — so a stale or corrupt entry can at
// most cost the fast path, never invent trust.
type auditIndexEntry struct {
	Offset       int64  `json:"offset"`
	SourceDigest string `json:"source_digest"`
}

// auditIndexPath is the sidecar index path for an audit file: the audit
// path plus ".idx". WriteAudit appends one entry per PASS record; records
// written before the index existed (or by external tools) simply have no
// entry, and FindTrustedPass falls back to the full forward scan.
func auditIndexPath(path string) string {
	return path + ".idx"
}

// writeAuditIndex appends one best-effort entry to the offset sidecar
// index. The index only accelerates FindTrustedPass, so failures are
// ignored: a missing entry costs the fast path, and the full forward scan
// remains the completeness fallback.
func writeAuditIndex(path string, e auditIndexEntry) {
	f, err := os.OpenFile(auditIndexPath(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	if err := json.NewEncoder(f).Encode(e); err != nil {
		f.Close()
		return
	}
	f.Close()
}

// findTrustedPassIndexed is the advisory fast path of FindTrustedPass: when
// the offset sidecar index exists and is readable, it seeks directly to the
// lines named for the queried source digest instead of parsing every record
// in the file. Every candidate line is decoded and put through the full
// trust predicate; a missing, unreadable, corrupt, or stale index yields
// false so the caller falls back to the full forward scan.
func findTrustedPassIndexed(f *os.File, path string, q TrustQuery) (*AuditRecord, bool) {
	idx, err := os.Open(auditIndexPath(path))
	if err != nil {
		return nil, false
	}
	defer idx.Close()

	entries := &auditLineReader{rd: bufio.NewReader(idx)}
	for {
		raw, err := entries.next()
		if err != nil {
			return nil, false
		}
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		var e auditIndexEntry
		if err := json.Unmarshal(line, &e); err != nil {
			// A corrupt index line cannot locate a record; skipping it
			// only ever costs the fast path.
			continue
		}
		if e.SourceDigest != q.SourceDigest || e.Offset < 0 {
			continue
		}
		if _, err := f.Seek(e.Offset, io.SeekStart); err != nil {
			continue
		}
		candidate := &auditLineReader{rd: bufio.NewReader(f)}
		rawLine, err := candidate.next()
		if err != nil {
			// The offset is stale (past EOF or unreadable); the record it
			// named is not there anymore.
			continue
		}
		rec := &AuditRecord{}
		if err := json.Unmarshal(bytes.TrimSpace(rawLine), rec); err != nil {
			continue
		}
		if trustSatisfied(rec, q) {
			return rec, true
		}
	}
}

// NewReuseReceipt builds the audit record written when the --installed-sha
// shortcut fires: a durable receipt proving this invocation was cleared by
// a trusted prior PASS record for the same source and policy, instead of
// leaving the requested audit file without a line for this run. The receipt
// carries the same field set as a full-scan record (paranoia, sandbox,
// rules dir, duration) so consumers filtering or reporting on the audit DB
// see comparable rows; invocation-descriptive fields describe this run.
// Result-descriptive fields (finding counts, CVE count and max severity,
// attestation, LLM usage) are zeroed: the reuse run produced no findings of
// its own, and copying the prior record's results would make consumers
// aggregating over the audit DB double-count the same content once per
// reuse. The audit_reused flag and the provenance block identify the row as
// a reuse receipt. Checks stays {"audit_reuse":"ok"} so the receipt cannot
// impersonate a full scan for a later invocation's expected-check query.
func NewReuseReceipt(trusted *AuditRecord, sourceDigest, rulesDigest, rulesDir, effectiveParanoia, paranoia, tier, sandbox, operatorIgnoreDigest, targetIgnoreDigest, toolManifestDigest, toolBaselineDigest, toolHashDigest, llmIdentityDigest string, policyTrusted bool, scannedAt string, durationMS int64) *AuditRecord {
	return &AuditRecord{
		Type:              "result",
		Verdict:           "PASS",
		Reasoning:         fmt.Sprintf("Installed content matches a previously audited PASS (record scanned at %s) under the same policy", trusted.ScannedAt),
		KeyFinding:        trusted.KeyFinding,
		FindingCounts:     map[string]int{},
		CVECount:          0,
		CVEMaxSeverity:    cveMaxSev(""),
		Attested:          false,
		LLMModel:          trusted.LLMModel,
		LLMUsed:           false,
		Paranoia:          paranoia,
		EffectiveParanoia: effectiveParanoia,
		Tier:              tier,
		Sandbox:           sandbox,
		ScannedAt:         scannedAt,
		DurationMS:        durationMS,
		AuditReused:       true,
		Provenance: Provenance{
			SourceDigest:         sourceDigest,
			RulesDigest:          rulesDigest,
			RulesDir:             rulesDir,
			PolicyTrusted:        policyTrusted,
			OperatorIgnoreDigest: operatorIgnoreDigest,
			TargetIgnoreDigest:   targetIgnoreDigest,
			ToolManifestDigest:   toolManifestDigest,
			ToolBaselineDigest:   toolBaselineDigest,
			ToolHashDigest:       toolHashDigest,
			LLMIdentityDigest:    llmIdentityDigest,
			Checks:               map[string]string{"audit_reuse": "ok"},
		},
	}
}

// WriteAudit appends a JSON line to the audit file at path.
// This is a lightweight approach compatible with future SQLite integration.
// For PASS AuditRecords it also appends a best-effort entry to the offset
// sidecar index (writeAuditIndex) so FindTrustedPass can seek directly to
// candidate records instead of parsing the whole file; index failures never
// fail the write, because a missing entry only costs the fast path.
func WriteAudit(path string, result any) (retErr error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("opening audit file: %w", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && retErr == nil {
			retErr = fmt.Errorf("closing audit file: %w", cerr)
		}
	}()
	// With O_APPEND the write lands at the end of the file, so the size
	// before encoding is the offset of the new line — the locator the
	// index needs. Concurrent writers can capture the same offset; a stale
	// entry then names another real line, which the full trust predicate
	// still re-checks, so trust can never be invented from a bad offset.
	offset, seekErr := f.Seek(0, io.SeekEnd)
	if err := json.NewEncoder(f).Encode(result); err != nil {
		return fmt.Errorf("encoding audit record: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("syncing audit file: %w", err)
	}
	if seekErr == nil {
		if rec, ok := result.(*AuditRecord); ok && rec.Verdict == "PASS" {
			writeAuditIndex(path, auditIndexEntry{Offset: offset, SourceDigest: rec.Provenance.SourceDigest})
		}
	}
	return nil
}
