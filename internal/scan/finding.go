package scan

import (
	"fmt"
	"time"

	"github.com/famclaw/honeybadger/internal/rules"
)

// Severity levels
const (
	SevCritical = "CRITICAL"
	SevHigh     = "HIGH"
	SevMedium   = "MEDIUM"
	SevLow      = "LOW"
	SevInfo     = "INFO"
)

// Finding matches the NDJSON output spec.
type Finding struct {
	Type        string   `json:"type"` // "finding" or "cve"
	Severity    string   `json:"severity"`
	Check       string   `json:"check"` // scanner name: secrets, cve, supplychain, meta, attestation, network
	RuleID      string   `json:"rule_id,omitempty"`
	MoreInfoURL string   `json:"more_info_url,omitempty"`
	References  []string `json:"references,omitempty"`
	File        string   `json:"file,omitempty"`
	FileRole    FileRole `json:"file_role,omitempty"`
	Line        int      `json:"line,omitempty"`
	Message     string   `json:"message"`
	Snippet     string   `json:"snippet,omitempty"`
	Host        string   `json:"host,omitempty"`
	Package     string   `json:"package,omitempty"` // for CVE findings
	Version     string   `json:"version,omitempty"`
	ID          string   `json:"id,omitempty"` // CVE ID
	Summary     string   `json:"summary,omitempty"`
	FixedIn     string   `json:"fixed_in,omitempty"`
	Ecosystem   string   `json:"ecosystem,omitempty"`
	Reason      string   `json:"reason,omitempty"` // e.g. "severity_unknown"
	Exploited   bool     `json:"exploited,omitempty"`
	EPSS        *EPSS    `json:"epss,omitempty"`

	// SecretValue carries the exact matched credential value for secrets
	// findings. It is deliberately excluded from JSON serialization so it
	// can never reach emitted output; consumers use it to redact secret
	// spans from LLM prompt inputs and model-derived audit text.
	SecretValue string `json:"-"`
}

// EPSS contains FIRST's estimated probability and percentile for exploitation.
type EPSS struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

// ParanoiaLevel controls which scanners run and how aggressively.
type ParanoiaLevel string

const (
	ParanoiaOff      ParanoiaLevel = "off"
	ParanoiaMinimal  ParanoiaLevel = "minimal"
	ParanoiaFamily   ParanoiaLevel = "family"
	ParanoiaStrict   ParanoiaLevel = "strict"
	ParanoiaParanoid ParanoiaLevel = "paranoid"
)

// ParseParanoia parses a string to ParanoiaLevel, returns error for invalid values.
func ParseParanoia(s string) (ParanoiaLevel, error) {
	switch s {
	case "off":
		return ParanoiaOff, nil
	case "minimal":
		return ParanoiaMinimal, nil
	case "family":
		return ParanoiaFamily, nil
	case "strict":
		return ParanoiaStrict, nil
	case "paranoid":
		return ParanoiaParanoid, nil
	default:
		return "", fmt.Errorf("invalid paranoia level: %q (valid: off, minimal, family, strict, paranoid)", s)
	}
}

// ParanoiaRank returns the ordinal of a paranoia level in the escalation
// ladder off < minimal < family < strict < paranoid (higher = more aggressive).
// Unknown values rank below every valid level so they satisfy no gate.
//
// Never compare ParanoiaLevel values with >= directly: ParanoiaLevel is a
// string type, so >= is a lexicographic comparison — "off" >= "family" and
// "minimal" >= "family" are both true, which would fire family-and-above
// gates at every level. Use ParanoiaRank (or AtLeast) for any ordering.
func ParanoiaRank(l ParanoiaLevel) int {
	switch l {
	case ParanoiaOff:
		return 0
	case ParanoiaMinimal:
		return 1
	case ParanoiaFamily:
		return 2
	case ParanoiaStrict:
		return 3
	case ParanoiaParanoid:
		return 4
	default:
		return -1
	}
}

// AtLeast reports whether paranoia l is at or above min in the escalation
// ladder using explicit ordinal comparison. This is the only correct way to
// evaluate "level X and above" gates.
func AtLeast(l, min ParanoiaLevel) bool {
	return ParanoiaRank(l) >= ParanoiaRank(min)
}

// BlockThresholds maps paranoia level to minimum severity that blocks installation.
var BlockThresholds = map[ParanoiaLevel]string{
	ParanoiaMinimal:  SevCritical,
	ParanoiaFamily:   SevHigh,
	ParanoiaStrict:   SevMedium,
	ParanoiaParanoid: SevLow,
}

// SeverityRank returns numeric rank for comparison (higher = more severe).
func SeverityRank(sev string) int {
	switch sev {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	default:
		return 0
	}
}

// Options holds configuration for a scan run.
type Options struct {
	Paranoia          ParanoiaLevel
	Format            string // "ndjson" or "text"
	LLMEndpoint       string
	LLMKey            string
	LLMModel          string
	DBPath            string
	InstalledSHA      string
	InstalledToolHash string
	Force             bool
	Offline           bool
	RepoPath          string // subdirectory within repo
	GithubToken       string
	GitlabToken       string
	LLMTimeout        time.Duration
	Rules             *rules.RuleSet
	ToolManifest      string // path to MCP tools/list JSON (--tool-manifest)
	ToolBaseline      string // path to approved tools/list JSON (--tool-baseline)
}
