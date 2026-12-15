package scan

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"__pycache__":  true,
	".venv":        true,
	"dist":         true,
	"build":        true,
}

var binaryExts = map[string]bool{
	".png":  true,
	".jpg":  true,
	".gif":  true,
	".pdf":  true,
	".zip":  true,
	".tar":  true,
	".gz":   true,
	".wasm": true,
	".bin":  true,
	".exe":  true,
}

// textFileExts are extensions considered text-based instruction files.
// These are scanned for prompt injection patterns in addition to .md files.
var textFileExts = map[string]bool{
	".md":       true,
	".markdown": true,
	".txt":      true,
	".yml":      true,
	".yaml":     true,
	".json":     true,
	".toml":     true,
	".rst":      true,
	".py":       true,
	".js":       true,
	".ts":       true,
	".go":       true,
	".sh":       true,
}

// IsTextFile reports whether a file is text-like and should be scanned
// for prompt injection. A file is text-like if it has a known text extension
// or if its first 512 bytes are 90%+ printable ASCII.
func IsTextFile(relPath string, content []byte) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	if textFileExts[ext] {
		return true
	}
	// Fallback: check if first 512 bytes are 90%+ printable ASCII
	return is90PercentPrintable(content)
}

// is90PercentPrintable reports whether at least 90% of the first 512 bytes
// are printable ASCII (including common whitespace).
func is90PercentPrintable(data []byte) bool {
	limit := 512
	if len(data) < limit {
		limit = len(data)
	}
	if limit == 0 {
		return false
	}
	printable := 0
	for i := 0; i < limit; i++ {
		b := data[i]
		if b >= 0x20 && b <= 0x7E || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(limit) >= 0.9
}

// WalkCode walks a directory tree, skipping common non-source directories and
// binary files. It calls fn with the absolute path and the path relative to dir.
func WalkCode(dir string, fn func(path, rel string)) {
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error { //nolint:errcheck
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if binaryExts[ext] {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		fn(path, rel)
		return nil
	})
}

// IsPlaceholder checks if a line contains placeholder indicators.
func IsPlaceholder(line string) bool {
	lower := strings.ToLower(line)
	for _, p := range []string{
		"your_key", "your-key", "example", "placeholder",
		"xxxx", "changeme", "todo", "${",
		"process.env", "os.getenv", "os.environ", "config.", "***",
	} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// Redact truncates a string to maxLen and replaces long alphanumeric runs
// with partial redaction.
func Redact(s string, maxLen int) string {
	if len(s) > maxLen {
		s = s[:maxLen] + "…"
	}
	return maskLongRuns(s)
}

// maskLongRuns replaces alphanumeric runs of 30 characters or more with
// asterisks, keeping the first 4 and last 4 characters of each run.
// Pure-hex runs are exempt only when preceded by a SHA/digest context
// marker (e.g. "sha256:", "commit "); bare hex runs are masked because
// hex-encoded API keys share the shape of commit SHAs and digests.
// Detected secrets are redacted by exact span before this runs regardless.
func maskLongRuns(s string) string {
	result := []byte(s)
	i := 0
	for i < len(result) {
		// Find start of alphanumeric run
		start := i
		for i < len(result) && isAlphaNumOrPlus(result[i]) {
			i++
		}
		runLen := i - start
		hexExempt := isHexRun(result[start:i]) && hasSHAContext(result[:start])
		if runLen >= 30 && !hexExempt {
			// Replace middle with asterisks, keep first 4 and last 4
			keep := 4
			replaced := make([]byte, 0, len(result))
			replaced = append(replaced, result[:start+keep]...)
			for j := 0; j < runLen-2*keep; j++ {
				replaced = append(replaced, '*')
			}
			replaced = append(replaced, result[i-keep:]...)
			result = replaced
			i = start + runLen // maintain position
		}
		if i < len(result) {
			i++
		}
	}
	return string(result)
}

func isAlphaNumOrPlus(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/'
}

func isHexRun(b []byte) bool {
	for _, c := range b {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// shaContextMarkers are suffixes of the text preceding a hex run that
// identify it as a labeled SHA/digest rather than a bare credential-shaped
// token. Matched case-insensitively after trimming separators.
var shaContextMarkers = []string{
	"sha256", "sha-256", "sha512", "sha-512", "sha256sum", "sha1", "sha-1", "sha1sum",
	"sha", "hash", "digest", "checksum", "commit", "integrity",
}

// hasSHAContext reports whether b ends with a SHA/digest context marker,
// allowing whitespace and separators between the marker and the value.
func hasSHAContext(b []byte) bool {
	const lookback = 24
	lo := len(b) - lookback
	if lo < 0 {
		lo = 0
	}
	pre := strings.TrimRight(strings.ToLower(string(b[lo:])), " \t\n\r='\"`([{<:,")
	for _, m := range shaContextMarkers {
		if strings.HasSuffix(pre, m) {
			return true
		}
	}
	return false
}

// EditDistance computes the Levenshtein distance between two strings.
func EditDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	m, n := len(ra), len(rb)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
		dp[i][0] = i
	}
	for j := 0; j <= n; j++ {
		dp[0][j] = j
	}
	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			if ra[i-1] == rb[j-1] {
				dp[i][j] = dp[i-1][j-1]
			} else {
				del := dp[i-1][j]
				ins := dp[i][j-1]
				sub := dp[i-1][j-1]
				mn := del
				if ins < mn {
					mn = ins
				}
				if sub < mn {
					mn = sub
				}
				dp[i][j] = 1 + mn
			}
		}
	}
	return dp[m][n]
}

// IsBinaryFile reads the first 512 bytes of a file and returns true if
// null bytes are found.
func IsBinaryFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, 512)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return false
	}
	for i := 0; i < n; i++ {
		if buf[i] == 0 {
			return true
		}
	}
	return false
}
