package fetch

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// errQuotaExhausted is the sentinel wrapped by QuotaExhaustedError. Callers
// use errors.Is to detect that the GitHub API quota is gone and further
// requests would be doomed.
var errQuotaExhausted = errors.New("github: API rate limit exhausted")

// QuotaExhaustedError reports that the GitHub API rate limit was reached and
// the reset is too far in the future to wait for. It carries only quota
// metadata from response headers — never the request token or response body.
type QuotaExhaustedError struct {
	Path      string
	ResetAt   time.Time
	Remaining int
}

func (e *QuotaExhaustedError) Error() string {
	msg := fmt.Sprintf("API %s: rate limit exhausted (%d requests remaining)", e.Path, e.Remaining)
	if !e.ResetAt.IsZero() {
		msg += fmt.Sprintf("; resets at %s", e.ResetAt.UTC().Format(time.RFC3339))
	}
	return msg
}

// Is allows errors.Is(err, errQuotaExhausted) to match.
func (e *QuotaExhaustedError) Is(target error) bool { return target == errQuotaExhausted }

// quotaTracker records the rate-limit state observed in GitHub API response
// headers so the fetcher can forecast remaining quota and stop early instead
// of issuing requests that are guaranteed to fail. Nil receivers are valid
// and report "unknown, not stopped".
type quotaTracker struct {
	mu        sync.Mutex
	limit     int
	remaining int
	resetAt   time.Time
	known     bool
	exhausted bool
}

// observe records quota headers from any API response (success or error).
func (q *quotaTracker) observe(h http.Header) {
	if q == nil || h == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if s := h.Get("X-RateLimit-Limit"); s != "" {
		q.limit, _ = strconv.Atoi(s)
	}
	if s := h.Get("X-RateLimit-Remaining"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			q.remaining = n
			q.known = true
			if n > 0 {
				// Quota is available again (reset or a later run): clear the
				// sticky flag so a reused fetcher does not skip every request.
				q.exhausted = false
			}
		}
	}
	if s := h.Get("X-RateLimit-Reset"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			q.resetAt = time.Unix(n, 0)
		}
	}
}

// markExhausted records that a request failed because quota was exhausted.
func (q *quotaTracker) markExhausted() {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.exhausted = true
	q.remaining = 0
	q.known = true
	q.mu.Unlock()
}

// stopped reports whether further API requests are expected to fail: either
// quota was observed at zero, or exhaustion was already detected.
func (q *quotaTracker) stopped() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.exhausted || (q.known && q.remaining <= 0)
}

// snapshot returns the observed quota state for reporting. known is false
// when no rate-limit headers have been seen yet.
func (q *quotaTracker) snapshot() (remaining int, resetAt time.Time, known bool) {
	if q == nil {
		return -1, time.Time{}, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.known {
		return -1, time.Time{}, false
	}
	return q.remaining, q.resetAt, true
}

// cacheEncode encodes a path component so attacker-influenced values (owner,
// repo, commit SHA, file path) can never escape the cache directory via path
// traversal or collide across components.
func cacheEncode(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

// cachedFilePath returns the cache file path for one repo file pinned to a
// commit SHA. A rerun at the same SHA finds the entry and skips the request.
func cachedFilePath(cacheDir, owner, repo, sha, path string) string {
	return filepath.Join(cacheDir, "github", cacheEncode(owner), cacheEncode(repo), cacheEncode(sha), cacheEncode(path))
}

// loadCachedFile returns previously cached content for a repo file, or an
// error when no cache entry exists (cache miss → fetch from the API).
func loadCachedFile(cacheDir, owner, repo, sha, path string) ([]byte, error) {
	return os.ReadFile(cachedFilePath(cacheDir, owner, repo, sha, path))
}

// storeCachedFile writes fetched content to the resume cache atomically:
// content lands in a temp file in the same directory and is renamed into
// place, so an interrupted run can never leave a truncated entry that a
// later resume would scan as complete. Entries are owner-only (0700 dirs,
// 0600 files); cached content is repository source, never credentials.
func storeCachedFile(cacheDir, owner, repo, sha, path string, content []byte) error {
	p := cachedFilePath(cacheDir, owner, repo, sha, path)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, p)
}

// pruneStaleCache removes cache entries for other commits of the same repo so
// a long-lived cache stays bounded to the most recent fully fetched commit.
func pruneStaleCache(cacheDir, owner, repo, sha string) {
	dir := filepath.Join(cacheDir, "github", cacheEncode(owner), cacheEncode(repo))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	keep := cacheEncode(sha)
	for _, e := range entries {
		if e.IsDir() && e.Name() != keep {
			os.RemoveAll(filepath.Join(dir, e.Name()))
			continue
		}
		if e.IsDir() {
			// Drop temp debris left by an interrupted atomic write inside the
			// kept commit dir.
			kept, err := os.ReadDir(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			for _, f := range kept {
				if !f.IsDir() && strings.HasPrefix(f.Name(), ".tmp-") {
					os.Remove(filepath.Join(dir, e.Name(), f.Name()))
				}
			}
		}
	}
}

// AuthModeNote returns a user-facing note about the GitHub API auth mode in
// effect. It never contains the token itself — only whether one is active and
// the quota tiers GitHub enforces.
func AuthModeNote(authenticated bool) string {
	if authenticated {
		return "GitHub API: authenticated (5000 requests/hour)"
	}
	return "GitHub API: unauthenticated (60 requests/hour); set GITHUB_TOKEN to raise quota"
}

// DefaultCacheDir returns the resumable-fetch cache directory. The
// HONEYBADGER_CACHE_DIR environment variable overrides it; otherwise the OS
// user cache directory is used. Returns "" when no suitable location exists,
// which disables the resume cache (fetch behavior then matches a cold run).
func DefaultCacheDir() string {
	if s := os.Getenv("HONEYBADGER_CACHE_DIR"); s != "" {
		return s
	}
	if d, err := os.UserCacheDir(); err == nil && d != "" {
		return filepath.Join(d, "honeybadger")
	}
	return ""
}
