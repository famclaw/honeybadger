package fetch

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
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

// cacheEntryTTL bounds how long a resume cache entry survives. Fetched
// content is repository source that may include text the secrets scanner
// flags, so entries expire instead of persisting indefinitely.
const cacheEntryTTL = 168 * time.Hour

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

// stopped reports whether further API requests are expected to fail:
// exhaustion was already detected by an actual 403, or the observed remaining
// is zero with a reset too far out — or unknown — to wait for. A near reset
// does not stop the forecast: githubAPI sleeps, retries, and the fetch can
// complete. GitHub reports remaining:0 on the last successful request of a
// window, so stopping unconditionally would abort scans whose quota returns
// moments later.
func (q *quotaTracker) stopped() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.exhausted {
		return true
	}
	if !q.known || q.remaining > 0 {
		return false
	}
	if q.resetAt.IsZero() {
		return true
	}
	return time.Until(q.resetAt) > maxRateLimitWait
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
// error when no usable cache entry exists (cache miss → fetch from the API).
// Entries older than cacheEntryTTL are removed and treated as misses.
func loadCachedFile(cacheDir, owner, repo, sha, path string) ([]byte, error) {
	p := cachedFilePath(cacheDir, owner, repo, sha, path)
	if info, err := os.Stat(p); err == nil && time.Since(info.ModTime()) > cacheEntryTTL {
		os.Remove(p)
		return nil, os.ErrNotExist
	}
	return os.ReadFile(p)
}

// gitBlobSHA computes the git object SHA-1 for a blob ("blob <len>\0" +
// content), matching the sha the GitHub tree API reports for each file.
// Resume cache entries are verified against it before being trusted, so a
// corrupted or pre-seeded entry cannot substitute sanitized content.
func gitBlobSHA(content []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// storeCachedFile writes fetched content to the resume cache atomically:
// content lands in a temp file in the same directory and is renamed into
// place, so an interrupted run can never leave a truncated entry that a
// later resume would scan as complete. Cached content is repository source
// and may include text the secrets scanner flags; entries are therefore
// owner-only (0700 dirs, 0600 files), expire after cacheEntryTTL, and are
// verified against the commit-pinned git blob SHA before being trusted.
// The cache is disabled entirely by --no-cache or an empty
// HONEYBADGER_CACHE_DIR.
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

// pruneStaleCache removes cache entries for other commits of the same repo
// that are older than the retention TTL, so a long-lived cache stays bounded.
// Recently written commit dirs are left alone: a concurrent scan of the same
// repo may be actively writing its own commit dir, and deleting it
// mid-flight would turn that run's cache writes into spurious github-cache
// coverage warnings. Temp debris inside the kept commit dir is only removed
// once it is older than the TTL, for the same reason: fresh .tmp-* files may
// belong to an in-flight atomic write by a concurrent run. The TTL sweep
// (pruneExpiredCache) bounds the cache overall, so retention is not lost by
// skipping recent dirs.
func pruneStaleCache(cacheDir, owner, repo, sha string) {
	dir := filepath.Join(cacheDir, "github", cacheEncode(owner), cacheEncode(repo))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	keep := cacheEncode(sha)
	cutoff := time.Now().Add(-cacheEntryTTL)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if e.Name() == keep {
			// Drop temp debris left by an interrupted atomic write inside the
			// kept commit dir — but only debris older than the retention TTL.
			// A concurrent scan of the same repo/commit may be mid-write: its
			// fresh .tmp-* file must survive until os.Rename completes, or the
			// rename fails with ENOENT and the run emits a spurious github-cache
			// coverage warning.
			kept, err := os.ReadDir(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			for _, f := range kept {
				if f.IsDir() || !strings.HasPrefix(f.Name(), ".tmp-") {
					continue
				}
				finfo, err := f.Info()
				if err != nil {
					continue
				}
				if finfo.ModTime().Before(cutoff) {
					os.Remove(filepath.Join(dir, e.Name(), f.Name()))
				}
			}
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

// pruneExpiredCache sweeps the whole cache and removes entries older than
// cacheEntryTTL, so content for repos that are never rescanned does not
// persist indefinitely. Directories left empty by the sweep are removed.
func pruneExpiredCache(cacheDir string) {
	pruneExpiredDir(filepath.Join(cacheDir, "github"))
}

// pruneExpiredDir removes expired entries under dir and reports whether the
// directory is empty afterwards so the caller can remove it too.
func pruneExpiredDir(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	cutoff := time.Now().Add(-cacheEntryTTL)
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if e.IsDir() {
			if pruneExpiredDir(p) {
				os.Remove(p)
			}
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			os.Remove(p)
		}
	}
	rest, err := os.ReadDir(dir)
	if err == nil && len(rest) == 0 {
		return true
	}
	return false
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

// DefaultCacheDir returns the resumable-fetch cache directory. Setting
// HONEYBADGER_CACHE_DIR to a path uses that directory; setting it to an
// empty value disables the cache entirely (explicit opt-out). When the
// variable is unset, the OS user cache directory is used. Returns "" when
// caching is disabled or no suitable location exists, which makes fetch
// behavior match a cold run.
func DefaultCacheDir() string {
	if s, ok := os.LookupEnv("HONEYBADGER_CACHE_DIR"); ok {
		return s
	}
	if d, err := os.UserCacheDir(); err == nil && d != "" {
		return filepath.Join(d, "honeybadger")
	}
	return ""
}
