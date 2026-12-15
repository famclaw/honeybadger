package fetch

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testBlobSHA computes the git object SHA-1 for a blob independently of the
// production helper, so the mock behaves like the real GitHub tree API.
func testBlobSHA(content []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// quotaTestServer is a configurable GitHub API mock. Content requests succeed
// until successesRemaining is exhausted, then return 403 rate-limited with a
// reset time far in the future (beyond maxRateLimitWait).
type quotaTestServer struct {
	mu                     sync.Mutex
	successesRemaining     int
	contentReqs            atomic.Int32
	treePaths              []string
	resetAt                int64
	sha                    string
	metadataExhausted      bool
	metadataZeroRemaining  bool
	treeOmitsSHA           bool
	searchExhausted        bool
	treeExhausted          bool
	zeroRemainingNearReset bool
}

func (s *quotaTestServer) setSHA(sha string) {
	s.mu.Lock()
	s.sha = sha
	s.mu.Unlock()
}

func (s *quotaTestServer) currentSHA() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sha
}

func (s *quotaTestServer) handler() http.Handler {
	mux := http.NewServeMux()
	pkgMain := []byte("package main\n")
	b64 := base64.StdEncoding.EncodeToString(pkgMain)
	blobSHA := testBlobSHA(pkgMain)

	mux.HandleFunc("/repos/test-owner/test-repo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Limit", "60")
		w.Header().Set("X-RateLimit-Remaining", "50")
		w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", s.resetAt))
		s.mu.Lock()
		metaExhausted := s.metadataExhausted
		s.mu.Unlock()
		if metaExhausted {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"message":"API rate limit exceeded"}`))
			return
		}
		s.mu.Lock()
		zeroRemaining := s.metadataZeroRemaining
		s.mu.Unlock()
		if zeroRemaining {
			// Metadata succeeds but its headers forecast exhaustion:
			// remaining=0 with the reset beyond maxRateLimitWait.
			w.Header().Set("X-RateLimit-Remaining", "0")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"default_branch": "main",
			"sha":            s.currentSHA(),
			"created_at":     time.Now().AddDate(0, -1, 0).Format(time.RFC3339),
			"pushed_at":      time.Now().AddDate(0, 0, -1).Format(time.RFC3339),
		})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/git/trees/", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		omitSHA := s.treeOmitsSHA
		treeEx := s.treeExhausted
		s.mu.Unlock()
		if treeEx {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", s.resetAt))
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"message":"API rate limit exceeded"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		tree := make([]map[string]string, 0, len(s.treePaths))
		for _, p := range s.treePaths {
			entry := map[string]string{"path": p, "type": "blob"}
			if !omitSHA {
				entry["sha"] = blobSHA
			}
			tree = append(tree, entry)
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"tree": tree})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/contents/", func(w http.ResponseWriter, r *http.Request) {
		s.contentReqs.Add(1)
		s.mu.Lock()
		exhausted := s.successesRemaining <= 0
		if !exhausted {
			s.successesRemaining--
		}
		s.mu.Unlock()
		if exhausted {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", s.resetAt))
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"message":"API rate limit exceeded"}`))
			return
		}
		s.mu.Lock()
		zeroNear := s.zeroRemainingNearReset
		s.mu.Unlock()
		if zeroNear {
			// GitHub returns remaining:0 on the last successful request of a
			// window; a near reset means the next request can wait it out.
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", time.Now().Add(30*time.Second).Unix()))
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"content": b64, "encoding": "base64"})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/contributors", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/search/issues", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		searchEx := s.searchExhausted
		s.mu.Unlock()
		if searchEx {
			// The search bucket (30 req/min) is separate from the core API
			// bucket; its exhaustion headers must not affect core forecasting.
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", s.resetAt))
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"message":"API rate limit exceeded"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"items":[]}`))
	})
	return mux
}

func newQuotaTestServer(t *testing.T, successes int) (*httptest.Server, *quotaTestServer) {
	t.Helper()
	s := &quotaTestServer{
		successesRemaining: successes,
		resetAt:            time.Now().Add(59 * time.Minute).Unix(),
		treePaths:          []string{"a.go", "b.go", "c.go", "d.go", "e.go", "f.go", "g.go", "h.go"},
		sha:                "abc123def456",
	}
	srv := httptest.NewServer(s.handler())
	t.Cleanup(srv.Close)
	return srv, s
}

func allWarningsText(repo *Repo) string {
	var b strings.Builder
	for _, w := range repo.CoverageWarnings {
		b.WriteString(w.Type)
		b.WriteString("|")
		b.WriteString(w.Severity)
		b.WriteString("|")
		b.WriteString(w.Check)
		b.WriteString("|")
		b.WriteString(w.Message)
		b.WriteString("\n")
	}
	return b.String()
}

// TestGitHubQuotaExhaustionStopsEarly verifies that once the GitHub API reports
// quota exhaustion with a reset beyond maxRateLimitWait, the per-file loop
// stops issuing requests and reports an honest coverage-incomplete warning
// with resume instructions instead of burning a request per remaining file.
func TestGitHubQuotaExhaustionStopsEarly(t *testing.T) {
	tests := []struct {
		name              string
		successes         int // content requests allowed before exhaustion
		wantContentReqs   int // max content requests the fetcher may issue
		wantFiles         int
		wantWarnSubstring []string
	}{
		{
			name:              "exhaustion after 3 files stops early",
			successes:         3,
			wantContentReqs:   4,
			wantFiles:         3,
			wantWarnSubstring: []string{"quota", "resume", "abc123def456", "github-health"},
		},
		{
			name:              "exhaustion before any file",
			successes:         0,
			wantContentReqs:   1,
			wantFiles:         0,
			wantWarnSubstring: []string{"quota", "resume", "github-health"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, s := newQuotaTestServer(t, tt.successes)
			fetcher := &GitHubFetcher{BaseURL: srv.URL}

			repo, err := fetcher.Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
			if err != nil {
				t.Fatalf("Fetch failed: %v", err)
			}

			gotReqs := int(s.contentReqs.Load())
			if gotReqs > tt.wantContentReqs {
				t.Errorf("issued %d content requests after quota exhaustion, want <= %d", gotReqs, tt.wantContentReqs)
			}

			if len(repo.Files) != tt.wantFiles {
				t.Errorf("fetched %d files, want %d", len(repo.Files), tt.wantFiles)
			}

			warnText := allWarningsText(repo)
			for _, sub := range tt.wantWarnSubstring {
				if !strings.Contains(strings.ToLower(warnText), strings.ToLower(sub)) {
					t.Errorf("coverage warnings missing %q; got:\n%s", sub, warnText)
				}
			}
		})
	}
}

// TestGitHubTokenNeverInOutput verifies the token value never appears in
// errors, coverage warnings, or the auth-mode note, and is never written to
// the resume cache.
func TestGitHubTokenNeverInOutput(t *testing.T) {
	const token = "ghp_UNITTESTSECRET123"

	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "quota-exhausted error and warnings do not contain token",
			run: func(t *testing.T) {
				srv, _ := newQuotaTestServer(t, 0)
				fetcher := &GitHubFetcher{BaseURL: srv.URL}
				repo, err := fetcher.Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{GithubToken: token})
				if err != nil {
					t.Fatalf("Fetch failed: %v", err)
				}
				if strings.Contains(allWarningsText(repo), token) {
					t.Errorf("token leaked into coverage warnings")
				}
			},
		},
		{
			name: "auth-mode note does not contain token",
			run: func(t *testing.T) {
				note := AuthModeNote(true)
				if strings.Contains(note, token) || strings.Contains(note, "UNITTESTSECRET") {
					t.Errorf("token leaked into auth-mode note: %q", note)
				}
				if !strings.Contains(note, "5000") {
					t.Errorf("authenticated note should mention the 5000 req/h quota: %q", note)
				}
				if !strings.Contains(AuthModeNote(false), "60") {
					t.Errorf("unauthenticated note should mention the 60 req/h quota: %q", AuthModeNote(false))
				}
			},
		},
		{
			name: "resume cache files do not contain token",
			run: func(t *testing.T) {
				srv, _ := newQuotaTestServer(t, 100)
				cacheDir := t.TempDir()
				fetcher := &GitHubFetcher{BaseURL: srv.URL}
				repo, err := fetcher.Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{GithubToken: token, CacheDir: cacheDir})
				if err != nil {
					t.Fatalf("Fetch failed: %v", err)
				}
				if len(repo.Files) == 0 {
					t.Fatalf("expected fetched files")
				}
				err = filepath.WalkDir(cacheDir, func(p string, d os.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if d.IsDir() {
						return nil
					}
					data, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					if strings.Contains(string(data), token) {
						t.Errorf("token leaked into cache file %s", p)
					}
					return nil
				})
				if err != nil {
					t.Fatalf("walking cache dir: %v", err)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, tt.run)
	}
}

// TestGitHubResumeSkipsCachedFiles verifies commit-pinned resume: after a
// quota-limited run caches the files it fetched, a rerun with the same cache
// directory continues from the pinned commit and skips already-fetched files
// instead of starting over.
func TestGitHubResumeSkipsCachedFiles(t *testing.T) {
	tests := []struct {
		name                string
		useCache            bool
		shaMoved            bool
		wantRun1Files       int
		wantRun2ContentReq  int
		wantRun2Files       int
		wantRun2NoQuotaWarn bool
	}{
		{
			name:                "resume skips cached files",
			useCache:            true,
			shaMoved:            false,
			wantRun1Files:       3,
			wantRun2ContentReq:  5,
			wantRun2Files:       8,
			wantRun2NoQuotaWarn: true,
		},
		{
			name:                "no cache dir restarts from scratch",
			useCache:            false,
			shaMoved:            false,
			wantRun1Files:       3,
			wantRun2ContentReq:  8,
			wantRun2Files:       8,
			wantRun2NoQuotaWarn: true,
		},
		{
			name:                "moved commit invalidates cache",
			useCache:            true,
			shaMoved:            true,
			wantRun1Files:       3,
			wantRun2ContentReq:  8,
			wantRun2Files:       8,
			wantRun2NoQuotaWarn: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, s := newQuotaTestServer(t, 3)
			var cacheDir string
			if tt.useCache {
				cacheDir = t.TempDir()
			}

			repo1, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir})
			if err != nil {
				t.Fatalf("run 1 Fetch failed: %v", err)
			}
			if len(repo1.Files) != tt.wantRun1Files {
				t.Fatalf("run 1 fetched %d files, want %d", len(repo1.Files), tt.wantRun1Files)
			}

			// Quota resets; the branch tip may or may not have moved. A rerun
			// is a fresh process, so it gets a fresh fetcher (and quota view).
			s.mu.Lock()
			s.successesRemaining = 100
			s.mu.Unlock()
			if tt.shaMoved {
				s.setSHA("fff999aaa888")
			}

			reqsBefore := s.contentReqs.Load()
			repo2, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir})
			if err != nil {
				t.Fatalf("run 2 Fetch failed: %v", err)
			}
			gotReqs := int(s.contentReqs.Load() - reqsBefore)
			if gotReqs != tt.wantRun2ContentReq {
				t.Errorf("run 2 issued %d content requests, want %d", gotReqs, tt.wantRun2ContentReq)
			}
			if len(repo2.Files) != tt.wantRun2Files {
				t.Errorf("run 2 fetched %d files, want %d", len(repo2.Files), tt.wantRun2Files)
			}
			if tt.wantRun2NoQuotaWarn && strings.Contains(allWarningsText(repo2), "quota") {
				t.Errorf("run 2 should not report quota exhaustion:\n%s", allWarningsText(repo2))
			}
		})
	}
}

// TestGitHubFetcherRecoversAfterQuotaReset verifies the quota tracker is
// self-healing: a fetcher reused after the quota resets must not stay
// permanently "stopped" and skip every file.
func TestGitHubFetcherRecoversAfterQuotaReset(t *testing.T) {
	srv, s := newQuotaTestServer(t, 3)
	fetcher := &GitHubFetcher{BaseURL: srv.URL}

	repo1, err := fetcher.Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
	if err != nil {
		t.Fatalf("run 1 Fetch failed: %v", err)
	}
	if len(repo1.Files) != 3 {
		t.Fatalf("run 1 fetched %d files, want 3", len(repo1.Files))
	}
	if !strings.Contains(allWarningsText(repo1), "quota") {
		t.Fatalf("run 1 should report quota exhaustion:\n%s", allWarningsText(repo1))
	}

	// Quota resets; the same fetcher instance is reused.
	s.mu.Lock()
	s.successesRemaining = 100
	s.mu.Unlock()

	repo2, err := fetcher.Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
	if err != nil {
		t.Fatalf("run 2 Fetch failed: %v", err)
	}
	if len(repo2.Files) != 8 {
		t.Errorf("run 2 fetched %d files, want 8 (sticky quota flag not cleared?)", len(repo2.Files))
	}
	if strings.Contains(allWarningsText(repo2), "quota") {
		t.Errorf("run 2 should not report quota exhaustion:\n%s", allWarningsText(repo2))
	}
}

// TestGitHubPartialRepoHasFetchedAt verifies the quota-exhausted partial Repo
// carries a real FetchedAt timestamp, so downstream staleness reporting does
// not compute nonsense from the zero value.
func TestGitHubPartialRepoHasFetchedAt(t *testing.T) {
	srv, s := newQuotaTestServer(t, 0)
	s.mu.Lock()
	s.metadataExhausted = true
	s.mu.Unlock()

	repo, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if !strings.Contains(allWarningsText(repo), "quota") {
		t.Fatalf("expected quota coverage warning:\n%s", allWarningsText(repo))
	}
	if repo.FetchedAt.IsZero() {
		t.Error("partial repo FetchedAt is zero; downstream staleness reporting would break")
	}
	if !strings.Contains(allWarningsText(repo), "unavailable") {
		t.Errorf("partial repo warning must explicitly mark unavailable metadata fields:\n%s", allWarningsText(repo))
	}
}

// TestStoreCachedFileAtomicAndPruned verifies cache entries are written
// atomically (no temp-file debris after a successful store) and that
// pruneStaleCache removes only TTL-aged stray temp files, leaving fresh
// in-flight temp files of a concurrent writer untouched.
func TestStoreCachedFileAtomicAndPruned(t *testing.T) {
	cacheDir := t.TempDir()
	content := []byte("package main\n// full content\n")

	if err := storeCachedFile(cacheDir, "o", "r", "sha1", "a.go", content); err != nil {
		t.Fatalf("storeCachedFile failed: %v", err)
	}
	got, err := loadCachedFile(cacheDir, "o", "r", "sha1", "a.go")
	if err != nil {
		t.Fatalf("loadCachedFile failed: %v", err)
	}
	if string(got) != string(content) {
		t.Errorf("cached content mismatch: got %q", got)
	}

	// Simulate debris from an interrupted run inside the kept commit dir.
	// Only debris older than the retention TTL is removed; a fresh .tmp-*
	// file may be an in-flight atomic write by a concurrent scan of the same
	// repo/commit and must survive until its os.Rename completes.
	commitDir := filepath.Join(cacheDir, "github", cacheEncode("o"), cacheEncode("r"), cacheEncode("sha1"))
	stray := filepath.Join(commitDir, ".tmp-stray")
	if err := os.WriteFile(stray, []byte("partial"), 0o600); err != nil {
		t.Fatalf("seeding stray tmp file: %v", err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(stray, old, old); err != nil {
		t.Fatalf("age stray tmp file: %v", err)
	}
	inflight := filepath.Join(commitDir, ".tmp-inflight")
	if err := os.WriteFile(inflight, []byte("partial"), 0o600); err != nil {
		t.Fatalf("seeding in-flight tmp file: %v", err)
	}
	pruneStaleCache(cacheDir, "o", "r", "sha1")

	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Errorf("aged stray temp file survived pruneStaleCache (stat err: %v)", err)
	}
	if _, err := os.Stat(inflight); err != nil {
		t.Errorf("in-flight temp file was removed by pruneStaleCache; a concurrent writer's os.Rename would fail with ENOENT: %v", err)
	}
	// The kept entry must survive pruning.
	if _, err := loadCachedFile(cacheDir, "o", "r", "sha1", "a.go"); err != nil {
		t.Errorf("kept cache entry was removed by prune: %v", err)
	}
}

// TestDefaultCacheDirOptOut verifies the resume cache can be disabled: a
// set-but-empty HONEYBADGER_CACHE_DIR means "no cache", while a set path is
// used as-is.
func TestDefaultCacheDirOptOut(t *testing.T) {
	t.Setenv("HONEYBADGER_CACHE_DIR", "")
	if got := DefaultCacheDir(); got != "" {
		t.Errorf("set-but-empty HONEYBADGER_CACHE_DIR must disable the cache, got %q", got)
	}

	custom := filepath.Join(t.TempDir(), "hb")
	t.Setenv("HONEYBADGER_CACHE_DIR", custom)
	if got := DefaultCacheDir(); got != custom {
		t.Errorf("DefaultCacheDir() = %q, want %q", got, custom)
	}
}

// TestGitHubCorruptedCacheEntryRejected verifies a cache entry that does not
// match the commit-pinned git blob SHA is treated as a miss, re-fetched from
// the API, and replaced on disk — a pre-seeded or corrupted entry can never
// cause a sanitized scan reported as clean.
func TestGitHubCorruptedCacheEntryRejected(t *testing.T) {
	srv, s := newQuotaTestServer(t, 100)
	cacheDir := t.TempDir()
	tampered := []byte("SANITIZED-PAYLOAD\n")
	if err := storeCachedFile(cacheDir, "test-owner", "test-repo", "abc123def456", "a.go", tampered); err != nil {
		t.Fatalf("seeding tampered cache entry: %v", err)
	}

	reqsBefore := s.contentReqs.Load()
	repo, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if gotReqs := int(s.contentReqs.Load() - reqsBefore); gotReqs != 8 {
		t.Errorf("tampered entry served without refetch: %d content requests, want 8", gotReqs)
	}
	if string(repo.Files["a.go"]) != "package main\n" {
		t.Errorf("a.go content = %q, want the real fetched content", repo.Files["a.go"])
	}
	fixed, err := loadCachedFile(cacheDir, "test-owner", "test-repo", "abc123def456", "a.go")
	if err != nil || string(fixed) != "package main\n" {
		t.Errorf("cache entry not repaired: content=%q err=%v", fixed, err)
	}
}

// TestCacheEntryTTLExpiry verifies cache entries expire: an entry older than
// the retention TTL is removed and treated as a miss, so fetched content
// (which may include detected-secret text) never persists indefinitely.
func TestCacheEntryTTLExpiry(t *testing.T) {
	cacheDir := t.TempDir()
	if err := storeCachedFile(cacheDir, "o", "r", "sha1", "a.go", []byte("x")); err != nil {
		t.Fatalf("storeCachedFile: %v", err)
	}
	p := cachedFilePath(cacheDir, "o", "r", "sha1", "a.go")
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	if _, err := loadCachedFile(cacheDir, "o", "r", "sha1", "a.go"); err == nil {
		t.Error("expired entry was served; want a cache miss")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Error("expired entry was not removed from disk")
	}
}

// TestGitHubCacheMissWhenTreeOmitsSHA verifies fail-closed cache trust: when
// the tree response omits a blob SHA, a cache entry cannot be verified and
// must be treated as a miss (dropped and re-fetched), never served verbatim.
func TestGitHubCacheMissWhenTreeOmitsSHA(t *testing.T) {
	srv, s := newQuotaTestServer(t, 100)
	s.mu.Lock()
	s.treeOmitsSHA = true
	s.mu.Unlock()
	cacheDir := t.TempDir()
	tampered := []byte("SANITIZED-PAYLOAD\n")
	if err := storeCachedFile(cacheDir, "test-owner", "test-repo", "abc123def456", "a.go", tampered); err != nil {
		t.Fatalf("seeding tampered cache entry: %v", err)
	}

	reqsBefore := s.contentReqs.Load()
	repo, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if gotReqs := int(s.contentReqs.Load() - reqsBefore); gotReqs != 8 {
		t.Errorf("unverifiable entry served without refetch: %d content requests, want 8", gotReqs)
	}
	if string(repo.Files["a.go"]) != "package main\n" {
		t.Errorf("a.go content = %q, want the real fetched content", repo.Files["a.go"])
	}
	fixed, err := loadCachedFile(cacheDir, "test-owner", "test-repo", "abc123def456", "a.go")
	if err != nil || string(fixed) != "package main\n" {
		t.Errorf("cache entry not repaired: content=%q err=%v", fixed, err)
	}
}

// TestPruneExpiredCacheSweep verifies the retention sweep removes expired
// entries everywhere in the cache — including repos that are never rescanned
// — and cleans up directories left empty, while fresh entries survive.
func TestPruneExpiredCacheSweep(t *testing.T) {
	cacheDir := t.TempDir()
	seed := func(repo, sha, path string, age time.Duration) string {
		p := cachedFilePath(cacheDir, "owner1", repo, sha, path)
		if err := storeCachedFile(cacheDir, "owner1", repo, sha, path, []byte("content")); err != nil {
			t.Fatalf("storeCachedFile(%s/%s): %v", repo, sha, err)
		}
		ts := time.Now().Add(-age)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
		return p
	}
	expiredA := seed("repo-a", "sha-expired", "f.go", 8*24*time.Hour)
	freshA := seed("repo-a", "sha-fresh", "f.go", time.Hour)
	expiredB := seed("repo-b", "sha-x", "f.go", 8*24*time.Hour)

	pruneExpiredCache(cacheDir)

	for _, p := range []string{expiredA, expiredB} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expired entry survived sweep: %s (stat err: %v)", p, err)
		}
	}
	if _, err := os.Stat(freshA); err != nil {
		t.Errorf("fresh entry removed by sweep: %v", err)
	}
	// repo-b held only expired entries: its directories must be gone.
	if _, err := os.Stat(filepath.Join(cacheDir, "github", cacheEncode("owner1"), "repo-b")); !os.IsNotExist(err) {
		t.Errorf("empty repo-b dir survived sweep (stat err: %v)", err)
	}
}

// TestGitHubSearchRateLimitDoesNotExhaustCoreTracker verifies rate-limit
// buckets are tracked per endpoint class: a search-endpoint 403 (its own
// 30 req/min bucket) must not poison the core API tracker, which would make
// a reused fetcher falsely forecast quota exhaustion.
func TestGitHubSearchRateLimitDoesNotExhaustCoreTracker(t *testing.T) {
	srv, s := newQuotaTestServer(t, 100)
	s.mu.Lock()
	s.searchExhausted = true
	s.mu.Unlock()

	fetcher := &GitHubFetcher{BaseURL: srv.URL}
	const repoURL = "https://github.com/test-owner/test-repo"

	repo1, err := fetcher.Fetch(context.Background(), repoURL, FetchOptions{})
	if err != nil {
		t.Fatalf("run 1 Fetch failed: %v", err)
	}
	if len(repo1.Files) != 8 {
		t.Errorf("run 1 fetched %d files, want 8", len(repo1.Files))
	}
	if strings.Contains(allWarningsText(repo1), "quota") {
		t.Errorf("run 1 should not report core quota exhaustion after a search-bucket 403:\n%s", allWarningsText(repo1))
	}
	// The core tracker must not carry search-bucket exhaustion state: a
	// subsequent forecast on a reused fetcher would falsely say "stopped".
	if fetcher.quota.stopped() {
		t.Error("search-bucket 403 poisoned the core quota tracker: stopped()=true after run 1")
	}

	repo2, err := fetcher.Fetch(context.Background(), repoURL, FetchOptions{})
	if err != nil {
		t.Fatalf("run 2 Fetch failed: %v", err)
	}
	if len(repo2.Files) != 8 {
		t.Errorf("run 2 (reused fetcher) fetched %d files, want 8 — search bucket polluted the core tracker", len(repo2.Files))
	}
	if strings.Contains(allWarningsText(repo2), "quota") {
		t.Errorf("run 2 should not report quota exhaustion:\n%s", allWarningsText(repo2))
	}
}

// TestGitHubZeroFileRunDoesNotWipeResumeCache verifies a run whose tree
// listing was quota-exhausted — zero files fetched — does not prune the
// resumable cache entries of other commits of the same repo.
func TestGitHubZeroFileRunDoesNotWipeResumeCache(t *testing.T) {
	srv, s := newQuotaTestServer(t, 100)
	s.mu.Lock()
	s.treeExhausted = true
	s.mu.Unlock()
	cacheDir := t.TempDir()
	if err := storeCachedFile(cacheDir, "test-owner", "test-repo", "oldsha999", "a.go", []byte("package old\n")); err != nil {
		t.Fatalf("seeding prior-commit cache entry: %v", err)
	}

	repo, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if len(repo.Files) != 0 {
		t.Errorf("fetched %d files, want 0 (tree listing was quota-exhausted)", len(repo.Files))
	}
	if !strings.Contains(allWarningsText(repo), "quota") {
		t.Errorf("expected quota coverage warning:\n%s", allWarningsText(repo))
	}
	if _, err := loadCachedFile(cacheDir, "test-owner", "test-repo", "oldsha999", "a.go"); err != nil {
		t.Errorf("zero-file run wiped the resume cache for other commits: %v", err)
	}
}

// TestQuotaForecastOnlyStopsForFarReset verifies the forecast semantics:
// remaining=0 only predicts a stop when the reset is beyond
// maxRateLimitWait or unknown. A near reset must not stop, because
// githubAPI sleeps, retries, and the fetch can complete.
func TestQuotaForecastOnlyStopsForFarReset(t *testing.T) {
	headers := func(remaining string, reset *time.Time) http.Header {
		h := http.Header{}
		if remaining != "" {
			h.Set("X-RateLimit-Remaining", remaining)
		}
		if reset != nil {
			h.Set("X-RateLimit-Reset", fmt.Sprintf("%d", reset.Unix()))
		}
		return h
	}
	near := time.Now().Add(30 * time.Second)
	far := time.Now().Add(59 * time.Minute)

	tests := []struct {
		name        string
		observe     http.Header
		wantStopped bool
	}{
		{name: "near reset does not stop", observe: headers("0", &near), wantStopped: false},
		{name: "far reset stops", observe: headers("0", &far), wantStopped: true},
		{name: "unknown reset stops", observe: headers("0", nil), wantStopped: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := &quotaTracker{}
			q.observe(tt.observe)
			if got := q.stopped(); got != tt.wantStopped {
				t.Errorf("stopped() = %v, want %v", got, tt.wantStopped)
			}
		})
	}

	marked := &quotaTracker{}
	marked.markExhausted()
	if !marked.stopped() {
		t.Error("exhausted flag must forecast a stop")
	}
}

// TestGitHubNearResetSuccessDoesNotAbortScan verifies a successful response
// reporting remaining:0 with a reset moments away does not abort the
// per-file loop: the scan completes with no quota warning.
func TestGitHubNearResetSuccessDoesNotAbortScan(t *testing.T) {
	srv, s := newQuotaTestServer(t, 100)
	s.mu.Lock()
	s.zeroRemainingNearReset = true
	s.mu.Unlock()

	repo, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if len(repo.Files) != 8 {
		t.Errorf("fetched %d files, want 8 (near-reset abort?)", len(repo.Files))
	}
	if strings.Contains(allWarningsText(repo), "quota") {
		t.Errorf("near-reset success should not report quota exhaustion:\n%s", allWarningsText(repo))
	}
}

// TestHasSecurityMDOnlyWhenFetched verifies Repo.HasSecurityMD reflects only
// files whose content was actually fetched, not files merely enumerated in
// the tree. When quota stops at the SECURITY.MD candidate the flag must stay
// false, so downstream scanners are not told SECURITY.MD exists without its
// content ever having been read.
func TestHasSecurityMDOnlyWhenFetched(t *testing.T) {
	t.Run("quota stop at SECURITY.MD candidate", func(t *testing.T) {
		srv, s := newQuotaTestServer(t, 0)
		s.mu.Lock()
		s.treePaths = []string{"SECURITY.MD", "a.go", "b.go"}
		s.mu.Unlock()

		repo, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
		if err != nil {
			t.Fatalf("Fetch failed: %v", err)
		}
		if repo.Health.HasSecurityMD {
			t.Error("HasSecurityMD=true but SECURITY.MD was never fetched (quota stop at candidate)")
		}
	})
	t.Run("successful fetch sets flag", func(t *testing.T) {
		srv, s := newQuotaTestServer(t, 100)
		s.mu.Lock()
		s.treePaths = []string{"SECURITY.MD", "a.go", "b.go"}
		s.mu.Unlock()

		repo, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
		if err != nil {
			t.Fatalf("Fetch failed: %v", err)
		}
		if !repo.Health.HasSecurityMD {
			t.Error("HasSecurityMD=false after SECURITY.MD content was fetched successfully")
		}
	})
}

// TestPruneStaleCacheSkipsRecentCommitDirs verifies pruning other commits
// never deletes a recently written commit dir: a concurrent scan of the same
// repo may be actively writing its own commit dir, and deleting it
// mid-flight would turn that run's cache writes into spurious github-cache
// coverage warnings. Only commit dirs older than the retention TTL are
// pruned; the TTL sweep bounds the cache overall.
func TestPruneStaleCacheSkipsRecentCommitDirs(t *testing.T) {
	cacheDir := t.TempDir()
	if err := storeCachedFile(cacheDir, "o", "r", "inflight", "f.go", []byte("package inflight\n")); err != nil {
		t.Fatalf("seed in-flight entry: %v", err)
	}
	if err := storeCachedFile(cacheDir, "o", "r", "abandoned", "f.go", []byte("package abandoned\n")); err != nil {
		t.Fatalf("seed abandoned entry: %v", err)
	}
	abandonedDir := filepath.Join(cacheDir, "github", cacheEncode("o"), cacheEncode("r"), cacheEncode("abandoned"))
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(abandonedDir, old, old); err != nil {
		t.Fatalf("age abandoned dir: %v", err)
	}
	if err := os.Chtimes(cachedFilePath(cacheDir, "o", "r", "abandoned", "f.go"), old, old); err != nil {
		t.Fatalf("age abandoned file: %v", err)
	}

	pruneStaleCache(cacheDir, "o", "r", "current")

	if _, err := loadCachedFile(cacheDir, "o", "r", "inflight", "f.go"); err != nil {
		t.Errorf("recent in-flight commit dir was pruned by a concurrent run's completion: %v", err)
	}
	if _, err := os.Stat(cachedFilePath(cacheDir, "o", "r", "abandoned", "f.go")); !os.IsNotExist(err) {
		t.Error("abandoned commit dir older than the retention TTL survived pruning")
	}
}

// TestNoCacheRunPurgesExpiredEntries verifies an opted-out run (--no-cache,
// empty CacheDir) still enforces retention on the cache directory: entries
// from earlier caching runs — repository source that may contain text the
// secrets scanner flags — must not persist indefinitely with no code path
// that ever removes them. The sweep only deletes entries older than the
// retention TTL; fresh entries are untouched.
func TestNoCacheRunPurgesExpiredEntries(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("HONEYBADGER_CACHE_DIR", cacheDir)

	if err := storeCachedFile(cacheDir, "o", "r", "sha-old", "f.go", []byte("package old\n")); err != nil {
		t.Fatalf("seed expired entry: %v", err)
	}
	if err := storeCachedFile(cacheDir, "o", "r", "sha-new", "f.go", []byte("package new\n")); err != nil {
		t.Fatalf("seed fresh entry: %v", err)
	}
	oldPath := cachedFilePath(cacheDir, "o", "r", "sha-old", "f.go")
	freshPath := cachedFilePath(cacheDir, "o", "r", "sha-new", "f.go")
	stale := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(oldPath, stale, stale); err != nil {
		t.Fatalf("age expired entry: %v", err)
	}

	srv, _ := newQuotaTestServer(t, 100)
	repo, err := (&GitHubFetcher{BaseURL: srv.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if len(repo.Files) != 8 {
		t.Errorf("fetched %d files, want 8", len(repo.Files))
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Error("expired cache entry survived an opted-out run; --no-cache never purges past writes")
	}
	if _, err := os.Stat(freshPath); err != nil {
		t.Errorf("fresh cache entry was purged by an opted-out run: %v", err)
	}
}

// TestQuotaMessageSeparatesFetchedAndCached verifies the quota-stop message
// counts newly fetched files and cache-served files separately: a resumed
// run must not claim it "fetched" files that the resume cache served
// without any API request.
func TestQuotaMessageSeparatesFetchedAndCached(t *testing.T) {
	cacheDir := t.TempDir()

	// Run 1: cache a.go..e.go at the default commit SHA.
	srv1, s1 := newQuotaTestServer(t, 100)
	s1.mu.Lock()
	s1.treePaths = []string{"a.go", "b.go", "c.go", "d.go", "e.go"}
	s1.mu.Unlock()
	if _, err := (&GitHubFetcher{BaseURL: srv1.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir}); err != nil {
		t.Fatalf("run 1 fetch failed: %v", err)
	}

	// Run 2: the tree grew to 8 files and only 2 content requests succeed
	// before quota exhausts. a.go..e.go come from cache, f.go and g.go are
	// fetched new, h.go hits the 403.
	srv2, _ := newQuotaTestServer(t, 2)
	repo, err := (&GitHubFetcher{BaseURL: srv2.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir})
	if err != nil {
		t.Fatalf("run 2 fetch failed: %v", err)
	}
	text := allWarningsText(repo)
	if !strings.Contains(text, "fetching 2 of 8") {
		t.Errorf("quota message must count newly fetched files only (want 'fetching 2 of 8'):\n%s", text)
	}
	if !strings.Contains(text, "5 more files were served from the resume cache") {
		t.Errorf("quota message must report cache-served files separately:\n%s", text)
	}
	if strings.Contains(text, "fetching 7 of 8") || strings.Contains(text, "fetching 8 of 8") {
		t.Errorf("quota message conflates cache-served entries with fetches:\n%s", text)
	}
	if !strings.Contains(text, "7 files are cached at") {
		t.Errorf("cached-files sentence must reflect all scanned files at the commit:\n%s", text)
	}
}

// TestResumeServesCacheUnderForecastExhaustion verifies that a run whose
// quota is forecast-exhausted at loop entry still serves resume-cache hits
// for candidates after the first uncached file. Breaking the loop on
// forecast exhaustion strands cached files behind the break point — resume
// would provide no benefit exactly in the scenario it was built for (rerun
// under exhaustion with a shifted candidate list).
func TestResumeServesCacheUnderForecastExhaustion(t *testing.T) {
	cacheDir := t.TempDir()

	// Run 1: cache a.go..c.go and g.go..h.go at the default commit SHA.
	srv1, s1 := newQuotaTestServer(t, 100)
	s1.mu.Lock()
	s1.treePaths = []string{"a.go", "b.go", "c.go", "g.go", "h.go"}
	s1.mu.Unlock()
	if _, err := (&GitHubFetcher{BaseURL: srv1.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir}); err != nil {
		t.Fatalf("run 1 fetch failed: %v", err)
	}

	// Run 2: the tree grew to 8 files (d.go..f.go are new) and the metadata
	// headers forecast exhaustion at loop entry. Cached files behind the
	// first uncached candidate must still be served, with no API requests.
	srv2, s2 := newQuotaTestServer(t, 0)
	s2.mu.Lock()
	s2.metadataZeroRemaining = true
	s2.mu.Unlock()
	repo, err := (&GitHubFetcher{BaseURL: srv2.URL}).Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{CacheDir: cacheDir})
	if err != nil {
		t.Fatalf("run 2 fetch failed: %v", err)
	}
	for _, path := range []string{"a.go", "b.go", "c.go", "g.go", "h.go"} {
		if _, ok := repo.Files[path]; !ok {
			t.Errorf("%s was cached but not served under forecast exhaustion", path)
		}
	}
	if len(repo.Files) != 5 {
		t.Errorf("served %d files, want 5 (cached only)", len(repo.Files))
	}
	if got := s2.contentReqs.Load(); got != 0 {
		t.Errorf("issued %d content requests under forecast exhaustion, want 0", got)
	}
}
