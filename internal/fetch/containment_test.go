package fetch

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
)

// fakeSecret builds a fixture secret at runtime so scanners and push
// protection never see a literal credential in source.
func fakeSecret() string {
	parts := []string{"hk_live_", "5f2a", "c81d", "94be", "77a0", "e35c", "1d92"}
	s := ""
	for _, p := range parts {
		s += p
	}
	return s
}

func utf16LEBOM(s string) []byte {
	return utf16BOM(s, binary.LittleEndian)
}

func utf16BEBOM(s string) []byte {
	return utf16BOM(s, binary.BigEndian)
}

func utf16BOM(s string, order binary.ByteOrder) []byte {
	var bom []byte
	if order == binary.LittleEndian {
		bom = []byte{0xFF, 0xFE}
	} else {
		bom = []byte{0xFE, 0xFF}
	}
	out := append([]byte{}, bom...)
	for _, r := range utf16.Encode([]rune(s)) {
		var u2 [2]byte
		order.PutUint16(u2[:], r)
		out = append(out, u2[:]...)
	}
	return out
}

func serveTarGz(t *testing.T, data []byte, calls *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		w.Header().Set("Content-Type", "application/gzip")
		w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// --- Finding #4: SubPath containment and symlink escape ---

func TestLocalFetcherSubPathTraversalRejected(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "sub", "inner.go"), []byte("package sub\n"), 0644); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(tmp, "outside.txt")
	if err := os.WriteFile(secretFile, []byte(fakeSecret()), 0644); err != nil {
		t.Fatal(err)
	}

	fetcher := &LocalFetcher{}
	for _, sub := range []string{"../", "../../etc", "../repo/../outside.txt"} {
		repo, err := fetcher.Fetch(context.Background(), repoDir, FetchOptions{SubPath: sub})
		if err == nil {
			t.Errorf("SubPath %q: expected rejection, got success with %d files (keys: %v)", sub, len(repo.Files), fileKeys(repo.Files))
			continue
		}
		if !strings.Contains(err.Error(), "escapes") {
			t.Errorf("SubPath %q: error %q does not mention escape", sub, err)
		}
	}
}

func TestLocalFetcherSymlinkEscapeSkipped(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(tmp, "outside.txt")
	if err := os.WriteFile(secretFile, []byte(fakeSecret()), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(repoDir, "link.txt")); err != nil {
		t.Fatal(err)
	}

	repo, err := (&LocalFetcher{}).Fetch(context.Background(), repoDir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if _, ok := repo.Files["main.go"]; !ok {
		t.Error("Files missing main.go")
	}
	if content, ok := repo.Files["link.txt"]; ok {
		t.Errorf("escaping symlink was read with host permissions; content %q leaked into findings", string(content))
	}
}

// --- Finding #6: tarball destination policy (SSRF) ---

func TestTarballFetcherBlocksPrivateDestinationByDefault(t *testing.T) {
	var calls int32
	srv := serveTarGz(t, buildTarGz(t, [][2]string{{"note.txt", "hello\n"}}), &calls)

	_, err := (&TarballFetcher{}).Fetch(context.Background(), srv.URL+"/archive.tar.gz", FetchOptions{})
	if err == nil {
		t.Fatal("expected private destination to be blocked by default policy")
	}
	if !strings.Contains(err.Error(), "blocked") {
		t.Errorf("error %q does not report a policy block", err)
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Errorf("blocked request reached the server %d time(s)", got)
	}
}

func TestTarballFetcherAllowedCIDRPermitsLoopback(t *testing.T) {
	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.0/8")
	var calls int32
	srv := serveTarGz(t, buildTarGz(t, [][2]string{{"note.txt", "hello\n"}}), &calls)

	repo, err := (&TarballFetcher{}).Fetch(context.Background(), srv.URL+"/archive.tar.gz", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch with explicit allow-CIDR failed: %v", err)
	}
	if string(repo.Files["note.txt"]) != "hello\n" {
		t.Errorf("note.txt = %q, want %q", string(repo.Files["note.txt"]), "hello\n")
	}
}

func TestTarballFetcherRedirectToDisallowedInternalBlocked(t *testing.T) {
	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.1/32")

	var internalCalls int32
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2 on this host: %v", err)
	}
	inner := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&internalCalls, 1)
		w.Write(buildTarGz(t, [][2]string{{"note.txt", "internal\n"}}))
	}))
	inner.Listener = ln
	inner.Start()
	t.Cleanup(inner.Close)

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inner.URL+"/archive.tar.gz", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	_, err = (&TarballFetcher{}).Fetch(context.Background(), redirector.URL+"/archive.tar.gz", FetchOptions{})
	if err == nil {
		t.Fatal("redirect to disallowed internal address was followed")
	}
	if !strings.Contains(err.Error(), "blocked") {
		t.Errorf("error %q does not report a policy block", err)
	}
	if got := atomic.LoadInt32(&internalCalls); got != 0 {
		t.Errorf("redirect target received %d request(s)", got)
	}
}

// --- Finding #7: archive size / entry budgets ---

func TestTarballFetcherDownloadCap(t *testing.T) {
	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.0/8")
	t.Setenv("HONEYBADGER_MAX_ARCHIVE_BYTES", "64")
	var calls int32
	big := bytes.Repeat([]byte("x"), 4096)
	srv := serveTarGz(t, buildTarGz(t, [][2]string{{"big.txt", string(big)}}), &calls)

	_, err := (&TarballFetcher{}).Fetch(context.Background(), srv.URL+"/archive.tar.gz", FetchOptions{})
	if err == nil {
		t.Fatal("oversized download succeeded; cap not enforced")
	}
	if !strings.Contains(err.Error(), "download") || !strings.Contains(err.Error(), "limit") {
		t.Errorf("error %q does not report an honest download-limit breach", err)
	}
}

func TestTarballFetcherExpandedCap(t *testing.T) {
	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.0/8")
	t.Setenv("HONEYBADGER_MAX_EXPANDED_BYTES", "100")
	var calls int32
	expanded := bytes.Repeat([]byte("y"), 5000)
	srv := serveTarGz(t, buildTarGz(t, [][2]string{{"expanded.txt", string(expanded)}}), &calls)

	_, err := (&TarballFetcher{}).Fetch(context.Background(), srv.URL+"/archive.tar.gz", FetchOptions{})
	if err == nil {
		t.Fatal("oversized expanded content succeeded; cap not enforced")
	}
	if !strings.Contains(err.Error(), "total limit") {
		t.Errorf("error %q does not report an honest expanded-limit breach", err)
	}
}

func TestTarballFetcherEntryCountCap(t *testing.T) {
	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.0/8")
	t.Setenv("HONEYBADGER_MAX_ARCHIVE_ENTRIES", "2")
	var calls int32
	entries := make([][2]string, 0, 5)
	for i := 0; i < 5; i++ {
		entries = append(entries, [2]string{fmt.Sprintf("f%d.txt", i), "data\n"})
	}
	srv := serveTarGz(t, buildTarGz(t, entries), &calls)

	_, err := (&TarballFetcher{}).Fetch(context.Background(), srv.URL+"/archive.tar.gz", FetchOptions{})
	if err == nil {
		t.Fatal("archive with too many entries succeeded; entry cap not enforced")
	}
	if !strings.Contains(err.Error(), "entr") || !strings.Contains(err.Error(), "limit") {
		t.Errorf("error %q does not report an honest entry-limit breach", err)
	}
}

// --- Finding #12: encoding:none raw fallback + UTF-16 BOM text ---

func TestGitHubFetcherEncodingNoneRawFallback(t *testing.T) {
	rawContent := []byte("package main\n\nfunc main() {}\n")

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/test-owner/test-repo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"default_branch": "main",
			"created_at":     time.Now().AddDate(-1, 0, 0).Format(time.RFC3339),
			"pushed_at":      time.Now().AddDate(0, 0, -1).Format(time.RFC3339),
		})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/git/trees/main", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"tree": []map[string]string{{"path": "big.txt", "type": "blob"}},
		})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/contents/", func(w http.ResponseWriter, r *http.Request) {
		switch accept := r.Header.Get("Accept"); {
		case accept == "application/vnd.github.raw+json":
			w.Write(rawContent)
		case strings.Contains(accept, "raw"):
			// The fetcher must request the documented raw+json media type;
			// a bare or unknown raw type must fail as the real API does.
			http.Error(w, `{"message":"Not Acceptable"}`, http.StatusNotAcceptable)
		default:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"encoding": "none"})
		}
	})
	mux.HandleFunc("/repos/test-owner/test-repo/contributors", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/search/issues", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"items": []}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	fetcher := &GitHubFetcher{BaseURL: srv.URL}
	repo, err := fetcher.Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if got := string(repo.Files["big.txt"]); got != string(rawContent) {
		t.Errorf("big.txt = %q, want raw fallback content %q (coverage warnings: %+v)", got, string(rawContent), repo.CoverageWarnings)
	}
}

func TestGitHubFetcherRawFallbackBoundedBySizeCap(t *testing.T) {
	t.Setenv("HONEYBADGER_MAX_FILE_BYTES", "10")

	rawContent := bytes.Repeat([]byte("z"), 100)
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/test-owner/test-repo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"default_branch": "main",
			"created_at":     time.Now().AddDate(-1, 0, 0).Format(time.RFC3339),
			"pushed_at":      time.Now().AddDate(0, 0, -1).Format(time.RFC3339),
		})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/git/trees/main", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"tree": []map[string]string{{"path": "big.txt", "type": "blob"}},
		})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/contents/", func(w http.ResponseWriter, r *http.Request) {
		switch accept := r.Header.Get("Accept"); {
		case accept == "application/vnd.github.raw+json":
			w.Write(rawContent)
		case strings.Contains(accept, "raw"):
			// The fetcher must request the documented raw+json media type;
			// a bare or unknown raw type must fail as the real API does.
			http.Error(w, `{"message":"Not Acceptable"}`, http.StatusNotAcceptable)
		default:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"encoding": "none"})
		}
	})
	mux.HandleFunc("/repos/test-owner/test-repo/contributors", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/search/issues", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"items": []}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	fetcher := &GitHubFetcher{BaseURL: srv.URL}
	repo, err := fetcher.Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if _, ok := repo.Files["big.txt"]; ok {
		t.Error("oversized raw fallback content was not rejected by the size cap")
	}
	highWarn := false
	for _, cw := range repo.CoverageWarnings {
		if cw.Severity == "HIGH" && strings.Contains(cw.Message, "size cap") {
			highWarn = true
		}
	}
	if !highWarn {
		t.Errorf("expected HIGH size-cap coverage warning, got %+v", repo.CoverageWarnings)
	}
}

func TestGitHubFetcherUnexpectedEncodingFailsFast(t *testing.T) {
	var rawRequests int32
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/test-owner/test-repo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"default_branch": "main",
			"created_at":     time.Now().AddDate(-1, 0, 0).Format(time.RFC3339),
			"pushed_at":      time.Now().AddDate(0, 0, -1).Format(time.RFC3339),
		})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/git/trees/main", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"tree": []map[string]string{{"path": "big.txt", "type": "blob"}},
		})
	})
	mux.HandleFunc("/repos/test-owner/test-repo/contents/", func(w http.ResponseWriter, r *http.Request) {
		switch accept := r.Header.Get("Accept"); {
		case accept == "application/vnd.github.raw+json":
			atomic.AddInt32(&rawRequests, 1)
			w.Write([]byte("package main\n"))
		case strings.Contains(accept, "raw"):
			http.Error(w, `{"message":"Not Acceptable"}`, http.StatusNotAcceptable)
		default:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"encoding": "utf-8"})
		}
	})
	mux.HandleFunc("/repos/test-owner/test-repo/contributors", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/search/issues", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"items": []}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	fetcher := &GitHubFetcher{BaseURL: srv.URL}
	repo, err := fetcher.Fetch(context.Background(), "https://github.com/test-owner/test-repo", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if _, ok := repo.Files["big.txt"]; ok {
		t.Error("file with unexpected encoding was fetched; want fail-fast")
	}
	if got := atomic.LoadInt32(&rawRequests); got != 0 {
		t.Errorf("raw endpoint probed %d time(s) for an unexpected encoding; want 0", got)
	}
	mediumWarn := false
	for _, cw := range repo.CoverageWarnings {
		if cw.Severity == "MEDIUM" && strings.Contains(cw.Message, "unexpected content encoding") {
			mediumWarn = true
		}
	}
	if !mediumWarn {
		t.Errorf("expected MEDIUM coverage warning mentioning the unexpected encoding, got %+v", repo.CoverageWarnings)
	}
}

func TestLocalFetcherGitRefSymlinkAndTraversalNotRead(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	gitDir := filepath.Join(repoDir, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "refs", "heads"), 0755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(tmp, "outside.txt")
	if err := os.WriteFile(secretFile, []byte(fakeSecret()), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// A symlink planted at the legit ref path must not be followed with
	// host permissions when reading the SHA.
	if err := os.Symlink(secretFile, filepath.Join(gitDir, "refs", "heads", "main")); err != nil {
		t.Fatal(err)
	}
	repo, err := (&LocalFetcher{}).Fetch(context.Background(), repoDir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch with symlinked git ref failed: %v", err)
	}
	if repo.SHA != "" {
		t.Errorf("SHA %q was read through a symlink planted at the git ref path", repo.SHA)
	}

	// A parent-relative ref must stay rejected lexically as well.
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: ../../outside.txt\n"), 0644); err != nil {
		t.Fatal(err)
	}
	repo, err = (&LocalFetcher{}).Fetch(context.Background(), repoDir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch with traversing git ref failed: %v", err)
	}
	if repo.SHA != "" {
		t.Errorf("SHA %q was read through a parent-relative git ref", repo.SHA)
	}

	// A genuine ref file inside .git is still read.
	if err := os.Remove(filepath.Join(gitDir, "HEAD")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(gitDir, "refs", "heads", "main")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "refs", "heads", "main"), []byte("abc123def456\n"), 0644); err != nil {
		t.Fatal(err)
	}
	repo, err = (&LocalFetcher{}).Fetch(context.Background(), repoDir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch with genuine git ref failed: %v", err)
	}
	if repo.SHA != "abc123def456" {
		t.Errorf("SHA = %q, want %q", repo.SHA, "abc123def456")
	}
}

func TestLocalFetcherUTF16BOMTextScanned(t *testing.T) {
	tmp := t.TempDir()
	secret := fakeSecret()
	content := "api_key = \"" + secret + "\"\n"
	if err := os.WriteFile(filepath.Join(tmp, "utf16le.txt"), utf16LEBOM(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "utf16be.txt"), utf16BEBOM(content), 0644); err != nil {
		t.Fatal(err)
	}

	repo, err := (&LocalFetcher{}).Fetch(context.Background(), tmp, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	for _, name := range []string{"utf16le.txt", "utf16be.txt"} {
		got, ok := repo.Files[name]
		if !ok {
			t.Errorf("%s was silently classified binary and omitted from the scan", name)
			continue
		}
		if string(got) != content {
			t.Errorf("%s decoded to %q, want %q", name, string(got), content)
		}
	}
}

func TestTarballUTF16BOMTextScanned(t *testing.T) {
	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.0/8")
	secret := fakeSecret()
	content := "token = \"" + secret + "\"\n"
	entries := [][2]string{
		{"utf16le.txt", string(utf16LEBOM(content))},
		{"utf16be.txt", string(utf16BEBOM(content))},
	}
	var calls int32
	srv := serveTarGz(t, buildTarGz(t, entries), &calls)

	repo, err := (&TarballFetcher{}).Fetch(context.Background(), srv.URL+"/archive.tar.gz", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	for _, name := range []string{"utf16le.txt", "utf16be.txt"} {
		got, ok := repo.Files[name]
		if !ok {
			t.Errorf("archived %s was silently classified binary and omitted from the scan", name)
			continue
		}
		if string(got) != content {
			t.Errorf("archived %s decoded to %q, want %q", name, string(got), content)
		}
	}
}

// utf32LEBOM builds a UTF-32LE-encoded file: the four-byte BOM FF FE 00 00
// followed by little-endian code points. Its first two bytes collide with
// the UTF-16LE BOM, which must not route it into the UTF-16 transcoder.
func utf32LEBOM(s string) []byte {
	data := []byte{0xFF, 0xFE, 0x00, 0x00}
	for _, r := range s {
		data = append(data, byte(r), 0, 0, 0)
	}
	return data
}

func TestUTF32BOMFileStaysBinary(t *testing.T) {
	content := string(utf32LEBOM("token = \"abc\"\n"))

	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "utf32le.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	repo, err := (&LocalFetcher{}).Fetch(context.Background(), tmp, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if got, ok := repo.Files["utf32le.txt"]; ok {
		t.Errorf("UTF-32LE BOM file was transcoded as UTF-16 to %q, want binary skip", string(got))
	}

	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.0/8")
	var calls int32
	srv := serveTarGz(t, buildTarGz(t, [][2]string{{"utf32le.txt", content}}), &calls)
	repo, err = (&TarballFetcher{}).Fetch(context.Background(), srv.URL+"/archive.tar.gz", FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if got, ok := repo.Files["utf32le.txt"]; ok {
		t.Errorf("archived UTF-32LE BOM file was transcoded as UTF-16 to %q, want binary skip", string(got))
	}
}

func TestValidatedDialAddrsPolicy(t *testing.T) {
	if _, err := validatedDialAddrs("127.0.0.1", "80"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected blocked error by default, got %v", err)
	}
	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.1/32")
	addrs, err := validatedDialAddrs("127.0.0.1", "80")
	if err != nil {
		t.Fatalf("validatedDialAddrs: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != "127.0.0.1:80" {
		t.Fatalf("addrs = %v, want [127.0.0.1:80]", addrs)
	}
}

func TestDialEachFallsBackAcrossAddresses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind loopback: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialEach(context.Background(), dialer.DialContext, "tcp",
		[]string{"127.0.0.2:" + port, ln.Addr().String()})
	if err != nil {
		t.Fatalf("dialEach did not fall back to the reachable address: %v", err)
	}
	conn.Close()
	if _, err := dialEach(context.Background(), dialer.DialContext, "tcp",
		[]string{"127.0.0.2:" + port, "127.0.0.3:" + port}); err == nil {
		t.Fatal("expected error when every address refuses the connection")
	}
}

func TestLocalFetcherRelativeRepoPathSubPathAccepted(t *testing.T) {
	tmp := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(tmp, "repo", "sub")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "inner.go"), []byte("package sub\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(origWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	repo, err := (&LocalFetcher{}).Fetch(context.Background(), "./repo", FetchOptions{SubPath: "sub"})
	if err != nil {
		t.Fatalf("legitimate SubPath scan of a relative repo path was rejected: %v", err)
	}
	for k := range repo.Files {
		if strings.HasSuffix(k, "inner.go") {
			return
		}
	}
	t.Errorf("expected inner.go among scanned files, keys: %v", fileKeys(repo.Files))
}
