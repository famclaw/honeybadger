package fetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommonRoot(t *testing.T) {
	tests := []struct {
		name  string
		names []string
		want  string
	}{
		{"empty", nil, ""},
		{"single file at root", []string{"main.go"}, ""},
		{"single root stripped", []string{"dir/a.txt", "dir/sub/b.txt"}, "dir/"},
		{"multi root tie kept", []string{"a/one.txt", "b/two.txt"}, ""},
		{"root-level file vetoes stripping", []string{"repo-main/a.txt", "repo-main/b.txt", ".gitattributes"}, ""},
		{"mixed roots not stripped", []string{"a/one.txt", "a/two.txt", "b/three.txt"}, ""},
		{"dotdot root not stripped", []string{"../a.txt", "../b.txt"}, ""},
		{"dot root not stripped", []string{"./a.txt", "./b.txt"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := commonRoot(tt.names); got != tt.want {
				t.Errorf("commonRoot(%q) = %q, want %q", tt.names, got, tt.want)
			}
		})
	}
}

func TestIndexArchiveEntries_CommonRootStripped(t *testing.T) {
	entries := []archiveEntry{
		{name: "repo-main/README.md", content: []byte("hello")},
		{name: "repo-main/src/app.go", content: []byte("package app")},
	}
	files, _, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if _, ok := files["README.md"]; !ok {
		t.Errorf("common root not stripped; keys = %v", keysOf(files))
	}
	if _, ok := files["src/app.go"]; !ok {
		t.Errorf("nested path not stripped; keys = %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_MultiRootNoCollapse(t *testing.T) {
	// Distinct top-level directories must stay distinct: stripping only a
	// per-entry first component would collapse both onto "f.txt".
	entries := []archiveEntry{
		{name: "alpha/f.txt", content: []byte("alpha content")},
		{name: "beta/f.txt", content: []byte("beta content")},
	}
	files, _, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("multi-root entries collapsed; got %d files: %v", len(files), keysOf(files))
	}
	if string(files["alpha/f.txt"]) != "alpha content" || string(files["beta/f.txt"]) != "beta content" {
		t.Errorf("multi-root content mismatch: %q / %q", files["alpha/f.txt"], files["beta/f.txt"])
	}
}

func TestIndexArchiveEntries_CollisionDifferentContentRejected(t *testing.T) {
	entries := []archiveEntry{
		{name: "same/f.txt", content: []byte("first")},
		{name: "same/f.txt", content: []byte("second")},
	}
	if _, _, err := indexArchiveEntries(entries, ""); err == nil {
		t.Fatal("collision with different content was accepted; want hard error")
	}
}

func TestIndexArchiveEntries_IdenticalDuplicateDeduplicated(t *testing.T) {
	entries := []archiveEntry{
		{name: "same/f.txt", content: []byte("identical")},
		{name: "same/f.txt", content: []byte("identical")},
	}
	files, _, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("identical duplicates must deduplicate, got error: %v", err)
	}
	if len(files) != 1 {
		t.Errorf("want 1 deduplicated file, got %d: %v", len(files), keysOf(files))
	}
}

func TestIndexArchiveEntries_SubPathFilter(t *testing.T) {
	entries := []archiveEntry{
		{name: "repo-main/sub/a.txt", content: []byte("in")},
		{name: "repo-main/other/b.txt", content: []byte("out")},
	}
	files, _, err := indexArchiveEntries(entries, "sub/")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if _, ok := files["sub/a.txt"]; !ok {
		t.Errorf("subPath entry missing; keys = %v", keysOf(files))
	}
	if _, ok := files["sub/other/b.txt"]; ok || len(files) != 1 {
		t.Errorf("subPath filter leaked entries: %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_DotPrefixedNormalized(t *testing.T) {
	entries := []archiveEntry{
		{name: "./dir/a.txt", content: []byte("a")},
		{name: "./dir/b.txt", content: []byte("b")},
	}
	files, _, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	// "./" is normalized away, then the common root "dir/" is stripped
	// exactly as for a non-prefixed single-root archive.
	if _, ok := files["a.txt"]; !ok {
		t.Errorf("./ prefix not normalized; keys = %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_StrayRootEntryVetoesStripping(t *testing.T) {
	// A root-level entry (even a dotfile like .gitattributes) is evidence the
	// archive has no wrapper root, so stripping is vetoed archive-wide:
	// wrapper-ish paths keep their stored prefix and no flat key is created.
	entries := []archiveEntry{
		{name: "repo-main/README.md", content: []byte("hello")},
		{name: "repo-main/src/app.go", content: []byte("package app")},
		{name: ".gitattributes", content: []byte("*.md text")},
	}
	files, scope, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if _, ok := files["repo-main/README.md"]; !ok {
		t.Errorf("stripping was not vetoed; keys = %v", keysOf(files))
	}
	if _, ok := files["repo-main/src/app.go"]; !ok {
		t.Errorf("nested path lost; keys = %v", keysOf(files))
	}
	if _, ok := files[".gitattributes"]; !ok {
		t.Errorf("root-level entry lost; keys = %v", keysOf(files))
	}
	if _, ok := files["README.md"]; ok {
		t.Errorf("flat key created despite veto; keys = %v", keysOf(files))
	}
	if scope.selected != 3 || scope.entries != 3 {
		t.Errorf("scope = %+v, want selected=3 entries=3", scope)
	}
}

func TestIndexArchiveEntries_SubPathMatchesWrapperFormWhenStrayVetoesStripping(t *testing.T) {
	// A stray root-level entry vetoes stripping, so keys would keep their
	// stored prefix. A SubPath written against the wrapper-relative layout
	// must still select the entry it names: matching only the stripped form
	// degraded a clean --path sub/ scan to the archive-empty warning. The
	// selection's view is also the keying view: the entry is indexed under
	// its wrapper-relative key, so path-anchored consumers match.
	entries := []archiveEntry{
		{name: "repo-main/sub/a.txt", content: []byte("in")},
		{name: "repo-main/other/b.txt", content: []byte("out")},
		{name: ".gitattributes", content: []byte("*.md text")},
	}
	files, scope, err := indexArchiveEntries(entries, "sub/")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if scope.selected != 1 {
		t.Errorf("scope = %+v, want selected=1", scope)
	}
	if _, ok := files["sub/a.txt"]; !ok {
		t.Errorf("wrapper-form selection missing wrapper-relative key sub/a.txt; keys = %v", keysOf(files))
	}
	if _, ok := files["repo-main/sub/a.txt"]; ok {
		t.Errorf("stored key kept despite wrapper-form selection; keys = %v", keysOf(files))
	}
	if len(files) != 1 {
		t.Errorf("subPath filter leaked entries: %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_SubPathMatchesStoredFormWhenStrayVetoesStripping(t *testing.T) {
	// A SubPath written against the stored layout keeps selecting the entry
	// and keying it under its stored path: the keying view follows the form
	// the selection was written against, and the stray veto still prevents
	// any flat key from being created.
	entries := []archiveEntry{
		{name: "repo-main/sub/a.txt", content: []byte("in")},
		{name: "repo-main/other/b.txt", content: []byte("out")},
		{name: ".gitattributes", content: []byte("*.md text")},
	}
	files, scope, err := indexArchiveEntries(entries, "repo-main/sub/")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if scope.selected != 1 {
		t.Errorf("scope = %+v, want selected=1", scope)
	}
	if _, ok := files["repo-main/sub/a.txt"]; !ok {
		t.Errorf("stored-form selection missing repo-main/sub/a.txt; keys = %v", keysOf(files))
	}
	if len(files) != 1 {
		t.Errorf("subPath filter leaked entries: %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_StoredViewSelectionDoesNotCollideWithWrapperForm(t *testing.T) {
	// A stored-form selection must never re-key a wrapper-form match onto a
	// key another entry already occupies: re-keying landed two entries on
	// one map path, and the collision guard then rejected the whole archive
	// with a hard error. The selection's view is disambiguated before keying
	// — when anything matches stored, wrapper-form matches keep their stored
	// keys — so both entries stay scannable instead of degrading to an error.
	entries := []archiveEntry{
		{name: "repo-main/sub/a.txt", content: []byte("plain")},
		{name: "repo-main/repo-main/sub/a.txt", content: []byte("nested")},
		{name: ".gitattributes", content: []byte("*.md text")},
	}
	files, scope, err := indexArchiveEntries(entries, "repo-main/sub/")
	if err != nil {
		t.Fatalf("stored-view selection hard-errored instead of degrading: %v", err)
	}
	if scope.selected != 2 {
		t.Errorf("scope = %+v, want selected=2", scope)
	}
	if string(files["repo-main/sub/a.txt"]) != "plain" {
		t.Errorf("stored-form entry missing or overwritten; keys = %v", keysOf(files))
	}
	if string(files["repo-main/repo-main/sub/a.txt"]) != "nested" {
		t.Errorf("wrapper-form entry lost under stored view; keys = %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_SubPathMatchesStoredFormOfStrippedArchive(t *testing.T) {
	// With stripping in effect the selection may also be written against
	// the stored layout: the entry is selected and indexed under its
	// wrapper-relative key.
	entries := []archiveEntry{
		{name: "repo-main/sub/a.txt", content: []byte("in")},
		{name: "repo-main/other/b.txt", content: []byte("out")},
	}
	files, scope, err := indexArchiveEntries(entries, "repo-main/sub/")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if scope.selected != 1 {
		t.Errorf("scope = %+v, want selected=1", scope)
	}
	if _, ok := files["sub/a.txt"]; !ok {
		t.Errorf("stored-form selection missing sub/a.txt; keys = %v", keysOf(files))
	}
	if len(files) != 1 {
		t.Errorf("subPath filter leaked entries: %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_SubPathNoMatchSelectsNothing(t *testing.T) {
	entries := []archiveEntry{
		{name: "repo-main/sub/a.txt", content: []byte("in")},
		{name: ".gitattributes", content: []byte("*.md text")},
	}
	files, scope, err := indexArchiveEntries(entries, "nope/")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if scope.selected != 0 || len(files) != 0 {
		t.Errorf("unmatched subPath selected %+v with keys %v", scope, keysOf(files))
	}
}

func TestIndexArchiveEntries_FlatArchiveNotStripped(t *testing.T) {
	// A wrapper-less flat archive (git-archive style): root-level files plus
	// real subdirectories. Stripping the sole unanimous directory root would
	// flatten src/app.go onto "app.go" and break --path src/ selection, so
	// every entry must keep its stored path.
	entries := []archiveEntry{
		{name: "README.md", content: []byte("readme")},
		{name: "Makefile", content: []byte("all:")},
		{name: "src/app.go", content: []byte("package app")},
		{name: "src/sub/x.go", content: []byte("package sub")},
	}
	files, _, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	for _, want := range []string{"README.md", "Makefile", "src/app.go", "src/sub/x.go"} {
		if _, ok := files[want]; !ok {
			t.Errorf("flat archive path %q lost; keys = %v", want, keysOf(files))
		}
	}
	if _, ok := files["app.go"]; ok {
		t.Errorf("flat archive flattened onto wrapper-relative keys; keys = %v", keysOf(files))
	}
	files, scope, err := indexArchiveEntries(entries, "src/")
	if err != nil {
		t.Fatalf("indexArchiveEntries with subPath: %v", err)
	}
	if scope.selected != 2 {
		t.Errorf("scope = %+v, want selected=2", scope)
	}
	if _, ok := files["src/app.go"]; !ok {
		t.Errorf("subPath selection missing src/app.go; keys = %v", keysOf(files))
	}
	if _, ok := files["src/sub/x.go"]; !ok {
		t.Errorf("subPath selection missing src/sub/x.go; keys = %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_MixedTopLevelDirsNotStripped(t *testing.T) {
	// A monorepo subdirectory tarball with two top-level dirs: plurality
	// stripping would rewrite src/ paths onto the root while leaving lib/ at
	// its stored path, so path-classifying consumers would see inconsistent
	// roots. Nothing may be stripped; both dirs stay distinct.
	entries := []archiveEntry{
		{name: "src/a.go", content: []byte("package a")},
		{name: "src/b.go", content: []byte("package b")},
		{name: "src/c.go", content: []byte("package c")},
		{name: "lib/d.go", content: []byte("package d")},
	}
	files, _, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	for _, want := range []string{"src/a.go", "src/b.go", "src/c.go", "lib/d.go"} {
		if _, ok := files[want]; !ok {
			t.Errorf("expected path %q; keys = %v", want, keysOf(files))
		}
	}
	if _, ok := files["a.go"]; ok {
		t.Errorf("plurality root stripped anyway; keys = %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_StrippingDoesNotCreateStrayCollision(t *testing.T) {
	// repo-main/README.md plus a root-level README.md with different bytes:
	// the root-level file vetoes stripping archive-wide, so both files keep
	// distinct stored paths instead of merging onto one map key.
	entries := []archiveEntry{
		{name: "repo-main/README.md", content: []byte("wrapper readme")},
		{name: "repo-main/src/app.go", content: []byte("package app")},
		{name: "README.md", content: []byte("stray readme")},
	}
	files, _, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if string(files["repo-main/README.md"]) != "wrapper readme" {
		t.Errorf("wrapper readme lost or merged; keys = %v", keysOf(files))
	}
	if string(files["README.md"]) != "stray readme" {
		t.Errorf("stray readme lost or merged; keys = %v", keysOf(files))
	}
	if string(files["repo-main/src/app.go"]) != "package app" {
		t.Errorf("nested entry lost; keys = %v", keysOf(files))
	}
}

func TestIndexArchiveEntries_BinaryOnlyCountsAsSelected(t *testing.T) {
	// Binary entries are out of scan scope but the selection still covered
	// them, so Fetch must not report an empty-archive coverage warning.
	entries := []archiveEntry{
		{name: "repo-main/logo.png", content: []byte("PNG-ish")},
		{name: "repo-main/icon.woff", content: []byte{0x00, 0x01, 0x02}},
	}
	files, scope, err := indexArchiveEntries(entries, "")
	if err != nil {
		t.Fatalf("indexArchiveEntries: %v", err)
	}
	if len(files) != 0 {
		t.Errorf("binary entries must be out of scan scope; keys = %v", keysOf(files))
	}
	if scope.selected != 2 || scope.entries != 2 {
		t.Errorf("scope = %+v, want selected=2 entries=2", scope)
	}
}

func TestLocalFetcher_UnreadableFileYieldsCoverageWarning(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: 0o000 file is still readable")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "readable.txt"), []byte("fine"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A regular file with mode 0o000 fails to open for a non-root user.
	if err := os.WriteFile(filepath.Join(dir, "locked.txt"), []byte("secret"), 0o000); err != nil {
		t.Fatal(err)
	}

	repo, err := (&LocalFetcher{}).Fetch(context.Background(), dir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if _, ok := repo.Files["readable.txt"]; !ok {
		t.Errorf("readable file missing; keys = %v", keysOf(repo.Files))
	}
	var found bool
	for _, w := range repo.CoverageWarnings {
		if w.Type == "coverage-incomplete" && filepath.Base(w.File) == "locked.txt" {
			found = true
		}
	}
	if !found {
		t.Errorf("no coverage-incomplete warning for unreadable file; warnings = %+v", repo.CoverageWarnings)
	}
}

// Symlinks that lose no content must not produce coverage warnings: an
// in-tree target is walked as a regular file in its own right, and a broken
// link has nothing to scan. Out-of-tree links do warn — see
// TestLocalFetcher_OutOfTreeSymlinkWarns. Sockets, FIFOs, and devices are
// skipped silently because opening a FIFO can block.
func TestLocalFetcher_SymlinksDoNotWarn(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real.txt"), []byte("fine"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "target.txt"), []byte("linked"), 0o644); err != nil {
		t.Fatal(err)
	}
	links := []string{
		filepath.Join(dir, "broken-link.txt"), // points at nothing
		filepath.Join(dir, "dir-link"),        // points at a directory
		filepath.Join(dir, "file-link.txt"),   // points at a readable file
	}
	for _, l := range links {
		target := dir
		switch filepath.Base(l) {
		case "broken-link.txt":
			target = filepath.Join(dir, "does-not-exist")
		case "file-link.txt":
			target = filepath.Join(sub, "target.txt")
		}
		if err := os.Symlink(target, l); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}

	repo, err := (&LocalFetcher{}).Fetch(context.Background(), dir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(repo.CoverageWarnings) != 0 {
		t.Errorf("symlinks produced coverage warnings: %+v", repo.CoverageWarnings)
	}
	if _, ok := repo.Files["real.txt"]; !ok {
		t.Errorf("regular file missing; keys = %v", keysOf(repo.Files))
	}
	for name, content := range repo.Files {
		if strings.Contains(name, "link") {
			t.Errorf("non-regular entry %q was scanned as %q", name, content)
		}
	}
}

func TestLocalFetcher_OutOfTreeSymlinkWarns(t *testing.T) {
	base := t.TempDir()
	shared := filepath.Join(base, "shared")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "config.yaml"), []byte("outside: true"), 0o644); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(base, "repo")
	if err := os.Mkdir(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "inside.txt"), []byte("fine"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlinks whose targets live outside the walked root: the linked
	// content is never scanned, so each link must degrade the verdict
	// via a coverage warning instead of being dropped silently.
	links := []struct{ name, target string }{
		{"rel-link.txt", filepath.Join("..", "shared", "config.yaml")},
		{"abs-link.txt", filepath.Join(shared, "config.yaml")},
		{"dir-link", shared},
	}
	for _, l := range links {
		if err := os.Symlink(l.target, filepath.Join(repoDir, l.name)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}

	repo, err := (&LocalFetcher{}).Fetch(context.Background(), repoDir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	warned := map[string]bool{}
	for _, w := range repo.CoverageWarnings {
		if w.Type == "coverage-incomplete" {
			warned[w.File] = true
		}
	}
	for _, l := range links {
		if !warned[filepath.ToSlash(l.name)] {
			t.Errorf("out-of-tree symlink %s produced no coverage warning; warnings = %+v", l.name, repo.CoverageWarnings)
		}
	}
	if _, ok := repo.Files["inside.txt"]; !ok {
		t.Errorf("in-tree file missing; keys = %v", keysOf(repo.Files))
	}
	for name := range repo.Files {
		if strings.Contains(name, "link") {
			t.Errorf("out-of-tree symlink %q was scanned as content", name)
		}
	}
}

func TestLocalFetcher_CleanDirectoryNoWarnings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("fine"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo, err := (&LocalFetcher{}).Fetch(context.Background(), dir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(repo.CoverageWarnings) != 0 {
		t.Errorf("clean directory produced warnings: %+v", repo.CoverageWarnings)
	}
}

func hasCoverageCheck(warnings []CoverageWarning, check string) bool {
	for _, w := range warnings {
		if w.Type == "coverage-incomplete" && w.Check == check {
			return true
		}
	}
	return false
}

// A local walk that yields no files must not earn an unqualified PASS:
// the scan would run over nothing. Fail closed with a coverage warning,
// mirroring the archive-empty rule.
func TestLocalFetcher_EmptyDirectoryWarns(t *testing.T) {
	dir := t.TempDir()
	repo, err := (&LocalFetcher{}).Fetch(context.Background(), dir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !hasCoverageCheck(repo.CoverageWarnings, "local-empty") {
		t.Errorf("empty directory produced no local-empty warning; warnings = %+v", repo.CoverageWarnings)
	}
	if len(repo.Files) != 0 {
		t.Errorf("empty directory scanned %d files; keys = %v", len(repo.Files), keysOf(repo.Files))
	}
}

// filepath.Walk lstats the root, so a symlinked root directory is never
// descended into and the walk covers zero files. The symlinked root must
// fail closed instead of passing over nothing.
func TestLocalFetcher_SymlinkedRootWarns(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "a.txt"), []byte("fine"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	repo, err := (&LocalFetcher{}).Fetch(context.Background(), link, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !hasCoverageCheck(repo.CoverageWarnings, "local-empty") {
		t.Errorf("symlinked root produced no local-empty warning; warnings = %+v", repo.CoverageWarnings)
	}
}

// Binary assets are legitimately out of scan scope, not a coverage gap:
// a directory holding only binary content must not degrade the verdict
// with an empty-scan warning (archive parity).
func TestLocalFetcher_BinaryOnlyNoEmptyWarning(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "data.bin"), []byte{0x00, 0x01, 0x02}, 0o644); err != nil {
		t.Fatal(err)
	}
	repo, err := (&LocalFetcher{}).Fetch(context.Background(), dir, FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if hasCoverageCheck(repo.CoverageWarnings, "local-empty") {
		t.Errorf("binary-only directory produced local-empty warning; warnings = %+v", repo.CoverageWarnings)
	}
}

func TestLocalFetcher_SubPathEmptyDirWarns(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "empty")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	repo, err := (&LocalFetcher{}).Fetch(context.Background(), dir, FetchOptions{SubPath: "empty"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !hasCoverageCheck(repo.CoverageWarnings, "local-empty") {
		t.Errorf("empty SubPath produced no local-empty warning; warnings = %+v", repo.CoverageWarnings)
	}
}

// buildStoredZip returns a zip archive holding one stored (uncompressed)
// entry named name.
func buildStoredZip(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// patchZipMethodToUnsupported rewrites the compression method of every entry
// to 99 (an algorithm archive/zip does not support) in both the central
// directory and the local file headers, so f.Open() fails with
// zip.ErrAlgorithm — the "entry cannot be opened" path.
func patchZipMethodToUnsupported(t *testing.T, data []byte) []byte {
	t.Helper()
	out := append([]byte(nil), data...)
	const eocdSig = "PK\x05\x06"
	i := bytes.LastIndex(out, []byte(eocdSig))
	if i < 0 || i+22 > len(out) {
		t.Fatal("no EOCD found in test zip")
	}
	const cdSig = "PK\x01\x02"
	for j := 0; j+46 <= len(out); {
		k := bytes.Index(out[j:], []byte(cdSig))
		if k < 0 {
			break
		}
		e := j + k
		nameLen := int(binary.LittleEndian.Uint16(out[e+28 : e+30]))
		extraLen := int(binary.LittleEndian.Uint16(out[e+30 : e+32]))
		commentLen := int(binary.LittleEndian.Uint16(out[e+32 : e+34]))
		localOff := int(binary.LittleEndian.Uint32(out[e+42 : e+46]))
		// Central directory: method at +10; local header: method at +8.
		binary.LittleEndian.PutUint16(out[e+10:e+12], 99)
		if localOff+10 <= len(out) {
			binary.LittleEndian.PutUint16(out[localOff+8:localOff+10], 99)
		}
		j = e + 46 + nameLen + extraLen + commentLen
	}
	return out
}

func TestExtractZip_UnopenableEntryYieldsCoverageWarning(t *testing.T) {
	raw := patchZipMethodToUnsupported(t, buildStoredZip(t, "secret-keys.txt", "AKIA-ish content"))

	files, _, warnings, err := extractZip(raw, "")
	if err != nil {
		t.Fatalf("extractZip: %v", err)
	}
	if len(files) != 0 {
		t.Errorf("unopenable entry produced content: %v", keysOf(files))
	}
	var found bool
	for _, w := range warnings {
		if w.Type == "coverage-incomplete" && w.File == "secret-keys.txt" {
			found = true
		}
	}
	if !found {
		t.Errorf("no coverage-incomplete warning for unopenable zip entry; warnings = %+v", warnings)
	}
}

func TestExtractZip_HealthyArchiveNoWarnings(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "readme.txt", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	files, _, warnings, err := extractZip(buf.Bytes(), "")
	if err != nil {
		t.Fatalf("extractZip: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("healthy zip produced warnings: %+v", warnings)
	}
	if string(files["readme.txt"]) != "hello" {
		t.Errorf("file content mismatch: %q", files["readme.txt"])
	}
}

// An archive whose selection covered no entry (empty archive, or SubPath
// that matches no entry) must not let the scan run over nothing and PASS:
// Fetch has to report a coverage-incomplete warning so the verdict is
// degraded. An archive of legitimately binary assets is NOT an empty
// selection and must not warn.
func TestFetch_EmptyScopeYieldsCoverageWarning(t *testing.T) {
	// The destination policy blocks loopback by default; this test serves
	// its archives over httptest on 127.0.0.1, so allow it explicitly.
	t.Setenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS", "127.0.0.0/8")
	healthy := buildStoredZip(t, "repo-main/readme.txt", "hello")
	binary := buildStoredZip(t, "repo-main/logo.png", "fake-png-bytes")

	var emptyBuf bytes.Buffer
	zw := zip.NewWriter(&emptyBuf)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	empty := emptyBuf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/empty.zip":
			w.Write(empty)
		case "/healthy.zip":
			w.Write(healthy)
		case "/binary.zip":
			w.Write(binary)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cases := []struct {
		name     string
		url      string
		subPath  string
		wantWarn bool
	}{
		{"subpath matches nothing", srv.URL + "/healthy.zip", "nomatch/", true},
		{"empty archive", srv.URL + "/empty.zip", "", true},
		{"healthy archive", srv.URL + "/healthy.zip", "", false},
		{"binary-only archive", srv.URL + "/binary.zip", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo, err := (&TarballFetcher{}).Fetch(context.Background(), tc.url, FetchOptions{SubPath: tc.subPath})
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			var found bool
			for _, cw := range repo.CoverageWarnings {
				if cw.Type == "coverage-incomplete" && cw.Check == "archive-empty" {
					found = true
				}
			}
			if tc.wantWarn && !found {
				t.Errorf("no archive-empty coverage warning; warnings = %+v", repo.CoverageWarnings)
			}
			if !tc.wantWarn && len(repo.CoverageWarnings) != 0 {
				t.Errorf("healthy archive produced warnings: %+v", repo.CoverageWarnings)
			}
		})
	}
}

// buildTarGz returns a gzipped tar archive holding the given entries as
// regular files, in order.
func buildTarGz(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e[0], Mode: 0o644, Size: int64(len(e[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// setArchiveCaps lowers the package-level extraction caps for one test and
// restores them afterwards. Tests must not run in parallel while caps are
// lowered.
func setArchiveCaps(t *testing.T, entry, total int64) {
	t.Helper()
	origEntry, origTotal := maxArchiveEntryBytes, maxArchiveTotalBytes
	maxArchiveEntryBytes, maxArchiveTotalBytes = entry, total
	t.Cleanup(func() {
		maxArchiveEntryBytes, maxArchiveTotalBytes = origEntry, origTotal
	})
}

// An archive entry (or the sum of its entries) larger than the caps must be
// rejected instead of exhausting memory: fetched archives are untrusted
// network input and a decompression bomb must fail closed.
func TestExtractArchive_SizeCaps(t *testing.T) {
	t.Run("tar entry cap", func(t *testing.T) {
		setArchiveCaps(t, 16, 1<<20)
		raw := buildTarGz(t, [][2]string{{"repo-main/big.txt", strings.Repeat("x", 64)}})
		if _, _, err := extractTarGz(raw, ""); err == nil || !strings.Contains(err.Error(), "per-entry limit") {
			t.Errorf("tar entry over cap not rejected: %v", err)
		}
	})
	t.Run("tar total cap", func(t *testing.T) {
		setArchiveCaps(t, 1<<20, 100)
		raw := buildTarGz(t, [][2]string{
			{"repo-main/a.txt", strings.Repeat("a", 60)},
			{"repo-main/b.txt", strings.Repeat("b", 60)},
		})
		if _, _, err := extractTarGz(raw, ""); err == nil || !strings.Contains(err.Error(), "total limit") {
			t.Errorf("tar total over cap not rejected: %v", err)
		}
	})
	t.Run("zip entry cap", func(t *testing.T) {
		setArchiveCaps(t, 16, 1<<20)
		raw := buildStoredZip(t, "repo-main/big.txt", strings.Repeat("x", 64))
		if _, _, _, err := extractZip(raw, ""); err == nil || !strings.Contains(err.Error(), "per-entry limit") {
			t.Errorf("zip entry over cap not rejected: %v", err)
		}
	})
	t.Run("zip total cap", func(t *testing.T) {
		setArchiveCaps(t, 1<<20, 100)
		raw := buildStoredZip(t, "repo-main/big.txt", strings.Repeat("x", 150))
		if _, _, _, err := extractZip(raw, ""); err == nil || !strings.Contains(err.Error(), "total limit") {
			t.Errorf("zip total over cap not rejected: %v", err)
		}
	})
	t.Run("under caps passes", func(t *testing.T) {
		setArchiveCaps(t, 1<<20, 1<<20)
		tarRaw := buildTarGz(t, [][2]string{{"repo-main/a.txt", "hello"}})
		files, _, err := extractTarGz(tarRaw, "")
		if err != nil {
			t.Fatalf("tar.gz under caps: %v", err)
		}
		if string(files["a.txt"]) != "hello" {
			t.Errorf("tar.gz content mismatch: %q", files["a.txt"])
		}
		zipRaw := buildStoredZip(t, "repo-main/a.txt", "hello")
		files, _, _, err = extractZip(zipRaw, "")
		if err != nil {
			t.Fatalf("zip under caps: %v", err)
		}
		if string(files["a.txt"]) != "hello" {
			t.Errorf("zip content mismatch: %q", files["a.txt"])
		}
	})
}

func keysOf(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
