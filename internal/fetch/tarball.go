package fetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// TarballFetcher downloads and extracts .tar.gz or .zip archives from URLs.
type TarballFetcher struct{}

// Fetch downloads an archive from the URL, extracts it, and reads files into a Repo.
func (t *TarballFetcher) Fetch(ctx context.Context, url string, opts FetchOptions) (*Repo, error) {
	// Download archive
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("tarball: creating request: %w", err)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tarball: downloading %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("tarball: download %s returned status %d", url, resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("tarball: reading response body: %w", err)
	}

	var files map[string][]byte
	var coverage []CoverageWarning

	if strings.HasSuffix(url, ".zip") {
		files, coverage, err = extractZip(data, opts.SubPath)
		if err != nil {
			return nil, fmt.Errorf("tarball: extracting zip: %w", err)
		}
	} else {
		// Assume .tar.gz / .tgz
		files, err = extractTarGz(data, opts.SubPath)
		if err != nil {
			return nil, fmt.Errorf("tarball: extracting tar.gz: %w", err)
		}
	}

	// An archive that yields no in-scope files must not earn an unqualified
	// PASS: the scan would run over nothing. Fail closed with a coverage
	// warning (empty archive, or SubPath matched no entry).
	if len(files) == 0 {
		coverage = append(coverage, CoverageWarning{
			Type:     "coverage-incomplete",
			Severity: "MEDIUM",
			Check:    "archive-empty",
			Message:  "Archive yielded no in-scope files to scan (empty archive or SubPath matched no entry)",
		})
	}

	repo := &Repo{
		URL:              url,
		Platform:         "tarball",
		Files:            files,
		FetchedAt:        time.Now(),
		CoverageWarnings: coverage,
	}
	return repo, nil
}

// LocalFetcher reads files from a local directory.
type LocalFetcher struct{}

// Fetch walks a local directory and reads all text files into a Repo.
func (l *LocalFetcher) Fetch(ctx context.Context, path string, opts FetchOptions) (*Repo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("local: stat %s: %w", path, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("local: %s is not a directory", path)
	}

	files := make(map[string][]byte)
	var coverage []CoverageWarning
	root := path
	if opts.SubPath != "" {
		root = filepath.Join(path, opts.SubPath)
	}

	err = filepath.Walk(root, func(fpath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		// Check context
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if info.IsDir() {
			// Skip .git directory
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}

		if isBinaryExtension(fpath) {
			return nil
		}

		relPath, relErr := filepath.Rel(path, fpath)
		if relErr != nil {
			relPath = fpath
		}
		// Normalize to forward slashes
		relPath = filepath.ToSlash(relPath)

		// An in-scope file that cannot be opened or read makes the scan
		// coverage-incomplete. Report it as a coverage warning instead of
		// skipping silently: surviving files must not earn a PASS while an
		// in-scope file went unscanned.
		unreadable := func(cause error) {
			coverage = append(coverage, CoverageWarning{
				Type:     "coverage-incomplete",
				Severity: "MEDIUM",
				Check:    "local-read",
				File:     relPath,
				Message:  fmt.Sprintf("File %s could not be read and was not scanned: %v", relPath, cause),
			})
		}

		// Check first 512 bytes for null bytes (binary detection)
		f, err := os.Open(fpath)
		if err != nil {
			unreadable(err)
			return nil
		}
		defer f.Close()

		header := make([]byte, 512)
		n, err := f.Read(header)
		if err != nil && err != io.EOF {
			unreadable(err)
			return nil
		}
		if containsNullByte(header[:n]) {
			return nil // skip binary files
		}

		// Re-read the full file
		content, err := os.ReadFile(fpath)
		if err != nil {
			unreadable(err)
			return nil
		}

		files[relPath] = content
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("local: walking directory: %w", err)
	}

	// Try to read HEAD SHA from .git
	sha := ""
	headFile := filepath.Join(path, ".git", "HEAD")
	if headData, err := os.ReadFile(headFile); err == nil {
		headStr := strings.TrimSpace(string(headData))
		if strings.HasPrefix(headStr, "ref: ") {
			refPath := strings.TrimPrefix(headStr, "ref: ")
			refFile := filepath.Join(path, ".git", refPath)
			if refData, err := os.ReadFile(refFile); err == nil {
				sha = strings.TrimSpace(string(refData))
			}
		} else {
			sha = headStr
		}
	}

	dirName := filepath.Base(path)
	repo := &Repo{
		URL:              path,
		Name:             dirName,
		Platform:         "local",
		SHA:              sha,
		Files:            files,
		FetchedAt:        time.Now(),
		CoverageWarnings: coverage,
	}
	return repo, nil
}

// archiveEntry is one regular file extracted from an archive.
type archiveEntry struct {
	name    string // path as stored in the archive
	content []byte
}

// extractTarGz extracts a .tar.gz archive into the files map.
func extractTarGz(data []byte, subPath string) (map[string][]byte, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("creating gzip reader: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	var entries []archiveEntry
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading tar entry: %w", err)
		}

		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		content, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("reading file %s: %w", hdr.Name, err)
		}
		entries = append(entries, archiveEntry{name: hdr.Name, content: content})
	}

	files, err := indexArchiveEntries(entries, subPath)
	if err != nil {
		return nil, fmt.Errorf("tar.gz: %w", err)
	}
	return files, nil
}

// extractZip extracts a .zip archive into the files map. Entries that cannot
// be opened or read are reported as coverage warnings (the scan must not PASS
// while an in-scope entry went unscanned); readable entries are indexed with
// indexArchiveEntries.
func extractZip(data []byte, subPath string) (map[string][]byte, []CoverageWarning, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, nil, fmt.Errorf("creating zip reader: %w", err)
	}

	var entries []archiveEntry
	var warnings []CoverageWarning
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			warnings = append(warnings, CoverageWarning{
				Type:     "coverage-incomplete",
				Severity: "MEDIUM",
				Check:    "zip-entry",
				File:     f.Name,
				Message:  fmt.Sprintf("ZIP entry %s could not be opened and was not scanned: %v", f.Name, err),
			})
			continue
		}
		content, rerr := io.ReadAll(rc)
		rc.Close()
		if rerr != nil {
			warnings = append(warnings, CoverageWarning{
				Type:     "coverage-incomplete",
				Severity: "MEDIUM",
				Check:    "zip-entry",
				File:     f.Name,
				Message:  fmt.Sprintf("ZIP entry %s could not be read and was not scanned: %v", f.Name, rerr),
			})
			continue
		}
		entries = append(entries, archiveEntry{name: f.Name, content: content})
	}

	files, err := indexArchiveEntries(entries, subPath)
	if err != nil {
		return nil, warnings, err
	}
	return files, warnings, nil
}

// commonRoot returns the shared top-level directory prefix ("dir/") when
// every entry lives under the same first path component, and "" otherwise.
// Stripping only a verified common root keeps multi-root archives from
// collapsing distinct files onto one map key.
func commonRoot(names []string) string {
	if len(names) == 0 {
		return ""
	}
	first, rest, ok := strings.Cut(names[0], "/")
	if !ok || first == "" || first == "." || first == ".." || rest == "" {
		return ""
	}
	for _, n := range names[1:] {
		if !strings.HasPrefix(n, first+"/") {
			return ""
		}
	}
	return first + "/"
}

// indexArchiveEntries maps archive entries to repo-relative paths.
//
// A leading "./" is normalized away, then only a verified common root is
// stripped: when every entry lives under the same top-level directory, that
// prefix is removed (the usual "<repo>-<ref>/" archive layout). Otherwise
// paths are kept as stored, so distinct files in a multi-root archive stay
// distinct instead of collapsing to one key. Entries that map to the same
// relative path are rejected unless their content is byte-identical, so no
// scanned content can be silently dropped.
func indexArchiveEntries(entries []archiveEntry, subPath string) (map[string][]byte, error) {
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = strings.TrimPrefix(e.name, "./")
	}
	root := commonRoot(names)

	files := make(map[string][]byte, len(entries))
	for i, e := range entries {
		path := strings.TrimPrefix(names[i], root)
		if path == "" {
			continue
		}
		if isBinaryExtension(path) {
			continue
		}
		if subPath != "" && !strings.HasPrefix(path, subPath) {
			continue
		}
		if containsNullByte(e.content[:min(512, len(e.content))]) {
			continue // binary content is out of scan scope
		}
		if existing, ok := files[path]; ok {
			if !bytes.Equal(existing, e.content) {
				return nil, fmt.Errorf("archive path collision: %q is claimed by multiple entries with different content; only one could be scanned", path)
			}
			continue // identical duplicate: skipping it loses nothing
		}
		files[path] = e.content
	}
	return files, nil
}

// containsNullByte checks if a byte slice contains a null byte (binary indicator).
func containsNullByte(data []byte) bool {
	for _, b := range data {
		if b == 0 {
			return true
		}
	}
	return false
}
