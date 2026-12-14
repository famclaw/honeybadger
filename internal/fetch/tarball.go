package fetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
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

	resp, err := newTarballClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("tarball: downloading %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("tarball: download %s returned status %d", url, resp.StatusCode)
	}

	maxDownload := maxDownloadBytes()
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxDownload)+1))
	if err != nil {
		return nil, fmt.Errorf("tarball: reading response body: %w", err)
	}
	if len(data) > maxDownload {
		return nil, fmt.Errorf("tarball: archive download exceeds %d-byte limit", maxDownload)
	}

	lim := archiveLimits{
		maxExpanded: maxExpandedBytes(),
		maxEntries:  maxArchiveEntries(),
	}

	files := make(map[string][]byte)

	if strings.HasSuffix(url, ".zip") {
		if err := extractZip(data, files, opts.SubPath, lim); err != nil {
			return nil, fmt.Errorf("tarball: extracting zip: %w", err)
		}
	} else {
		// Assume .tar.gz / .tgz
		if err := extractTarGz(data, files, opts.SubPath, lim); err != nil {
			return nil, fmt.Errorf("tarball: extracting tar.gz: %w", err)
		}
	}

	repo := &Repo{
		URL:       url,
		Platform:  "tarball",
		Files:     files,
		FetchedAt: time.Now(),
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

	// Resolve the user-supplied root once; all containment checks and reads
	// below are relative to the resolved directory so symlinks on the root
	// itself cannot widen the scan surface.
	base := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		base = resolved
	}

	files := make(map[string][]byte)
	root := base
	if opts.SubPath != "" {
		root = filepath.Join(base, opts.SubPath)
		if !pathWithin(base, root) {
			return nil, fmt.Errorf("local: subpath %q escapes the repository root", opts.SubPath)
		}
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

		// Only read regular files: never follow symlinks, which could point
		// outside the repository and pull out-of-repo text into findings.
		if !info.Mode().IsRegular() {
			return nil
		}

		if isBinaryExtension(fpath) {
			return nil
		}

		// Check first 512 bytes for null bytes (binary detection). BOM-marked
		// UTF-16 text contains null bytes but is text, so it is not skipped.
		f, err := os.Open(fpath)
		if err != nil {
			return nil // skip unreadable files
		}
		defer f.Close()

		header := make([]byte, 512)
		n, err := f.Read(header)
		if err != nil && err != io.EOF {
			return nil
		}
		if !hasUTF16BOM(header[:n]) && containsNullByte(header[:n]) {
			return nil // skip binary files
		}

		// Re-read the full file
		content, err := os.ReadFile(fpath)
		if err != nil {
			return nil
		}
		if t, ok := transcodeUTF16(content); ok {
			content = t
		}

		relPath, err := filepath.Rel(base, fpath)
		if err != nil {
			relPath = fpath
		}
		// Normalize to forward slashes
		relPath = filepath.ToSlash(relPath)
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
			gitDir := filepath.Join(path, ".git")
			if pathWithin(gitDir, refFile) {
				if refData, err := os.ReadFile(refFile); err == nil {
					sha = strings.TrimSpace(string(refData))
				}
			}
		} else {
			sha = headStr
		}
	}

	dirName := filepath.Base(path)
	repo := &Repo{
		URL:       path,
		Name:      dirName,
		Platform:  "local",
		SHA:       sha,
		Files:     files,
		FetchedAt: time.Now(),
	}
	return repo, nil
}

// archiveLimits bounds how much content a remote archive may contribute.
type archiveLimits struct {
	maxExpanded int
	maxEntries  int
}

// extractTarGz extracts a .tar.gz archive into the files map.
func extractTarGz(data []byte, files map[string][]byte, subPath string, lim archiveLimits) error {
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("creating gzip reader: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	entries := 0
	expanded := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar entry: %w", err)
		}
		entries++
		if entries > lim.maxEntries {
			return fmt.Errorf("tarball: archive exceeds %d-entry limit", lim.maxEntries)
		}

		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		path := hdr.Name
		// Strip leading directory component (many archives have a top-level dir)
		if idx := strings.Index(path, "/"); idx >= 0 {
			path = path[idx+1:]
		}

		if isBinaryExtension(path) {
			continue
		}
		if subPath != "" && !strings.HasPrefix(path, subPath) {
			continue
		}

		remaining := lim.maxExpanded - expanded
		if remaining < 0 {
			remaining = 0
		}
		content, err := io.ReadAll(io.LimitReader(tr, int64(remaining)+1))
		if err != nil {
			return fmt.Errorf("reading file %s: %w", path, err)
		}
		if len(content) > remaining {
			return fmt.Errorf("tarball: archive expanded content exceeds %d-byte limit", lim.maxExpanded)
		}
		expanded += len(content)
		if t, ok := transcodeUTF16(content); ok {
			content = t
		}
		if !containsNullByte(content[:min(512, len(content))]) {
			files[path] = content
		}
	}
	return nil
}

// extractZip extracts a .zip archive into the files map.
func extractZip(data []byte, files map[string][]byte, subPath string, lim archiveLimits) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("creating zip reader: %w", err)
	}
	if len(zr.File) > lim.maxEntries {
		return fmt.Errorf("tarball: archive exceeds %d-entry limit", lim.maxEntries)
	}

	entries := 0
	expanded := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		entries++
		if entries > lim.maxEntries {
			return fmt.Errorf("tarball: archive exceeds %d-entry limit", lim.maxEntries)
		}

		path := f.Name
		// Strip leading directory
		if idx := strings.Index(path, "/"); idx >= 0 {
			path = path[idx+1:]
		}

		if isBinaryExtension(path) {
			continue
		}
		if subPath != "" && !strings.HasPrefix(path, subPath) {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			continue
		}
		remaining := lim.maxExpanded - expanded
		if remaining < 0 {
			remaining = 0
		}
		content, err := io.ReadAll(io.LimitReader(rc, int64(remaining)+1))
		rc.Close()
		if err != nil {
			continue
		}
		if len(content) > remaining {
			return fmt.Errorf("tarball: archive expanded content exceeds %d-byte limit", lim.maxExpanded)
		}
		expanded += len(content)
		if t, ok := transcodeUTF16(content); ok {
			content = t
		}
		if !containsNullByte(content[:min(512, len(content))]) {
			files[path] = content
		}
	}
	return nil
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

// hasUTF16BOM reports whether data starts with a UTF-16 BOM (LE or BE).
// Such files are text even though their null bytes would look binary.
func hasUTF16BOM(data []byte) bool {
	return bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF})
}

// transcodeUTF16 converts BOM-marked UTF-16 text to UTF-8. It reports false
// when data carries no UTF-16 BOM, leaving the caller's binary heuristics intact.
func transcodeUTF16(data []byte) ([]byte, bool) {
	var order binary.ByteOrder
	var body []byte
	switch {
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		order, body = binary.LittleEndian, data[2:]
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		order, body = binary.BigEndian, data[2:]
	default:
		return nil, false
	}
	body = body[:len(body)-len(body)%2]
	units := make([]uint16, len(body)/2)
	for i := range units {
		units[i] = order.Uint16(body[i*2:])
	}
	return []byte(string(utf16.Decode(units))), true
}

// pathWithin reports whether candidate stays inside base (base itself included).
func pathWithin(base, candidate string) bool {
	rel, err := filepath.Rel(base, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// blockedInternalCIDRs are address ranges the tarball fetcher refuses to
// contact unless the operator explicitly allows them. An online caller must
// not be able to turn the scanner host into a probe of internal networks.
var blockedInternalCIDRs = parseCIDRs([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
})

func parseCIDRs(cidrs []string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func containsIP(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// tarballAllowedCIDRs returns the internal ranges explicitly allowed via
// HONEYBADGER_TARBALL_ALLOWED_CIDRS (comma-separated CIDRs).
func tarballAllowedCIDRs() []*net.IPNet {
	s := os.Getenv("HONEYBADGER_TARBALL_ALLOWED_CIDRS")
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return parseCIDRs(strings.Split(s, ","))
}

// destinationAllowed reports whether ip may be contacted. Internal ranges are
// blocked unless explicitly allowed.
func destinationAllowed(ip net.IP) bool {
	if containsIP(blockedInternalCIDRs, ip) {
		return containsIP(tarballAllowedCIDRs(), ip)
	}
	return true
}

// checkDestinationHost resolves host and enforces the destination policy
// before any connection is made.
func checkDestinationHost(host string) error {
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("tarball: resolving %s: %w", host, err)
	}
	for _, ip := range ips {
		if !destinationAllowed(ip) {
			return fmt.Errorf("tarball: destination %s (%s) is a blocked internal address; set HONEYBADGER_TARBALL_ALLOWED_CIDRS to allow it explicitly", host, ip)
		}
	}
	return nil
}

// newTarballClient returns an HTTP client that enforces the destination
// policy on every connection, including redirect targets, so a malicious or
// compromised URL cannot make the scanner host reach internal destinations.
func newTarballClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	baseDial := tr.DialContext
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("tarball: invalid dial address %q: %w", addr, err)
		}
		if err := checkDestinationHost(host); err != nil {
			return nil, err
		}
		return baseDial(ctx, network, addr)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: tr}
}

const (
	defaultMaxDownloadBytes  = 50 << 20  // 50 MiB compressed download
	defaultMaxExpandedBytes  = 200 << 20 // 200 MiB total expanded content
	defaultMaxArchiveEntries = 5000
)

// envIntLimit reads a positive integer budget from name, falling back to def.
func envIntLimit(name string, def int) int {
	if s := os.Getenv(name); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// maxDownloadBytes caps the compressed archive download size.
func maxDownloadBytes() int {
	return envIntLimit("HONEYBADGER_MAX_ARCHIVE_BYTES", defaultMaxDownloadBytes)
}

// maxExpandedBytes caps the total expanded content of an archive.
func maxExpandedBytes() int {
	return envIntLimit("HONEYBADGER_MAX_EXPANDED_BYTES", defaultMaxExpandedBytes)
}

// maxArchiveEntries caps the number of entries an archive may contain.
func maxArchiveEntries() int {
	return envIntLimit("HONEYBADGER_MAX_ARCHIVE_ENTRIES", defaultMaxArchiveEntries)
}
