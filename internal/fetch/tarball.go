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

	var files map[string][]byte
	var scope archiveScope
	var coverage []CoverageWarning

	if strings.HasSuffix(url, ".zip") {
		files, scope, coverage, err = extractZip(data, opts.SubPath)
		if err != nil {
			return nil, fmt.Errorf("tarball: extracting zip: %w", err)
		}
	} else {
		// Assume .tar.gz / .tgz
		files, scope, err = extractTarGz(data, opts.SubPath)
		if err != nil {
			return nil, fmt.Errorf("tarball: extracting tar.gz: %w", err)
		}
	}

	// An archive whose selection covered no entry must not earn an
	// unqualified PASS: the scan would run over nothing. Fail closed with a
	// coverage warning — but only for a genuinely empty selection. Entries
	// that exist and are legitimately out of scan scope (binary assets such
	// as .png/.woff) are not a coverage gap and must not degrade the verdict.
	if scope.selected == 0 {
		message := "Archive yielded no in-scope files to scan"
		switch {
		case scope.entries == 0:
			message = "Archive contained no file entries to scan (empty archive)"
		case opts.SubPath != "":
			message = fmt.Sprintf("SubPath %q matched no entry in the archive", opts.SubPath)
		}
		coverage = append(coverage, CoverageWarning{
			Type:     "coverage-incomplete",
			Severity: "MEDIUM",
			Check:    "archive-empty",
			Message:  message,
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
	seenRegular := 0
	root := path
	if opts.SubPath != "" {
		root = filepath.Join(path, opts.SubPath)
	}

	// Resolve the walked root so symlink targets are compared against
	// the real location: under a symlinked path (e.g. /tmp on macOS)
	// every in-tree link would otherwise look out-of-tree.
	rootReal, rerr := filepath.EvalSymlinks(root)
	if rerr != nil {
		if abs, aerr := filepath.Abs(root); aerr == nil {
			rootReal = abs
		} else {
			rootReal = root
		}
	}

	// A SubPath selection must stay inside the repository root: a
	// parent-relative value would otherwise walk the scanner host's
	// filesystem outside the scanned tree and pull out-of-repo content
	// into findings.
	if opts.SubPath != "" {
		baseReal := path
		if r, serr := filepath.EvalSymlinks(path); serr == nil {
			baseReal = r
		}
		if !pathWithinRoot(baseReal, rootReal) {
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

		if info.Mode()&os.ModeSymlink != 0 {
			// A symlink is scannable only through its target. An
			// in-tree target is walked as a regular file in its own
			// right, and a broken link has no content at all, so
			// neither loses coverage. A link resolving outside the
			// walked root references content this scan cannot see;
			// warn instead of dropping it silently, so surviving
			// files do not earn a PASS while that content went
			// unscanned.
			target, terr := filepath.EvalSymlinks(fpath)
			if terr == nil && !pathWithinRoot(rootReal, target) {
				relPath, relErr := filepath.Rel(path, fpath)
				if relErr != nil {
					relPath = fpath
				}
				relPath = filepath.ToSlash(relPath)
				coverage = append(coverage, CoverageWarning{
					Type:     "coverage-incomplete",
					Severity: "MEDIUM",
					Check:    "local-symlink",
					File:     relPath,
					Message:  fmt.Sprintf("Symlink %s points outside the scanned tree and its target was not scanned", relPath),
				})
			}
			return nil
		}

		// Only regular files are scannable repo content. Sockets,
		// FIFOs, and devices have no readable in-repo content of
		// their own: warning on their open/read failures would
		// degrade verdicts for legitimate repos, and opening a FIFO
		// can block.
		if !info.Mode().IsRegular() {
			return nil
		}
		// Every regular file counts toward coverage even when its content
		// ends up out of scan scope (binary assets): a file that exists is
		// not an empty walk.
		seenRegular++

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

		// Check first 512 bytes for null bytes (binary detection).
		// The header read re-opens the file below, so close eagerly
		// rather than deferring: a descriptor held across the
		// re-read would be one more fd than the walk needs.
		f, err := os.Open(fpath)
		if err != nil {
			unreadable(err)
			return nil
		}
		header := make([]byte, 512)
		n, readErr := f.Read(header)
		// The full content is re-read below, so a close failure here
		// does not affect scan coverage; closing eagerly keeps the
		// walk from holding a descriptor per file.
		_ = f.Close()
		if readErr != nil && readErr != io.EOF {
			unreadable(readErr)
			return nil
		}
		// BOM-marked UTF-16 text carries null bytes but is text, so it
		// is exempt from the binary skip and transcoded below.
		if !hasUTF16BOM(header[:n]) && containsNullByte(header[:n]) {
			return nil // skip binary files
		}

		// Re-read the full file
		content, err := os.ReadFile(fpath)
		if err != nil {
			unreadable(err)
			return nil
		}
		if t, ok := transcodeUTF16(content); ok {
			content = t
		}

		files[relPath] = content
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("local: walking directory: %w", err)
	}

	// A local walk that yielded no files must not earn an unqualified PASS:
	// the scan would run over nothing. This also closes the symlinked-root
	// path — filepath.Walk lstats the root, so a symlinked directory is
	// never descended into and the walk covers zero files. Fail closed with
	// a coverage warning, mirroring the archive-empty rule.
	if seenRegular == 0 {
		message := "Local scan yielded no in-scope files to scan"
		if opts.SubPath != "" {
			message = fmt.Sprintf("SubPath %q matched no file in the local directory", opts.SubPath)
		}
		coverage = append(coverage, CoverageWarning{
			Type:     "coverage-incomplete",
			Severity: "MEDIUM",
			Check:    "local-empty",
			Message:  message,
		})
	}

	// Try to read HEAD SHA from .git. The ref target must stay inside
	// .git, and symlinks are resolved before the containment check: a
	// hostile ref path or a symlink planted at the ref must not turn the
	// SHA lookup into an arbitrary-file read with host permissions.
	sha := ""
	headFile := filepath.Join(path, ".git", "HEAD")
	if headData, err := os.ReadFile(headFile); err == nil {
		headStr := strings.TrimSpace(string(headData))
		if strings.HasPrefix(headStr, "ref: ") {
			refPath := strings.TrimPrefix(headStr, "ref: ")
			gitDir := resolveForContainment(filepath.Join(path, ".git"))
			refFile := resolveForContainment(filepath.Join(path, ".git", refPath))
			if pathWithinRoot(gitDir, refFile) {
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

// Extraction caps for fetched archives. An archive is untrusted network
// input: without a bound, a decompression bomb could OOM the process instead
// of degrading. Vars (not consts) so tests can lower them.
var (
	maxArchiveEntryBytes = int64(64) << 20  // 64 MiB per entry
	maxArchiveTotalBytes = int64(256) << 20 // 256 MiB total expanded
)

// archiveScope records how many entries an archive selection covered, so
// Fetch can fail closed on a genuinely empty selection without warning on
// archives whose entries are all legitimately out of scan scope (binary).
type archiveScope struct {
	entries  int // regular-file entries present in the archive
	selected int // entries covered by the SubPath selection, before binary filtering
}

// extractTarGz extracts a .tar.gz archive into the files map.
func extractTarGz(data []byte, subPath string) (map[string][]byte, archiveScope, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, archiveScope{}, fmt.Errorf("creating gzip reader: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	var entries []archiveEntry
	var totalRead int64
	entryLimit := maxArchiveEntries()
	totalLimit := archiveTotalLimit()
	entryCount := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, archiveScope{}, fmt.Errorf("reading tar entry: %w", err)
		}

		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		entryCount++
		if entryCount > entryLimit {
			return nil, archiveScope{}, fmt.Errorf("tarball: archive exceeds %d-entry limit", entryLimit)
		}

		content, err := io.ReadAll(io.LimitReader(tr, maxArchiveEntryBytes+1))
		if err != nil {
			return nil, archiveScope{}, fmt.Errorf("reading file %s: %w", hdr.Name, err)
		}
		if int64(len(content)) > maxArchiveEntryBytes {
			return nil, archiveScope{}, fmt.Errorf("tar entry %s exceeds %d-byte per-entry limit", hdr.Name, maxArchiveEntryBytes)
		}
		totalRead += int64(len(content))
		if totalRead > totalLimit {
			return nil, archiveScope{}, fmt.Errorf("tar.gz expands beyond %d-byte total limit (possible decompression bomb)", totalLimit)
		}
		entries = append(entries, archiveEntry{name: hdr.Name, content: content})
	}

	files, scope, err := indexArchiveEntries(entries, subPath)
	if err != nil {
		return nil, archiveScope{}, fmt.Errorf("tar.gz: %w", err)
	}
	return files, scope, nil
}

// extractZip extracts a .zip archive into the files map. Entries that cannot
// be opened or read are reported as coverage warnings (the scan must not PASS
// while an in-scope entry went unscanned); readable entries are indexed with
// indexArchiveEntries.
func extractZip(data []byte, subPath string) (map[string][]byte, archiveScope, []CoverageWarning, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, archiveScope{}, nil, fmt.Errorf("creating zip reader: %w", err)
	}

	var entries []archiveEntry
	var warnings []CoverageWarning
	var totalRead int64
	entryLimit := maxArchiveEntries()
	totalLimit := archiveTotalLimit()
	if len(zr.File) > entryLimit {
		return nil, archiveScope{}, warnings, fmt.Errorf("tarball: archive exceeds %d-entry limit", entryLimit)
	}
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
		content, rerr := io.ReadAll(io.LimitReader(rc, maxArchiveEntryBytes+1))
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
		if int64(len(content)) > maxArchiveEntryBytes {
			return nil, archiveScope{}, warnings, fmt.Errorf("zip entry %s exceeds %d-byte per-entry limit", f.Name, maxArchiveEntryBytes)
		}
		totalRead += int64(len(content))
		if totalRead > totalLimit {
			return nil, archiveScope{}, warnings, fmt.Errorf("zip expands beyond %d-byte total limit (possible decompression bomb)", totalLimit)
		}
		entries = append(entries, archiveEntry{name: f.Name, content: content})
	}

	files, scope, err := indexArchiveEntries(entries, subPath)
	if err != nil {
		return nil, archiveScope{}, warnings, err
	}
	return files, scope, warnings, nil
}

// commonRoot returns the top-level directory prefix ("dir/") when every
// entry carries the same first component (the "<repo>-<ref>/" wrapper
// layout), or "" otherwise. Any entry without a top-level directory (a
// root-level file such as README.md or .gitattributes) is evidence that the
// archive has no wrapper root, so stripping is skipped archive-wide: a flat
// tree must never be flattened onto wrapper-relative keys, which would move
// root-level files off the repo root, break SubPath prefix filtering, and
// can merge distinct files onto one map key.
func commonRoot(names []string) string {
	root := ""
	for _, n := range names {
		first, rest, ok := strings.Cut(n, "/")
		if !ok || first == "" || first == "." || first == ".." || rest == "" {
			return "" // root-level entry: no wrapper root exists
		}
		if root == "" {
			root = first
		} else if root != first {
			return ""
		}
	}
	if root == "" {
		return ""
	}
	return root + "/"
}

// candidateRoot returns the wrapper prefix shared by every entry that
// carries a top-level directory, ignoring root-level strays. It exists to
// interpret SubPath selections written against the wrapper-relative layout:
// when a stray vetoes stripping, "--path sub/" must still select the
// entries it names in the wrapper view instead of degrading a clean scan to
// the archive-empty warning, and those entries are indexed under their
// wrapper-relative keys so path-anchored consumers see the view the
// selection was written against. Returns "" when the voting entries do not
// agree on one first component.
func candidateRoot(names []string) string {
	root := ""
	for _, n := range names {
		first, rest, ok := strings.Cut(n, "/")
		if !ok || first == "" || first == "." || first == ".." || rest == "" {
			continue // root-level entry: does not vote for a candidate root
		}
		if root == "" {
			root = first
		} else if root != first {
			return ""
		}
	}
	if root == "" {
		return ""
	}
	return root + "/"
}

// indexArchiveEntries maps archive entries to repo-relative paths.
//
// A leading "./" is normalized away, then the common root is stripped: when
// every entry shares one top-level directory (the usual "<repo>-<ref>/"
// archive layout), that prefix is removed. Any root-level entry — including
// dotfiles — vetoes stripping archive-wide, so flat, wrapper-less archives
// are never flattened onto wrapper-relative keys. A SubPath selection
// matches either an entry's stored path or its wrapper-relative form, and
// the key follows the form that matched: an entry selected only in wrapper
// form is indexed under its wrapper-relative key, so keys agree with the
// view the selection was written against and path-anchored consumers
// (SKILL.md discovery, role classification) still match. Entries that map
// to the same relative path are rejected unless their content is
// byte-identical, so no scanned content can be silently dropped.
func indexArchiveEntries(entries []archiveEntry, subPath string) (map[string][]byte, archiveScope, error) {
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = strings.TrimPrefix(e.name, "./")
	}
	root := commonRoot(names)
	cand := candidateRoot(names)
	scope := archiveScope{entries: len(entries)}

	files := make(map[string][]byte, len(entries))
	// Disambiguate the selection's view before keying: when any entry
	// matches the selection in stored form, the selection is written
	// against the stored layout, and wrapper-form matches keep their
	// stored keys — re-keying them wrapper-relative could land two
	// entries on one map path, which the collision guard rejects as a
	// hard error. The wrapper view (and wrapper-relative keys) applies
	// only when nothing matches stored.
	storedView := false
	if subPath != "" {
		for _, n := range names {
			if strings.HasPrefix(n, subPath) {
				storedView = true
				break
			}
		}
	}
	for i, e := range entries {
		path := strings.TrimPrefix(names[i], root)
		if path == "" {
			continue
		}
		if subPath != "" {
			// The selection may be written against either layout: the
			// stored path (what the entry is named in the archive) or the
			// wrapper-relative candidate (what it would be called with the
			// wrapper root stripped). Match both so a clean --path sub/
			// selection still picks its entries when a stray vetoes
			// stripping; with no stored-form match anywhere, a wrapper-form
			// match is indexed under its wrapper-relative key, so
			// path-anchored consumers see the view the selection was
			// written against. Under the stored view, wrapper-form matches
			// keep their stored keys: re-keying them wrapper-relative could
			// land two entries on one map path, which the collision guard
			// rejects as a hard error.
			stored := names[i]
			stripped := strings.TrimPrefix(stored, cand)
			if !strings.HasPrefix(stored, subPath) && !strings.HasPrefix(stripped, subPath) {
				continue
			}
			if !storedView && strings.HasPrefix(stripped, subPath) {
				path = stripped
			}
		}
		// The selection covers this entry even when its content is binary;
		// binary assets are legitimately out of scan scope and must not be
		// mistaken for an empty selection.
		scope.selected++
		if isBinaryExtension(path) {
			continue
		}
		// BOM-marked UTF-16 text carries null bytes but is text: transcode
		// it before the binary filter so it is scanned, not silently omitted.
		if t, ok := transcodeUTF16(e.content); ok {
			e.content = t
		}
		if containsNullByte(e.content[:min(512, len(e.content))]) {
			continue // binary content is out of scan scope
		}
		if existing, ok := files[path]; ok {
			if !bytes.Equal(existing, e.content) {
				return nil, archiveScope{}, fmt.Errorf("archive path collision: %q is claimed by multiple entries with different content; only one could be scanned", path)
			}
			continue // identical duplicate: skipping it loses nothing
		}
		files[path] = e.content
	}
	return files, scope, nil
}

// pathWithinRoot reports whether target resolves to a location inside
// root. Both arguments must be fully resolved (absolute) paths.
func pathWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolveForContainment prepares a path for pathWithinRoot: symlinks are
// resolved first so the check sees the real target, then the path is made
// absolute. A path that cannot be symlink-resolved (broken link, missing
// file) falls back to its absolute lexical form, which the containment
// check still rejects when it points outside the root.
func resolveForContainment(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	return p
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

// isUTF32BOM reports whether data starts with a four-byte UTF-32 BOM. The
// little-endian form opens with the same two bytes as the UTF-16LE BOM, so
// UTF-32 must be recognized first or it decodes as mojibake UTF-16.
func isUTF32BOM(data []byte) bool {
	return bytes.HasPrefix(data, []byte{0xFF, 0xFE, 0x00, 0x00}) ||
		bytes.HasPrefix(data, []byte{0x00, 0x00, 0xFE, 0xFF})
}

// hasUTF16BOM reports whether data starts with a UTF-16 BOM (LE or BE).
// Such files are text even though their null bytes would look binary.
// UTF-32 BOM files are not UTF-16 text; they stay on the binary path.
func hasUTF16BOM(data []byte) bool {
	if isUTF32BOM(data) {
		return false
	}
	return bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF})
}

// transcodeUTF16 converts BOM-marked UTF-16 text to UTF-8. It reports false
// when data carries no UTF-16 BOM, leaving the caller's binary heuristics intact.
func transcodeUTF16(data []byte) ([]byte, bool) {
	var order binary.ByteOrder
	var body []byte
	switch {
	case isUTF32BOM(data):
		return nil, false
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

// validatedDialAddrs resolves host, enforces the destination policy, and
// returns every allowed address in resolution order. The connection goes to
// an exact IP that passed the check, so a DNS server that answers differently
// on a second lookup (rebinding) cannot steer the connection at an internal
// address. TLS continues to verify the original hostname: net/http sets
// ServerName from the request URL, independently of the dial address.
func validatedDialAddrs(host, port string) ([]string, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("tarball: resolving %s: %w", host, err)
	}
	var addrs []string
	for _, ip := range ips {
		if destinationAllowed(ip) {
			addrs = append(addrs, net.JoinHostPort(ip.String(), port))
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("tarball: destination %s resolves only to blocked internal addresses; set HONEYBADGER_TARBALL_ALLOWED_CIDRS to allow them explicitly", host)
	}
	return addrs, nil
}

// dialEach connects to the first address that accepts, falling back across
// the rest — matching the standard dialer's behavior over multiple resolved
// addresses while every dialed IP stays policy-validated.
func dialEach(ctx context.Context, baseDial func(context.Context, string, string) (net.Conn, error), network string, addrs []string) (net.Conn, error) {
	var lastErr error
	for _, addr := range addrs {
		conn, err := baseDial(ctx, network, addr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// newTarballClient returns an HTTP client that enforces the destination
// policy on every connection, including redirect targets, so a malicious or
// compromised URL cannot make the scanner host reach internal destinations.
// The policy check and the connection use the same resolved IP, closing the
// DNS-rebinding window between validation and dial.
func newTarballClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	baseDial := tr.DialContext
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("tarball: invalid dial address %q: %w", addr, err)
		}
		addrs, err := validatedDialAddrs(host, port)
		if err != nil {
			return nil, err
		}
		return dialEach(ctx, baseDial, network, addrs)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: tr}
}

const (
	defaultMaxDownloadBytes  = 50 << 20 // 50 MiB compressed download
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

// maxArchiveEntries caps the number of entries an archive may contain.
func maxArchiveEntries() int {
	return envIntLimit("HONEYBADGER_MAX_ARCHIVE_ENTRIES", defaultMaxArchiveEntries)
}

// archiveTotalLimit resolves the total expanded-content budget: the
// HONEYBADGER_MAX_EXPANDED_BYTES override wins when set, otherwise the
// package-level default (which tests may lower) applies.
func archiveTotalLimit() int64 {
	if v := envIntLimit("HONEYBADGER_MAX_EXPANDED_BYTES", 0); v > 0 {
		return int64(v)
	}
	return maxArchiveTotalBytes
}
