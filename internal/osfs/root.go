package osfs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"redprobe/internal/model"
)

var (
	ErrCrossDevice = errors.New("cross-device boundary refused")
	ErrSymlink     = errors.New("symlink refused")
)

// SafeRoot confines all reads inside a fixed directory handle using Go's stdlib os.Root
// and optionally enforces same-device (st_dev) boundaries to skip mounted filesystems (NFS/FUSE/bind).
type SafeRoot struct {
	base   string
	root   *os.Root
	dev    uint64
	strict bool
}

// FileMeta holds portable stat metadata extracted without platform-specific stubs.
type FileMeta struct {
	Size  int64
	Mode  os.FileMode
	Dev   uint64
	UID   uint32
	Mtime time.Time
	Ctime time.Time
}

func OpenSafeRoot(dir string, strict bool) (*SafeRoot, error) {
	if dir == "" {
		dir = "/"
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if abs != "/" {
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			abs = resolved
		}
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("not a directory: %s", abs)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	dev, _, _ := statUnix(st)
	return &SafeRoot{
		base:   abs,
		root:   root,
		dev:    dev,
		strict: strict,
	}, nil
}

func (sr *SafeRoot) Close() error {
	if sr == nil || sr.root == nil {
		return nil
	}
	return sr.root.Close()
}

func (sr *SafeRoot) Base() string { return sr.base }
func (sr *SafeRoot) Dev() uint64  { return sr.dev }

func (sr *SafeRoot) DisplayPath(rel string) string {
	clean := normalizeRel(rel)
	if sr.base == "/" {
		if clean == "." {
			return "/"
		}
		return "/" + clean
	}
	if clean == "." {
		return sr.base
	}
	return filepath.Join(sr.base, filepath.FromSlash(clean))
}

func normalizeRel(rel string) string {
	c := path.Clean("/" + strings.TrimSpace(rel))
	c = strings.TrimPrefix(c, "/")
	if c == "" {
		return "."
	}
	return c
}

func (sr *SafeRoot) Lstat(rel string) (FileMeta, error) {
	info, err := sr.root.Lstat(normalizeRel(rel))
	if err != nil {
		return FileMeta{}, err
	}
	dev, uid, ctime := statUnix(info)
	if sr.strict && dev != sr.dev {
		return FileMeta{}, ErrCrossDevice
	}
	return FileMeta{
		Size:  info.Size(),
		Mode:  info.Mode(),
		Dev:   dev,
		UID:   uid,
		Mtime: info.ModTime(),
		Ctime: ctime,
	}, nil
}

// OpenRegular opens a regular file strictly inside SafeRoot, refusing symlinks and cross-device paths.
func (sr *SafeRoot) OpenRegular(rel string) (*os.File, FileMeta, error) {
	meta, err := sr.Lstat(rel)
	if err != nil {
		return nil, FileMeta{}, err
	}
	if meta.Mode&os.ModeSymlink != 0 {
		return nil, FileMeta{}, ErrSymlink
	}
	if !meta.Mode.IsRegular() {
		return nil, FileMeta{}, os.ErrInvalid
	}
	f, err := sr.root.Open(normalizeRel(rel))
	if err != nil {
		return nil, FileMeta{}, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, FileMeta{}, err
	}
	dev, uid, ctime := statUnix(fi)
	if !fi.Mode().IsRegular() || (sr.strict && dev != sr.dev) {
		_ = f.Close()
		return nil, FileMeta{}, ErrCrossDevice
	}
	return f, FileMeta{
		Size:  fi.Size(),
		Mode:  fi.Mode(),
		Dev:   dev,
		UID:   uid,
		Mtime: fi.ModTime(),
		Ctime: ctime,
	}, nil
}

// ReadFileLimited reads up to maxBytes of a regular file (returns truncated=true if more bytes exist).
func (sr *SafeRoot) ReadFileLimited(rel string, maxBytes int64) ([]byte, bool, error) {
	f, _, err := sr.OpenRegular(rel)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

// ReadLinesLimited reads lines with maxLines/maxBytes safety caps and PEM redaction before line splitting.
func (sr *SafeRoot) ReadLinesLimited(rel string, maxLines int, maxBytes int64) ([]string, bool, error) {
	data, byteTrunc, err := sr.ReadFileLimited(rel, maxBytes)
	if err != nil {
		return nil, false, err
	}
	text := model.RedactPEMPreserveLines(strings.ReplaceAll(string(data), "\r\n", "\n"))
	rawLines := strings.Split(text, "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}
	lineTrunc := false
	if maxLines > 0 && len(rawLines) > maxLines {
		rawLines = rawLines[:maxLines]
		lineTrunc = true
	}
	return rawLines, byteTrunc || lineTrunc, nil
}

// ReadTailLines reads at most the last tailBytes of a regular file (for large append-only logs like /var/log/secure),
// drops the partial first line when seeking mid-file, and masks PEM blocks before splitting lines.
func (sr *SafeRoot) ReadTailLines(rel string, tailBytes int64) ([]string, bool, error) {
	f, meta, err := sr.OpenRegular(rel)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()

	if tailBytes <= 0 {
		tailBytes = 256 * 1024
	}
	seeked := false
	if meta.Size > tailBytes {
		if _, err := f.Seek(meta.Size-tailBytes, io.SeekStart); err != nil {
			return nil, false, err
		}
		seeked = true
	}
	data, err := io.ReadAll(io.LimitReader(f, tailBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > tailBytes {
		data = data[:tailBytes]
		seeked = true
	}
	text := model.RedactPEMPreserveLines(strings.ReplaceAll(string(data), "\r\n", "\n"))
	lines := strings.Split(text, "\n")
	if seeked && len(lines) > 1 {
		lines = lines[1:]
	}
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines, seeked, nil
}

// ReadDirEntries reads directory entries inside SafeRoot, refusing symlinks and cross-device directories.
func (sr *SafeRoot) ReadDirEntries(rel string) ([]os.DirEntry, error) {
	meta, err := sr.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if meta.Mode&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !meta.Mode.IsDir() {
		return nil, os.ErrInvalid
	}
	f, err := sr.root.Open(normalizeRel(rel))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return f.ReadDir(-1)
}

// ListRegularFiles walks up to maxDepth under relDir and returns sorted slash-prefixed paths, capped at maxFiles.
func (sr *SafeRoot) ListRegularFiles(relDir string, maxDepth, maxFiles int) ([]string, bool) {
	var out []string
	trunc := false

	var walk func(cur string, depth int)
	walk = func(cur string, depth int) {
		if trunc {
			return
		}
		entries, err := sr.ReadDirEntries(cur)
		if err != nil {
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			child := path.Join(cur, e.Name())
			meta, err := sr.Lstat(child)
			if err != nil || meta.Mode&os.ModeSymlink != 0 {
				continue
			}
			if meta.Mode.IsDir() {
				if depth < maxDepth {
					walk(child, depth+1)
				}
				continue
			}
			if meta.Mode.IsRegular() {
				if maxFiles > 0 && len(out) >= maxFiles {
					trunc = true
					return
				}
				out = append(out, "/"+strings.TrimPrefix(child, "/"))
			}
		}
	}

	walk(normalizeRel(relDir), 0)
	return out, trunc
}

// SHA256File hashes a regular file up to maxBytes (returns skipped=true if file exceeds maxBytes).
func (sr *SafeRoot) SHA256File(rel string, maxBytes int64) (string, bool, error) {
	_, sum, skipped, err := sr.InspectRegular(rel, maxBytes)
	return sum, skipped, err
}

// InspectRegular opens a regular file once to classify its header ("elf" | "script" | "other")
// and compute its SHA-256 up to maxBytes without reopening the file.
func (sr *SafeRoot) InspectRegular(rel string, maxBytes int64) (kind, sha256Hex string, skipped bool, err error) {
	f, meta, err := sr.OpenRegular(rel)
	if err != nil {
		return "", "", false, err
	}
	defer func() { _ = f.Close() }()

	var hdr [4]byte
	n, readErr := io.ReadFull(f, hdr[:])
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return "", "", false, readErr
	}
	switch {
	case n >= 4 && hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F':
		kind = "elf"
	case n >= 2 && hdr[0] == '#' && hdr[1] == '!':
		kind = "script"
	default:
		kind = "other"
	}

	if maxBytes > 0 && meta.Size > maxBytes {
		return kind, "", true, nil
	}
	h := sha256.New()
	if n > 0 {
		_, _ = h.Write(hdr[:n])
	}
	if _, err := io.Copy(h, io.LimitReader(f, maxBytes)); err != nil {
		return kind, "", false, err
	}
	return kind, hex.EncodeToString(h.Sum(nil)), false, nil
}

// OpenSafeOutputFile creates or truncates an output report file with mode 0600,
// refusing symlinks, hardlinks, non-regular files, and paths inside any scanned root.
func OpenSafeOutputFile(outPath string, scanRoots []string) (*os.File, error) {
	if strings.TrimSpace(outPath) == "" {
		return nil, errors.New("empty output path")
	}
	abs, err := filepath.Abs(outPath)
	if err != nil {
		return nil, err
	}
	parentDir := filepath.Dir(abs)
	resolvedParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return nil, fmt.Errorf("output parent directory invalid: %w", err)
	}
	if filepath.Clean(resolvedParent) != filepath.Clean(parentDir) {
		return nil, fmt.Errorf("refusing symlinked parent directory: %s", parentDir)
	}
	finalPath := filepath.Join(resolvedParent, filepath.Base(abs))

	for _, r := range scanRoots {
		if r == "" || r == "/" {
			continue
		}
		rAbs, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		if res, err := filepath.EvalSymlinks(rAbs); err == nil {
			rAbs = res
		}
		if finalPath == rAbs || strings.HasPrefix(finalPath, rAbs+string(filepath.Separator)) {
			return nil, fmt.Errorf("refusing output path inside scanned snapshot root: %s", rAbs)
		}
	}

	if fi, err := os.Lstat(finalPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlink output path: %s", finalPath)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing non-regular output path: %s", finalPath)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			return nil, fmt.Errorf("refusing hardlinked output path: %s", finalPath)
		}
	}

	f, err := os.OpenFile(finalPath, os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("output fd is not a regular file: %s", finalPath)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		_ = f.Close()
		return nil, fmt.Errorf("refusing hardlinked output path: %s", finalPath)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
