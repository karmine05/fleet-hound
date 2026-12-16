// Package backup creates, lists, verifies, prunes and restores timestamped
// archives of the operator state in config/. The graph in Memgraph is derived
// data (rebuildable with `fleethound etl --full-scan`); everything in config/
// is not: software approvals, publisher trust decisions, threat-feed config,
// the audit trail, worker history and the snapshot timeline. This package is
// the due-diligence layer around that directory: checksummed archives, a
// manifest with per-file hashes, retention pruning, verified restore, and an
// automatic safety net before `clear-db` (which deletes snapshots and the
// whitelist).
package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Retention and naming defaults (documented in .env.example + README).
const (
	DefaultRetainDays = 30
	DefaultRetainMax  = 50
	DirName           = "backups"
	NamePrefix        = "fleethound-"
	ArchiveExt        = ".tar.gz"
	SidecarExt        = ".sha256"
	manifestName      = "manifest.json"
	SchemaV1          = "fleet-hound-backup-v1"
)

// stateFiles are the operator-authored files backed up by default. Missing
// files are skipped silently (a fresh install has no whitelist yet); an
// archive with zero files is an error.
var stateFiles = []string{
	"whitelist.json",
	"known_publishers.json",
	"extension_threat_feeds.json",
	"audit.log",
	"ooda_status.json",
	"ooda_cycles.jsonl",
	"ooda_findings.json",
	"enricher_status.json",
	"extension_status.json",
	"extension_uninstall_jobs.json",
	".state.json",
}

// Options configures Create/Prune/Restore.
type Options struct {
	ConfigDir     string           // directory holding operator state (default "config")
	OutDir        string           // archive directory (default <ConfigDir>/backups)
	WithSnapshots bool             // include snapshots/*.jsonl.gz
	RetainDays    int              // 0 = DefaultRetainDays; prune archives older than this
	RetainMax     int              // 0 = DefaultRetainMax; keep at most this many newest
	Kind          string           // "manual" (default), "pre-clear-db", "pre-restore"
	Label         string           // optional, sanitized into the file name
	NoPrune       bool             // skip retention pruning after Create
	Now           func() time.Time // injectable clock for tests; nil = time.Now
}

// ManifestFile is one archived file with its integrity hash.
type ManifestFile struct {
	Path   string `json:"path"` // path relative to the config dir
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is stored as manifest.json, the last entry of every archive.
type Manifest struct {
	CreatedAt     string         `json:"created_at"` // RFC3339 UTC
	Kind          string         `json:"kind"`
	Label         string         `json:"label,omitempty"`
	Schema        string         `json:"schema"` // SchemaV1
	SnapshotCount int            `json:"snapshot_count,omitempty"`
	Files         []ManifestFile `json:"files"`
}

// Archive describes a created or listed backup.
type Archive struct {
	Name       string `json:"name"` // file name, e.g. fleethound-20260711-093000Z.tar.gz
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
	HasSidecar bool   `json:"has_sidecar"`
	CreatedAt  string `json:"created_at"`
	Kind       string `json:"kind"`
	Label      string `json:"label,omitempty"`
	Files      int    `json:"files"`
}

var nameRE = regexp.MustCompile(`^fleethound-(\d{8}-\d{6})Z?(?:-([a-z0-9][a-z0-9_-]*))?\.tar\.gz$`)

func (o *Options) applyDefaults() {
	if o.ConfigDir == "" {
		o.ConfigDir = "config"
	}
	if o.OutDir == "" {
		o.OutDir = filepath.Join(o.ConfigDir, DirName)
	}
	if o.RetainDays <= 0 {
		o.RetainDays = DefaultRetainDays
	}
	if o.RetainMax <= 0 {
		o.RetainMax = DefaultRetainMax
	}
	if o.Kind == "" {
		o.Kind = "manual"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

// sanitizeLabel keeps the label safe for a file name.
func sanitizeLabel(label string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(label) {
		if b.Len() < 40 && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// Create writes a timestamped, checksummed archive of the operator state and
// returns its Archive. The archive is written to a temp file and renamed, so
// a crash mid-write never leaves a half archive under a valid name.
func Create(o Options) (Archive, error) {
	o.applyDefaults()
	if err := os.MkdirAll(o.OutDir, 0o750); err != nil {
		return Archive{}, fmt.Errorf("backup: create out dir: %w", err)
	}

	// Collect the source files (relative path -> absolute path).
	type entry struct{ rel, abs string }
	var entries []entry
	add := func(rel string) {
		abs := filepath.Join(o.ConfigDir, filepath.FromSlash(rel))
		if st, err := os.Stat(abs); err == nil && st.Mode().IsRegular() {
			entries = append(entries, entry{rel, abs})
		}
	}
	for _, f := range stateFiles {
		add(f)
	}
	snapCount := 0
	if o.WithSnapshots {
		matches, err := filepath.Glob(filepath.Join(o.ConfigDir, "snapshots", "*.jsonl.gz"))
		if err != nil {
			return Archive{}, fmt.Errorf("backup: glob snapshots: %w", err)
		}
		sort.Strings(matches)
		for _, m := range matches {
			if st, err := os.Stat(m); err == nil && st.Mode().IsRegular() {
				entries = append(entries, entry{"snapshots/" + filepath.Base(m), m})
				snapCount++
			}
		}
	}
	if len(entries) == 0 {
		return Archive{}, errors.New("backup: nothing to back up (no state files found in " + o.ConfigDir + ")")
	}

	now := o.Now().UTC()
	label := sanitizeLabel(o.Label)
	name := uniqueName(o.OutDir, now, label)
	finalPath := filepath.Join(o.OutDir, name)
	tmpPath := finalPath + ".tmp"

	manifest := Manifest{
		CreatedAt:     now.Format(time.RFC3339),
		Kind:          o.Kind,
		Label:         label,
		Schema:        SchemaV1,
		SnapshotCount: snapCount,
	}

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return Archive{}, fmt.Errorf("backup: create temp archive: %w", err)
	}
	sum := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(f, sum))
	tw := tar.NewWriter(gz)

	total := int64(0)
	fail := func(err error) (Archive, error) {
		tw.Close()
		gz.Close()
		f.Close()
		os.Remove(tmpPath)
		return Archive{}, err
	}
	for _, e := range entries {
		h, err := archiveFile(tw, e.rel, e.abs)
		if err != nil {
			return fail(err)
		}
		manifest.Files = append(manifest.Files, h)
		total += h.Size
	}
	// Manifest goes in last so everything it describes is already archived.
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fail(fmt.Errorf("backup: marshal manifest: %w", err))
	}
	if err := writeTarBytes(tw, manifestName, mb); err != nil {
		return fail(err)
	}
	if err := tw.Close(); err != nil {
		return fail(fmt.Errorf("backup: close tar: %w", err))
	}
	if err := gz.Close(); err != nil {
		return fail(fmt.Errorf("backup: close gzip: %w", err))
	}
	if err := f.Close(); err != nil {
		os.Remove(tmpPath)
		return fail(fmt.Errorf("backup: close archive: %w", err))
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		os.Remove(tmpPath)
		return fail(fmt.Errorf("backup: rename archive: %w", err))
	}

	digest := hex.EncodeToString(sum.Sum(nil))
	if err := os.WriteFile(finalPath+SidecarExt, []byte(digest+"  "+name+"\n"), 0o640); err != nil {
		return Archive{}, fmt.Errorf("backup: write checksum sidecar: %w", err)
	}

	arch := Archive{
		Name: name, Path: finalPath, Size: total, SHA256: digest, HasSidecar: true,
		CreatedAt: manifest.CreatedAt, Kind: o.Kind, Label: label, Files: len(entries),
	}
	appendAudit(o.ConfigDir, "backup.create", fmt.Sprintf("%s kind=%s files=%d bytes=%d sha256=%s",
		name, o.Kind, arch.Files, total, digest))
	if !o.NoPrune {
		// Pruning failures must not fail the backup that just succeeded.
		if _, err := Prune(o.OutDir, o.RetainDays, o.RetainMax); err != nil {
			appendAudit(o.ConfigDir, "backup.prune_error", err.Error())
		}
	}
	return arch, nil
}

// uniqueName builds fleethound-<ts>Z[-label].tar.gz, appending -2, -3, ... on
// collision so two backups in the same second never overwrite each other.
func uniqueName(outDir string, now time.Time, label string) string {
	stem := NamePrefix + now.Format("20060102-150405") + "Z"
	if label != "" {
		stem += "-" + label
	}
	name := stem + ArchiveExt
	for i := 2; ; i++ {
		_, err := os.Stat(filepath.Join(outDir, name))
		if errors.Is(err, os.ErrNotExist) {
			return name
		}
		if err != nil {
			return name // unreadable dir: let Create's open fail loudly
		}
		name = fmt.Sprintf("%s-%d%s", stem, i, ArchiveExt)
	}
}

// archiveFile adds one file to the tar and returns its manifest entry.
func archiveFile(tw *tar.Writer, rel, abs string) (ManifestFile, error) {
	fh, err := os.Open(abs)
	if err != nil {
		return ManifestFile{}, fmt.Errorf("backup: open %s: %w", rel, err)
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return ManifestFile{}, fmt.Errorf("backup: stat %s: %w", rel, err)
	}
	hdr := &tar.Header{
		Name:    filepath.ToSlash(rel),
		Mode:    int64(st.Mode().Perm()),
		Size:    st.Size(),
		ModTime: st.ModTime().UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return ManifestFile{}, fmt.Errorf("backup: tar header %s: %w", rel, err)
	}
	hsum := sha256.New()
	n, err := io.Copy(io.MultiWriter(tw, hsum), fh)
	if err != nil {
		return ManifestFile{}, fmt.Errorf("backup: archive %s: %w", rel, err)
	}
	if n != st.Size() {
		return ManifestFile{}, fmt.Errorf("backup: %s changed size while archiving", rel)
	}
	return ManifestFile{Path: filepath.ToSlash(rel), Size: n, SHA256: hex.EncodeToString(hsum.Sum(nil))}, nil
}

func writeTarBytes(tw *tar.Writer, name string, data []byte) error {
	hdr := &tar.Header{Name: name, Mode: 0o640, Size: int64(len(data)), ModTime: time.Now().UTC(), Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// List returns the archives in dir, newest first. It stats only (no hashing):
// snapshot-inclusive archives can be hundreds of MB and listing must stay
// instant. Use Verify for integrity.
func List(dir string) ([]Archive, error) {
	dirs, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Archive
	for _, de := range dirs {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ArchiveExt) {
			continue
		}
		m := nameRE.FindStringSubmatch(de.Name())
		if m == nil {
			continue
		}
		st, err := de.Info()
		if err != nil {
			continue
		}
		ts, perr := time.Parse("20060102-150405", m[1])
		if perr != nil {
			ts = st.ModTime()
		}
		a := Archive{
			Name: de.Name(), Path: filepath.Join(dir, de.Name()),
			Size: st.Size(), CreatedAt: ts.UTC().Format(time.RFC3339),
			Kind: kindFromLabel(m[2]), Label: m[2],
		}
		if _, err := os.Stat(a.Path + SidecarExt); err == nil {
			a.HasSidecar = true
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

func kindFromLabel(label string) string {
	switch label {
	case "pre-clear-db":
		return "pre-clear-db"
	case "pre-restore":
		return "pre-restore"
	}
	return "manual"
}

// VerifyResult is what Verify reports for one archive.
type VerifyResult struct {
	Archive   Archive
	SHA256OK  *bool // nil when no sidecar exists to compare against
	FilesOK   int
	FilesBad  []string
	EntriesOK int
}

// Verify checks one archive end to end: sidecar checksum (when present), gzip
// and tar integrity, tar-slip-safe entry names, and every manifest file's
// hash against the streamed content.
func Verify(dir, name string) (VerifyResult, error) {
	if !nameRE.MatchString(name) {
		return VerifyResult{}, fmt.Errorf("backup: %q is not a fleet-hound archive name", name)
	}
	path := filepath.Join(dir, name)
	st, err := os.Stat(path)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("backup: archive not found: %s", name)
	}
	res := VerifyResult{Archive: Archive{Name: name, Path: path, Size: st.Size(),
		CreatedAt: st.ModTime().UTC().Format(time.RFC3339), Kind: "manual"}}
	if m := nameRE.FindStringSubmatch(name); m != nil {
		res.Archive.Label, res.Archive.Kind = m[2], kindFromLabel(m[2])
	}

	// Sidecar checksum, when present.
	digest, err := hashFile(path)
	if err != nil {
		return res, err
	}
	res.Archive.SHA256 = digest
	if side, err := os.ReadFile(path + SidecarExt); err == nil {
		fields := strings.Fields(string(side))
		if len(fields) == 0 {
			return res, fmt.Errorf("backup: %s empty sha256 sidecar", name)
		}
		want := fields[0]
		ok := want == digest
		res.SHA256OK = &ok
		if !ok {
			return res, fmt.Errorf("backup: %s sha256 mismatch (sidecar %s, actual %s)", name, want, digest)
		}
	}

	// Pass 1: integrity + entry names (content discarded).
	entries, manifest, err := streamArchive(path)
	if err != nil {
		return res, fmt.Errorf("backup: %s: %w", name, err)
	}
	res.EntriesOK = entries
	if manifest == nil {
		return res, errors.New("backup: " + name + " has no manifest.json")
	}
	if err := validateManifestPaths(manifest); err != nil {
		return res, fmt.Errorf("backup: %s: %w", name, err)
	}
	res.Archive.CreatedAt = manifest.CreatedAt
	res.Archive.Kind, res.Archive.Label = manifest.Kind, manifest.Label

	// Pass 2: per-file manifest hashes.
	res.FilesOK, res.FilesBad, err = verifyManifestFiles(path, manifest)
	if err != nil {
		return res, err
	}
	return res, nil
}

// streamArchive reads the whole archive once, checking names and gzip/tar
// integrity; it returns the entry count and the manifest (if any).
func streamArchive(path string) (int, *Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return 0, nil, fmt.Errorf("not valid gzip: %w", err)
	}
	tr := tar.NewReader(gr)
	entries := 0
	var manifest *Manifest
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return entries, manifest, fmt.Errorf("tar corrupted: %w", err)
		}
		if !safeEntryName(hdr.Name) {
			return entries, manifest, fmt.Errorf("unsafe entry name %q", hdr.Name)
		}
		entries++
		if hdr.Name == manifestName {
			data, err := io.ReadAll(io.LimitReader(tr, 4<<20))
			if err != nil {
				return entries, manifest, fmt.Errorf("read manifest: %w", err)
			}
			var m Manifest
			if err := json.Unmarshal(data, &m); err != nil {
				return entries, manifest, fmt.Errorf("manifest unreadable: %w", err)
			}
			manifest = &m
			continue
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return entries, manifest, err
		}
	}
	// A truncated gzip stream can surface late; confirm the gzip footer too.
	if err := gr.Close(); err != nil {
		return entries, manifest, fmt.Errorf("gzip corrupted: %w", err)
	}
	return entries, manifest, nil
}

func verifyManifestFiles(path string, manifest *Manifest) (ok int, bad []string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return 0, nil, err
	}
	tr := tar.NewReader(gr)
	want := make(map[string]string, len(manifest.Files))
	for _, mf := range manifest.Files {
		if !safeEntryName(mf.Path) || mf.Path == manifestName {
			return 0, nil, fmt.Errorf("unsafe manifest path %q", mf.Path)
		}
		want[mf.Path] = mf.SHA256
	}
	seen := make(map[string]bool, len(want))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ok, bad, err
		}
		hash, known := want[hdr.Name]
		if !known || hdr.Name == manifestName {
			if _, err := io.Copy(io.Discard, tr); err != nil {
				return ok, bad, err
			}
			continue
		}
		hsum := sha256.New()
		if _, err := io.Copy(hsum, tr); err != nil {
			return ok, bad, err
		}
		seen[hdr.Name] = true
		if hex.EncodeToString(hsum.Sum(nil)) != hash {
			bad = append(bad, hdr.Name)
		} else {
			ok++
		}
	}
	if len(bad) > 0 {
		return ok, bad, fmt.Errorf("%d file(s) failed hash check: %s", len(bad), strings.Join(bad, ", "))
	}
	var missing []string
	for p := range want {
		if !seen[p] {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return ok, bad, fmt.Errorf("%d manifest file(s) missing from archive: %s", len(missing), strings.Join(missing, ", "))
	}
	return ok, bad, nil
}

// validateManifestPaths rejects manifest entries that are absolute, traverse
// outside the archive/config root, or point at the manifest itself.
func validateManifestPaths(m *Manifest) error {
	for _, mf := range m.Files {
		if !safeEntryName(mf.Path) || mf.Path == manifestName {
			return fmt.Errorf("unsafe manifest path %q", mf.Path)
		}
		clean := filepath.ToSlash(filepath.Clean(mf.Path))
		if clean == "." || clean != filepath.ToSlash(mf.Path) {
			return fmt.Errorf("unsafe manifest path %q", mf.Path)
		}
	}
	return nil
}

// safeEntryName rejects absolute paths and any traversal out of the archive
// root (tar-slip), defense in depth even though Create only writes relative
// names.
func safeEntryName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(name))
	return !strings.HasPrefix(clean, "../") && clean != ".."
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hsum := sha256.New()
	if _, err := io.Copy(hsum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hsum.Sum(nil)), nil
}

// RestoreResult reports what Restore wrote.
type RestoreResult struct {
	Archive   string
	Restored  []string
	PreBackup string // safety archive name of the state being replaced
}

// Restore verifies the archive, extracts it to a temp dir, hash-checks every
// manifest file, takes a pre-restore backup of the current state, then copies
// the archived files over config/. Files not in the archive are untouched;
// nothing is ever deleted.
func Restore(dir, name string, o Options) (RestoreResult, error) {
	o.applyDefaults()
	if _, err := Verify(dir, name); err != nil {
		return RestoreResult{}, err
	}

	tmp, err := os.MkdirTemp(o.OutDir, ".restore-")
	if err != nil {
		return RestoreResult{}, fmt.Errorf("backup: temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)

	if err := extractArchive(filepath.Join(dir, name), tmp); err != nil {
		return RestoreResult{}, err
	}

	mb, err := os.ReadFile(filepath.Join(tmp, manifestName))
	if err != nil {
		return RestoreResult{}, fmt.Errorf("backup: manifest missing after extract: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(mb, &manifest); err != nil {
		return RestoreResult{}, fmt.Errorf("backup: manifest unreadable: %w", err)
	}
	if err := validateManifestPaths(&manifest); err != nil {
		return RestoreResult{}, fmt.Errorf("backup: %w", err)
	}
	out := RestoreResult{Archive: name}
	for _, mf := range manifest.Files {
		sum, err := hashFile(filepath.Join(tmp, filepath.FromSlash(mf.Path)))
		if err != nil {
			return out, fmt.Errorf("backup: extracted %s missing: %w", mf.Path, err)
		}
		if sum != mf.SHA256 {
			return out, fmt.Errorf("backup: extracted %s failed hash check", mf.Path)
		}
	}

	// Safety net: archive the current state before overwriting it.
	if pre, err := Create(Options{
		ConfigDir: o.ConfigDir, OutDir: o.OutDir, Kind: "pre-restore",
		Label: "pre-restore", RetainDays: o.RetainDays, RetainMax: o.RetainMax,
		Now: o.Now, NoPrune: true,
	}); err == nil {
		out.PreBackup = pre.Name
	} else if !strings.Contains(err.Error(), "nothing to back up") {
		// A real failure (disk full, permissions) must not block a restore
		// the operator explicitly asked for; surface it in the result.
		out.PreBackup = "failed: " + err.Error()
	}

	for _, mf := range manifest.Files {
		dst := filepath.Join(o.ConfigDir, filepath.FromSlash(mf.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return out, fmt.Errorf("backup: mkdir for %s: %w", mf.Path, err)
		}
		if err := copyFile(filepath.Join(tmp, filepath.FromSlash(mf.Path)), dst, 0o640); err != nil {
			return out, fmt.Errorf("backup: restore %s: %w", mf.Path, err)
		}
		out.Restored = append(out.Restored, mf.Path)
	}
	sort.Strings(out.Restored)
	appendAudit(o.ConfigDir, "backup.restore", fmt.Sprintf("%s files=%d pre_restore=%s", name, len(out.Restored), out.PreBackup))
	return out, nil
}

// extractArchive unpacks a verified archive into dir, refusing unsafe names.
func extractArchive(archivePath, dir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("backup: not valid gzip: %w", err)
	}
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("backup: tar corrupted: %w", err)
		}
		if !safeEntryName(hdr.Name) {
			return fmt.Errorf("backup: unsafe entry name %q", hdr.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(hdr.Name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			dst, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fs.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			if _, err := io.Copy(dst, io.LimitReader(tr, hdr.Size+1)); err != nil {
				dst.Close()
				return err
			}
			if err := dst.Close(); err != nil {
				return err
			}
		}
	}
}

func copyFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// Prune deletes archives older than retainDays, then keeps only the newest
// retainMax. It returns the deleted names. Only fleet-hound-*.tar.gz (and
// their .sha256 sidecars) are ever touched.
func Prune(dir string, retainDays, retainMax int) ([]string, error) {
	if retainDays <= 0 {
		retainDays = DefaultRetainDays
	}
	if retainMax <= 0 {
		retainMax = DefaultRetainMax
	}
	entries, err := List(dir)
	if err != nil {
		return nil, err
	}
	var deleted []string
	cutoff := time.Now().Add(-time.Duration(retainDays) * 24 * time.Hour)
	keep := make([]Archive, 0, len(entries))
	for _, a := range entries {
		ts, err := time.Parse(time.RFC3339, a.CreatedAt)
		if err == nil && ts.Before(cutoff) {
			deleted = append(deleted, a.Name)
			continue
		}
		keep = append(keep, a)
	}
	if len(keep) > retainMax {
		for _, a := range keep[retainMax:] {
			deleted = append(deleted, a.Name)
		}
	}
	for _, name := range deleted {
		for _, p := range []string{filepath.Join(dir, name), filepath.Join(dir, name+SidecarExt)} {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return deleted, fmt.Errorf("backup: prune %s: %w", p, err)
			}
		}
	}
	return deleted, nil
}

// appendAudit writes the same "<utc> - <action> - <details>" line the server
// audit log uses, best effort: a backup must not fail because its own log
// line could not be written.
func appendAudit(configDir, action, details string) {
	line := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z") + " - " + action + " - " +
		strings.ReplaceAll(strings.ReplaceAll(details, "\n", `\n`), "\r", `\r`) + "\n"
	f, err := os.OpenFile(filepath.Join(configDir, "audit.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = io.WriteString(f, line)
}
