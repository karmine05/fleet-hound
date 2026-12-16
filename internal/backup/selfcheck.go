package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// SelfCheck exercises archive safety and naming invariants without a Fleet
// or Memgraph dependency: label parsing, sidecar/panic guards, manifest path
// traversal, missing archived files, and restore's non-pruning safety net.
func SelfCheck() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("backup self-check failed: %v", r)
		}
	}()
	must := func(cond bool, format string, args ...any) {
		if !cond {
			panic(fmt.Sprintf(format, args...))
		}
	}
	writeArchive := func(dir, name string, files map[string][]byte, manifest *Manifest) {
		f, werr := os.Create(filepath.Join(dir, name))
		must(werr == nil, "create archive: %v", werr)
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		for p, body := range files {
			must(tw.WriteHeader(&tar.Header{Name: p, Mode: 0o640, Size: int64(len(body))}) == nil, "tar header")
			_, _ = tw.Write(body)
		}
		if manifest != nil {
			mb, merr := json.Marshal(manifest)
			must(merr == nil, "manifest marshal: %v", merr)
			must(tw.WriteHeader(&tar.Header{Name: manifestName, Mode: 0o640, Size: int64(len(mb))}) == nil, "manifest header")
			_, _ = tw.Write(mb)
		}
		must(tw.Close() == nil && gz.Close() == nil && f.Close() == nil, "close archive")
	}
	sha := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}

	cfg, terr := os.MkdirTemp("", "backup-selfcheck-*")
	must(terr == nil, "temp config: %v", terr)
	defer os.RemoveAll(cfg)
	must(os.WriteFile(filepath.Join(cfg, "whitelist.json"), []byte(`{"approved":["slack"]}`), 0o640) == nil, "write state")

	// Labels with underscores must round-trip through List/Verify.
	now := time.Date(2026, 7, 11, 9, 30, 0, 0, time.UTC)
	arch, cerr := Create(Options{ConfigDir: cfg, Label: "foo_bar", Now: func() time.Time { return now }, NoPrune: true})
	must(cerr == nil, "create underscore label: %v", cerr)
	listed, lerr := List(filepath.Join(cfg, DirName))
	must(lerr == nil && len(listed) == 1 && listed[0].Name == arch.Name, "list underscore label: %v %v", lerr, listed)
	_, verr := Verify(filepath.Join(cfg, DirName), arch.Name)
	must(verr == nil, "verify underscore label: %v", verr)

	// Empty sidecar must be a clean error, not an index panic.
	must(os.WriteFile(filepath.Join(cfg, DirName, arch.Name+SidecarExt), nil, 0o640) == nil, "truncate sidecar")
	_, verr = Verify(filepath.Join(cfg, DirName), arch.Name)
	must(verr != nil && strings.Contains(verr.Error(), "empty sha256 sidecar"), "empty sidecar: %v", verr)

	// Manifest path traversal is rejected by Verify/Restore.
	evilName := "fleethound-20260711-093000Z-evil.tar.gz"
	traversal := &Manifest{Schema: SchemaV1, Kind: "manual", Files: []ManifestFile{{Path: "../outside.txt", SHA256: sha([]byte("x"))}}}
	writeArchive(filepath.Join(cfg, DirName), evilName, map[string][]byte{"whitelist.json": []byte("x")}, traversal)
	if _, verr = Verify(filepath.Join(cfg, DirName), evilName); verr == nil || !strings.Contains(verr.Error(), "unsafe manifest path") {
		panic(fmt.Sprintf("manifest traversal accepted: %v", verr))
	}
	if _, rerr := Restore(filepath.Join(cfg, DirName), evilName, Options{ConfigDir: cfg}); rerr == nil {
		panic("restore accepted manifest traversal")
	}

	// A manifest entry missing from the archive must fail verification.
	missingName := "fleethound-20260711-093000Z-missing.tar.gz"
	missing := &Manifest{Schema: SchemaV1, Kind: "manual", Files: []ManifestFile{
		{Path: "whitelist.json", SHA256: sha([]byte(`{}`))},
		{Path: "audit.log", SHA256: sha([]byte("x"))},
	}}
	writeArchive(filepath.Join(cfg, DirName), missingName, map[string][]byte{"whitelist.json": []byte(`{}`)}, missing)
	if _, verr = Verify(filepath.Join(cfg, DirName), missingName); verr == nil || !strings.Contains(verr.Error(), "missing from archive") {
		panic(fmt.Sprintf("missing manifest file accepted: %v", verr))
	}

	// Restoring an old archive must not let the pre-restore prune delete it.
	must(os.RemoveAll(filepath.Join(cfg, DirName)) == nil, "clear backups")
	oldNow := time.Now().AddDate(0, 0, -60)
	oldArch, cerr := Create(Options{ConfigDir: cfg, Now: func() time.Time { return oldNow }, NoPrune: true, RetainDays: 30})
	must(cerr == nil, "create old archive: %v", cerr)
	_, rerr := Restore(filepath.Join(cfg, DirName), oldArch.Name, Options{ConfigDir: cfg, RetainDays: 30})
	must(rerr == nil, "restore old archive: %v", rerr)
	if _, serr := os.Stat(oldArch.Path); serr != nil {
		panic(fmt.Sprintf("restore pruned the archive being restored: %v", serr))
	}
	return nil
}
