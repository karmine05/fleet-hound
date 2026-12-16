package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/karmine05/fleet-hound/internal/workerutil"
)

// ViewEntry is one named saved graph view: the reading state the UI
// snapshots (scope params string, layout + colour mode, pin tray) plus the
// server-assigned save timestamp (unix millis, newest-first ordering).
type ViewEntry struct {
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	Layout    string `json:"layout,omitempty"`
	ColorMode string `json:"colorMode,omitempty"`
	Pins      []any  `json:"pins,omitempty"`
	Ts        int64  `json:"ts"`
}

// ViewStore persists named views to a single JSON file, following the
// whitelist pattern: exclusive flock on "<Path>.lock" for the read-modify-
// write, atomic temp+rename save. Corrupted or missing files load as empty
// (logged), never fatal — a view file is convenience state, not fleet truth.
type ViewStore struct {
	Path string
}

// ViewStoreCap bounds the stored views; the oldest is evicted on overflow
// (same cap the localStorage V1 used).
const ViewStoreCap = 20

// Load returns the stored views, newest first. Missing/corrupt file yields
// an empty slice.
func (s *ViewStore) Load() []ViewEntry {
	data, err := os.ReadFile(s.Path)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Error("Error loading views", "err", err)
		}
		return []ViewEntry{}
	}
	var entries []ViewEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		slog.Error("Error parsing views JSON (corrupted file?)", "err", err)
		return []ViewEntry{}
	}
	if entries == nil {
		entries = []ViewEntry{}
	}
	return entries
}

func (s *ViewStore) save(entries []ViewEntry) error {
	if entries == nil {
		entries = []ViewEntry{}
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fmt.Errorf("encode views: %w", err)
	}
	if err := workerutil.AtomicWriteFile(s.Path, data, filepath.Base(s.Path)+"."); err != nil {
		return fmt.Errorf("save views: %w", err)
	}
	return nil
}

// withLock runs fn under the exclusive flock, mirroring Whitelist.Add.
func (s *ViewStore) withLock(ctx context.Context, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o750); err != nil {
		return fmt.Errorf("mkdir views dir: %w", err)
	}
	lf, err := os.OpenFile(s.Path+".lock", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open views lock: %w", err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock views: %w", err)
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) //nolint:errcheck
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

// Upsert inserts or replaces the entry with the same exact name (the
// localStorage V1 matched names exactly; keeping that avoids near-duplicate
// "Homelab" vs "homelab" views), keeps the list newest-first and evicts the
// oldest beyond ViewStoreCap. Returns the stored list.
func (s *ViewStore) Upsert(ctx context.Context, e ViewEntry) ([]ViewEntry, error) {
	var out []ViewEntry
	err := s.withLock(ctx, func() error {
		entries := s.Load()
		replaced := false
		for i := range entries {
			if entries[i].Name == e.Name {
				entries[i] = e
				replaced = true
				break
			}
		}
		if !replaced {
			entries = append(entries, e)
		}
		// Newest first; evict from the tail. Full sort (not insertion from
		// index 1) so a replaced entry whose timestamp is older than its old
		// neighbours still lands in the right place.
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Ts > entries[j].Ts })
		if len(entries) > ViewStoreCap {
			entries = entries[:ViewStoreCap]
		}
		if err := s.save(entries); err != nil {
			return err
		}
		out = entries
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Delete removes the exactly-named view. Returns the stored list; deleting
// an absent name is a no-op, not an error.
func (s *ViewStore) Delete(ctx context.Context, name string) ([]ViewEntry, error) {
	var out []ViewEntry
	err := s.withLock(ctx, func() error {
		entries := s.Load()
		kept := entries[:0:0]
		for _, e := range entries {
			if e.Name != name {
				kept = append(kept, e)
			}
		}
		if err := s.save(kept); err != nil {
			return err
		}
		out = kept
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
