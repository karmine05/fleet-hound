package remediate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/karmine05/fleet-hound/internal/workerutil"
)

// Job statuses.
const (
	StatusQueued   = "queued"    // Fleet accepted the script; the host has not reported back
	StatusRemoved  = "removed"   // script ran and deleted the extension
	StatusNotFound = "not_found" // script ran and found nothing to delete
	StatusFailed   = "failed"    // script ran and failed, timed out or was refused by the host
	StatusRejected = "rejected"  // Fleet refused to queue the script
)

// maxJobs bounds the history file.
const maxJobs = 1000

// maxOutputRunes is how much script output a job keeps (the tail).
const maxOutputRunes = 4000

// Job is one removal run on one host.
type Job struct {
	ExtensionKey string `json:"extension_key"`
	ExtensionID  string `json:"extension_id"`
	Store        string `json:"store"`
	DisplayName  string `json:"display_name"`
	FleetHostID  int64  `json:"fleet_host_id"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Block        bool   `json:"block_reinstall"`
	ExecutionID  string `json:"execution_id,omitempty"`
	Status       string `json:"status"`
	ExitCode     *int64 `json:"exit_code"`
	Removed      int    `json:"removed_paths"`
	BlockState   string `json:"block_state,omitempty"`
	Detail       string `json:"detail,omitempty"`
	Output       string `json:"output,omitempty"`
	RequestedAt  string `json:"requested_at"`
	UpdatedAt    string `json:"updated_at"`
}

// Pending reports whether the job still waits for the host.
func (j Job) Pending() bool { return j.Status == StatusQueued }

// parseISOTime accepts the RFC3339 variants used by Fleet, app.PyISO and
// graph edge timestamps.
func parseISOTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// AlreadyRemoved reports whether this latest removal job says the extension
// is already gone and the graph has not caught up yet. If the graph's
// INSTALLED_ON edge was first observed after the job finished, the extension
// was reinstalled later and another removal is legitimate.
func (j Job) AlreadyRemoved(installFirstSeen string) bool {
	if j.Status != StatusRemoved && j.Status != StatusNotFound {
		return false
	}
	if seen, ok := parseISOTime(installFirstSeen); ok {
		jobAt := j.UpdatedAt
		if jobAt == "" {
			jobAt = j.RequestedAt
		}
		if done, ok := parseISOTime(jobAt); ok && seen.After(done) {
			return false
		}
	}
	return true
}

// TailOutput keeps the last maxOutputRunes of script output.
func TailOutput(s string) string {
	r := []rune(s)
	if len(r) <= maxOutputRunes {
		return s
	}
	return string(r[len(r)-maxOutputRunes:])
}

// Store is the job history file (JSON array, newest last). The server is one
// process, so a mutex is enough to serialise read-modify-write.
type Store struct {
	path string
	mu   sync.Mutex
}

// NewStore returns the store kept at path.
func NewStore(path string) *Store { return &Store{path: path} }

// load returns the stored history. A missing file is an empty history; a
// read or parse failure is an error so the next write never silently replaces
// corrupted history with only the new job.
func (s *Store) load() ([]Job, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read uninstall jobs: %w", err)
	}
	var jobs []Job
	if err := json.Unmarshal(data, &jobs); err != nil {
		return nil, fmt.Errorf("parse uninstall jobs %s: %w", s.path, err)
	}
	return jobs, nil
}

func (s *Store) save(jobs []Job) error {
	if len(jobs) > maxJobs {
		jobs = jobs[len(jobs)-maxJobs:]
	}
	if err := workerutil.AtomicWriteJSON(s.path, jobs, ".uninstall."); err != nil {
		return fmt.Errorf("save uninstall jobs: %w", err)
	}
	return nil
}

// ForKey returns the jobs of one extension, oldest first.
func (s *Store) ForKey(key string) []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	jobs, err := s.load()
	if err != nil {
		return nil
	}
	var out []Job
	for _, j := range jobs {
		if j.ExtensionKey == key {
			out = append(out, j)
		}
	}
	return out
}

// Append adds jobs to the history.
func (s *Store) Append(jobs ...Job) error {
	if len(jobs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.load()
	if err != nil {
		return err
	}
	return s.save(append(existing, jobs...))
}

// Update replaces stored jobs that share an execution id with one of updated.
func (s *Store) Update(updated []Job) error {
	if len(updated) == 0 {
		return nil
	}
	byExec := make(map[string]Job, len(updated))
	for _, j := range updated {
		byExec[j.ExecutionID] = j
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	jobs, err := s.load()
	if err != nil {
		return err
	}
	for i := range jobs {
		if u, ok := byExec[jobs[i].ExecutionID]; ok && jobs[i].ExecutionID != "" {
			jobs[i] = u
		}
	}
	return s.save(jobs)
}

// Latest keeps the newest job per host from jobs (oldest first input).
func Latest(jobs []Job) map[int64]Job {
	out := make(map[int64]Job, len(jobs))
	for _, j := range jobs {
		out[j.FleetHostID] = j
	}
	return out
}
