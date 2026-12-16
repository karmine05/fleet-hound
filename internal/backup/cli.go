package backup

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/karmine05/fleet-hound/internal/config"
)

const cliUsage = `usage: fleethound backup [flags]

Creates a checksummed archive of the operator state in the config dir
(whitelist, publisher trust, threat feeds, audit log, worker history,
ETL watermarks). Memgraph itself is derived data and is not archived;
rebuild it with "fleethound etl --full-scan" after a restore if needed.

  default (no flags)   create a backup, then prune by retention
  --list               list backups, newest first
  --verify NAME        verify one backup end-to-end
  --verify-all         verify every backup
  --restore NAME       restore a backup into the config dir (asks to confirm)
  --yes                skip the restore confirmation (required when non-TTY)
  --with-snapshots     include snapshots/*.jsonl.gz (large; default off)
  --label TEXT         optional label baked into the archive name
  --no-prune           skip retention pruning after creating
  --config-dir DIR     config dir (default $CONFIG_DIR or ./config)
  --backup-dir DIR     archive dir (default <config-dir>/backups)

env: BACKUP_DIR, BACKUP_RETAIN_DAYS (default 30), BACKUP_RETAIN_MAX (default 50)
`

// optionalNameFlag distinguishes an absent flag from an explicitly empty
// value (--verify= means verify all; the plain flag default is absent).
type optionalNameFlag struct {
	set   bool
	value string
}

func (f *optionalNameFlag) String() string { return f.value }
func (f *optionalNameFlag) Set(s string) error {
	f.set = true
	f.value = s
	return nil
}

// Main is `fleethound backup [flags]`. Returns the exit code.
func Main(args []string) int {
	fs := flag.NewFlagSet("fleethound backup", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, cliUsage) }
	doList := fs.Bool("list", false, "list backups")
	var verify optionalNameFlag
	fs.Var(&verify, "verify", "verify one backup by name (pass --verify= to verify all)")
	verifyAll := fs.Bool("verify-all", false, "verify every backup")
	restore := fs.String("restore", "", "restore a backup by name")
	yes := fs.Bool("yes", false, "skip the restore confirmation prompt")
	withSnapshots := fs.Bool("with-snapshots", false, "include snapshots/*.jsonl.gz")
	label := fs.String("label", "", "optional label for the new archive")
	noPrune := fs.Bool("no-prune", false, "skip retention pruning after create")
	configDir := fs.String("config-dir", config.ConfigDir(), "config directory")
	backupDir := fs.String("backup-dir", "", "archive directory (default <config-dir>/backups)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "fleethound backup: unrecognized arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	outDir := *backupDir
	if outDir == "" {
		outDir = filepath.Join(*configDir, DirName)
	}
	opts := Options{
		ConfigDir:     *configDir,
		OutDir:        outDir,
		WithSnapshots: *withSnapshots,
		RetainDays:    config.Int("BACKUP_RETAIN_DAYS", DefaultRetainDays),
		RetainMax:     config.Int("BACKUP_RETAIN_MAX", DefaultRetainMax),
		NoPrune:       *noPrune,
	}

	switch {
	case *doList:
		return listCmd(outDir)
	case verify.set && verify.value != "":
		return verifyCmd(outDir, []string{verify.value})
	case *verifyAll || verify.set:
		archives, err := List(outDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "backup verify failed:", err)
			return 1
		}
		names := make([]string, 0, len(archives))
		for _, a := range archives {
			names = append(names, a.Name)
		}
		if len(names) == 0 {
			fmt.Println("No backups to verify.")
			return 0
		}
		return verifyCmd(outDir, names)
	case *restore != "":
		return restoreCmd(*restore, *yes, opts)
	default:
		return createCmd(opts, *label)
	}
}

func createCmd(opts Options, label string) int {
	opts.Kind, opts.Label = "manual", label
	arch, err := Create(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "backup failed:", err)
		return 1
	}
	fmt.Printf("✅ Backup created: %s\n", arch.Name)
	fmt.Printf("   %d file(s), %s of content, sha256 %s…\n", arch.Files, humanBytes(arch.Size), trunc8(arch.SHA256))
	fmt.Printf("   location: %s\n", arch.Path)
	return 0
}

func listCmd(outDir string) int {
	archives, err := List(outDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "backup list failed:", err)
		return 1
	}
	if len(archives) == 0 {
		fmt.Printf("No backups in %s yet. Create one with: fleethound backup\n", outDir)
		return 0
	}
	fmt.Printf("%-52s %-23s %-9s %s\n", "NAME", "CREATED_UTC", "ON-DISK", "KIND")
	for _, a := range archives {
		fmt.Printf("%-52s %-23s %-8s %s\n", a.Name, a.CreatedAt, humanBytes(a.Size), a.Kind)
	}
	fmt.Printf("\n%d backup(s) in %s\n", len(archives), outDir)
	return 0
}

func verifyCmd(outDir string, names []string) int {
	failed := 0
	for _, n := range names {
		res, err := Verify(outDir, n)
		switch {
		case err != nil:
			fmt.Printf("❌ %s: %v\n", n, err)
			failed++
		default:
			side := "no sidecar"
			if res.SHA256OK != nil && *res.SHA256OK {
				side = "sha256 ok"
			}
			fmt.Printf("✅ %s: %d entries, %d/%d manifest files verified (%s)\n",
				n, res.EntriesOK, res.FilesOK, res.FilesOK+len(res.FilesBad), side)
		}
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "\n%d of %d backup(s) FAILED verification\n", failed, len(names))
		return 1
	}
	return 0
}

func restoreCmd(name string, yes bool, opts Options) int {
	archives, err := List(opts.OutDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "backup restore failed:", err)
		return 1
	}
	found := false
	for _, a := range archives {
		if a.Name == name {
			found = true
			break
		}
	}
	if !found {
		fmt.Fprintf(os.Stderr, "backup %q not found in %s (list with: fleethound backup --list)\n", name, opts.OutDir)
		return 2
	}
	if !yes {
		if !isTTY(os.Stdin) {
			fmt.Fprintln(os.Stderr, "Refusing to restore without confirmation in non-interactive mode. Use --yes to override.")
			return 2
		}
		fmt.Fprintf(os.Stdout, "⚠️  This will OVERWRITE files in %s with the contents of %s.\nType RESTORE to continue (anything else aborts): ", opts.ConfigDir, name)
		var line string
		if _, err := fmt.Fscanln(os.Stdin, &line); err != nil || strings.TrimSpace(line) != "RESTORE" {
			fmt.Fprintln(os.Stdout, "Aborted.")
			return 0
		}
	}
	res, err := Restore(opts.OutDir, name, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "restore failed:", err)
		return 1
	}
	fmt.Printf("✅ Restored %d file(s) from %s:\n", len(res.Restored), name)
	for _, p := range res.Restored {
		fmt.Printf("   %s\n", p)
	}
	if res.PreBackup != "" {
		fmt.Printf("Pre-restore safety archive: %s\n", res.PreBackup)
	}
	fmt.Println("Memgraph was NOT touched. If the graph is stale or empty, re-sync with: fleethound etl --full-scan")
	return 0
}

func humanBytes(n int64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	v := float64(n)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return strconv.FormatInt(n, 10) + " B"
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + " " + units[i]
}

func trunc8(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// isTTY is a termios ioctl, so /dev/null (a character device but not a
// terminal) is correctly non-interactive. Same pattern as internal/etl.
func isTTY(f *os.File) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(ioctlGetTermios), uintptr(unsafe.Pointer(&t)))
	return errno == 0
}
