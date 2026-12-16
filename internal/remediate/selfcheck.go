package remediate

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

// SelfCheck verifies the IDE/browser removal script builders and runs the
// POSIX IDE script against throwaway home trees: uninstall for VS Code-family
// editors, JetBrains and Atom, plus the AllowedExtensions policy merge.
func SelfCheck() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("remediation self-check failed: %v", r)
		}
	}()
	must := func(cond bool, format string, args ...any) {
		if !cond {
			panic(fmt.Sprintf(format, args...))
		}
	}

	// A completed removal suppresses a pointless re-run while the graph still
	// lists the extension, but a later reinstall (new edge first_seen) is allowed.
	removedJob := Job{Status: StatusRemoved, UpdatedAt: "2026-12-16T16:00:00Z"}
	must(removedJob.AlreadyRemoved("2026-11-10T19:00:00+00:00"), "stale removed job must suppress re-run")
	must(removedJob.AlreadyRemoved(""), "removed job without edge timestamp must suppress")
	must(!removedJob.AlreadyRemoved("2026-12-16T17:00:00+00:00"), "new install after removal must be eligible")
	must(!(Job{Status: StatusFailed, UpdatedAt: removedJob.UpdatedAt}).AlreadyRemoved("2026-11-10T19:00:00+00:00"),
		"failed job must stay retryable")
	must((Job{Status: StatusNotFound, RequestedAt: removedJob.UpdatedAt}).AlreadyRemoved("2026-11-10T19:00:00+00:00"),
		"not_found job must suppress re-run")

	// Corrupted job history must fail writes instead of being overwritten.
	jobsDir, err := os.MkdirTemp("", "remediate-selfcheck-*")
	must(err == nil, "jobs temp dir: %v", err)
	defer os.RemoveAll(jobsDir)
	jobsPath := filepath.Join(jobsDir, "jobs.json")
	must(os.WriteFile(jobsPath, []byte("{not json"), 0o600) == nil, "write corrupt jobs")
	store := NewStore(jobsPath)
	must(store.Append(Job{ExtensionKey: "x", Status: StatusQueued}) != nil, "corrupt jobs append must fail")
	raw, _ := os.ReadFile(jobsPath)
	must(string(raw) == "{not json", "corrupt jobs history was overwritten: %s", raw)
	must(store.ForKey("x") == nil, "corrupt jobs lookup must be empty")

	// Validation and blocking capability matrix.
	must(Check("vscode", "ms-azuretools.vscode-docker") == nil, "vscode id rejected")
	must(Check("vscode", "acme.tool") == nil, "vscode short id rejected")
	must(Check("jetbrains", "rainbow-brackets") == nil, "jetbrains id rejected")
	must(Check("jetbrains", "some-plugin.jar") == nil, "jetbrains jar id rejected")
	must(Check("atom", "minimap") == nil, "atom id rejected")
	for _, bad := range [][2]string{
		{"vscode", "Publisher.Name"}, {"vscode", "../evil"}, {"vscode", "no-dot"},
		{"jetbrains", "../evil"}, {"jetbrains", "a/b"}, {"jetbrains", ""},
		{"atom", "../evil"}, {"atom", "UPPER"}, {"safari", "com.example.ext"},
	} {
		must(Check(bad[0], bad[1]) != nil, "unsafe id accepted: %v", bad)
	}
	must(CanBlock(OSLinux, "vscode") && CanBlock(OSWindows, "vscode") && !CanBlock(OSMac, "vscode"),
		"vscode block matrix")
	must(!CanBlock(OSLinux, "jetbrains") && !CanBlock(OSWindows, "jetbrains") &&
		!CanBlock(OSLinux, "atom") && !CanBlock(OSWindows, "atom"), "ide block matrix")

	// Every store builds a valid script under Fleet's limit, with no
	// placeholder left behind.
	longVS := strings.Repeat("a", 64) + "." + strings.Repeat("b", 128)
	longJB := strings.Repeat("j", 128)
	for _, c := range []struct{ os, store, id string }{
		{OSMac, "vscode", longVS}, {OSLinux, "vscode", longVS}, {OSWindows, "vscode", longVS},
		{OSMac, "jetbrains", longJB}, {OSLinux, "jetbrains", longJB}, {OSWindows, "jetbrains", "rainbow-brackets"},
		{OSMac, "atom", "minimap"}, {OSLinux, "atom", "minimap"}, {OSWindows, "atom", "minimap"},
	} {
		body, err := BuildScript(c.os, c.store, c.id, true)
		must(err == nil, "BuildScript %s/%s: %v", c.os, c.store, err)
		must(utf8.RuneCountInString(body) <= maxAdHocRunes, "script too long %s/%s", c.os, c.store)
		must(!strings.Contains(body, "__EXT_ID__") && !strings.Contains(body, "__EXT_STORE__") &&
			!strings.Contains(body, "__BLOCK__"), "placeholder left %s/%s", c.os, c.store)
		tf, err := os.CreateTemp("", "ide-script-*.sh")
		must(err == nil, "temp script: %v", err)
		_, _ = tf.WriteString(body)
		tf.Close()
		if c.os != OSWindows {
			out, err := exec.Command("sh", "-n", tf.Name()).CombinedOutput()
			must(err == nil, "sh -n failed %s/%s: %v %s", c.os, c.store, err, out)
		}
		os.Remove(tf.Name())
	}

	runPOSIX := func(root, osStore, id string, block bool) (Outcome, string, error) {
		body, err := BuildScript(OSLinux, osStore, id, block)
		must(err == nil, "build script: %v", err)
		// Force homes() down the POSIX /Users/* branch on any host OS by
		// running on the current platform (macOS uses /Users, Linux tests
		// use /etc/passwd; both fixtures below are created for this host).
		body = strings.Replace(body, "\nROOT=''", "\nROOT='"+root+"'", 1)
		tf, err := os.CreateTemp("", "ide-run-*.sh")
		must(err == nil, "temp script: %v", err)
		_, _ = tf.WriteString(body)
		tf.Close()
		defer os.Remove(tf.Name())
		cmd := exec.Command("sh", tf.Name())
		out, runErr := cmd.CombinedOutput()
		s := string(out)
		o := ParseOutput(s)
		if runErr != nil {
			var ee *exec.ExitError
			if ok := asExitError(runErr, &ee); !ok || ee.ExitCode() != 0 {
				// Script exits 1 on a failed delete and 2 on unsupported
				// store; those are legitimate outcomes the test inspects.
				if o.Result == "" && len(strings.TrimSpace(s)) > 0 {
					return o, s, runErr
				}
			}
		}
		return o, s, nil
	}

	if runtime.GOOS != "darwin" && os.Getuid() != 0 && os.Getuid() < 1000 {
		// homes() only selects uid 0 or >=1000; a low-uid non-root test
		// runner cannot exercise the root-run script without privilege drops.
		return nil
	}
	root, err := os.MkdirTemp("", "fh-ide-home-*")
	must(err == nil, "temp root: %v", err)
	defer os.RemoveAll(root)

	// Use the current host's home layout: macOS scripts scan /Users/*, Linux
	// scans /etc/passwd. On macOS the runner keeps the same uid, so no
	// privilege drop happens.
	if runtime.GOOS == "darwin" {
		must(os.MkdirAll(filepath.Join(root, "Users", "alice"), 0o755) == nil, "home")
	} else {
		// Mirror the current uid/gid (>=1000 or 0) in the fake passwd file.
		uid, gid := os.Getuid(), os.Getgid()
		must(os.MkdirAll(filepath.Join(root, "Users", "alice"), 0o755) == nil, "home")
		must(os.MkdirAll(filepath.Join(root, "etc"), 0o755) == nil, "etc")
		passwd := fmt.Sprintf("alice:x:%d:%d::/Users/alice:/bin/sh\n", uid, gid)
		must(os.WriteFile(filepath.Join(root, "etc", "passwd"), []byte(passwd), 0o644) == nil, "passwd")
	}
	home := filepath.Join(root, "Users", "alice")
	homeRel := home
	if runtime.GOOS != "darwin" {
		// On Linux the script prefixes the passwd home with ROOT.
		homeRel = filepath.Join(root, "Users", "alice")
	}
	mkdir := func(rel ...string) string {
		p := filepath.Join(append([]string{homeRel}, rel...)...)
		must(os.MkdirAll(p, 0o755) == nil, "mkdir %s", p)
		must(os.WriteFile(filepath.Join(p, "marker.txt"), []byte("x"), 0o644) == nil, "marker %s", p)
		return p
	}
	exists := func(p string) bool {
		_, err := os.Stat(p)
		return err == nil
	}

	// ---- VS Code family: removes acme.tool-<version> across editors, never acme.tool-other ----
	vsVSCode := mkdir(".vscode", "extensions", "acme.tool-1.2.3")
	vsCursor := mkdir(".cursor-server", "extensions", "acme.tool-1.2.3-darwin-arm64")
	vsOther := mkdir(".vscode", "extensions", "acme.tool-other-1.0.0")
	vsWindsurf := mkdir(".devin", "extensions", "acme.other-1.0.0")
	o, out, runErr := runPOSIX(root, "vscode", "acme.tool", false)
	must(runErr == nil && o.Result == "removed" && o.Removed == 2, "vscode remove: %+v %q %v", o, out, runErr)
	must(!exists(vsVSCode) && !exists(vsCursor) && exists(vsOther) && exists(vsWindsurf),
		"vscode removal scope: (%v %v %v %v)", exists(vsVSCode), exists(vsCursor), exists(vsOther), exists(vsWindsurf))

	// JetBrains exact plugin folder (folder plus siblings preserved).
	jb := mkdir("Library", "Application Support", "JetBrains", "IntelliJIdea2024.3", "plugins", "rainbow-brackets")
	jbSibling := mkdir("Library", "Application Support", "JetBrains", "IntelliJIdea2024.3", "plugins", "rainbow-brackets-other")
	o, out, runErr = runPOSIX(root, "jetbrains", "rainbow-brackets", true)
	must(runErr == nil && o.Result == "removed" && o.Removed == 1 && o.Block == "unsupported_store",
		"jetbrains remove: %+v %q %v", o, out, runErr)
	must(!exists(jb) && exists(jbSibling), "jetbrains removal scope")

	// Atom package removal and idempotent second run.
	atom := mkdir(".atom", "packages", "minimap")
	o, out, runErr = runPOSIX(root, "atom", "minimap", false)
	must(runErr == nil && o.Result == "removed" && o.Removed == 1, "atom remove: %+v %q %v", o, out, runErr)
	must(!exists(atom), "atom removal")
	o, out, runErr = runPOSIX(root, "atom", "minimap", false)
	must(runErr == nil && o.Result == "not_found" && o.Removed == 0, "atom idempotent: %+v %q %v", o, out, runErr)

	// VS Code blocking is unsupported on macOS without MDM; on Linux the
	// policy merge is exercised below directly against its Python snippet.
	if runtime.GOOS == "darwin" {
		mkdir(".vscode", "extensions", "acme.tool-1.2.3")
		o, out, runErr = runPOSIX(root, "vscode", "acme.tool", true)
		must(runErr == nil && o.Block == "unsupported_on_macos", "vscode mac block: %+v %q %v", o, out, runErr)
	}

	// Exercise the AllowedExtensions merge snippet extracted from the actual
	// embedded script: existing keys survive, "<id>": false is added, and a
	// restrictive allowlist is never widened.
	if pyPath, lookErr := exec.LookPath("python3"); lookErr == nil {
		script, _ := BuildScript(OSLinux, "vscode", "acme.tool", true)
		start := strings.Index(script, "<<'PY'\n")
		end := strings.Index(script, "\nPY\n")
		must(start >= 0 && end > start, "policy python snippet missing")
		py := script[start+len("<<'PY'\n") : end]
		pyFile := filepath.Join(root, "merge_policy.py")
		must(os.WriteFile(pyFile, []byte(py), 0o644) == nil, "write py")
		policy := filepath.Join(root, "policy.json")
		initial := `{"AllowedExtensions":{"*":false,"acme.keep":true},"UpdateMode":"manual"}`
		must(os.WriteFile(policy, []byte(initial), 0o644) == nil, "write policy")
		cmd := exec.Command(pyPath, pyFile, policy, "acme.tool")
		outb, runErr := cmd.CombinedOutput()
		must(runErr == nil, "policy merge: %v %s", runErr, outb)
		var doc map[string]any
		raw, _ := os.ReadFile(policy)
		must(json.Unmarshal(raw, &doc) == nil, "policy parse %s", raw)
		allowed, _ := doc["AllowedExtensions"].(map[string]any)
		must(allowed["*"] == false && allowed["acme.keep"] == true && allowed["acme.tool"] == false &&
			doc["UpdateMode"] == "manual", "policy merge result %s", raw)
		// Non-object AllowedExtensions is refused rather than replaced.
		must(os.WriteFile(policy, []byte(`{"AllowedExtensions":["x"]}`), 0o644) == nil, "write bad policy")
		cmd = exec.Command(pyPath, pyFile, policy, "acme.tool")
		must(cmd.Run() != nil, "malformed AllowedExtensions must be rejected")
		raw, _ = os.ReadFile(policy)
		must(!strings.Contains(string(raw), "acme.tool"), "malformed policy must be untouched: %s", raw)
	}
	return nil
}

func asExitError(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}
