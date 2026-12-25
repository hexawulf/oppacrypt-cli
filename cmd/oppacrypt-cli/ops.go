package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/hexawulf/oppacrypt-cli/internal/kdf"
	"github.com/hexawulf/oppacrypt-cli/internal/session"
	"github.com/hexawulf/oppacrypt-cli/internal/volume"
)

// invokingUserFn is overridden only in package-local tests to inject a
// temporary home directory instead of touching the real user home.
var invokingUserFn = session.InvokingUser

func needRoot(what string, errw io.Writer) bool {
	if os.Geteuid() == 0 {
		return true
	}
	fmt.Fprintf(errw, "oppacrypt-cli: %s needs root; run it with sudo.\n", what)
	return false
}

func cmdOpen(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	fs.SetOutput(errw)
	pim := fs.Int("pim", 0, "PIM (0 = default)")
	ro := fs.Bool("read-only", false, "mount read-only")
	name := fs.String("name", "", "vault name (default: from the file name)")
	pwfd := fs.Int("password-fd", -1, "read the password from this file descriptor")
	pos, err := parse(fs, args)
	if err != nil || len(pos) < 1 || len(pos) > 2 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	if !needRoot("open", errw) {
		return exitError
	}
	own, err := invokingUserFn()
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	vault := pos[0]
	mountpoint := ""
	if len(pos) == 2 {
		mountpoint = pos[1]
	}

	var vaultFile *os.File
	var r *volume.Result
	if own.Mode == session.CallerPkexec {
		if mountpoint != "" {
			fmt.Fprintln(errw, "oppacrypt-cli: custom mountpoint is not allowed under pkexec.")
			return exitError
		}
		if !filepath.IsAbs(vault) {
			fmt.Fprintf(errw, "oppacrypt-cli: vault path %q must be absolute under pkexec.\n", vault)
			return exitError
		}
		if _, err := kdf.Iterations(*pim); err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitUsage
		}
		vf, canonical, err := session.OpenVaultForCaller(vault, *ro, own)
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
		defer func() { _ = vf.Close() }()
		l, err := volume.StatFile(vf)
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
		if loop, _ := session.LoopFor(canonical); loop != "" {
			fmt.Fprintf(errw, "oppacrypt-cli: %s is already open (%s); close it first.\n", canonical, loop)
			return exitBusy
		}
		pw, err := readPassword(*pwfd, false)
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
		defer clear(pw)

		r, err = volume.OpenFile(vf, l, pw, *pim)
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
		vault = canonical
		vaultFile = vf
	} else {
		if rc := checkVault(vault, *pim, "close it first", errw); rc != exitOK {
			return rc
		}
		pw, err := readPassword(*pwfd, false)
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
		defer clear(pw)

		r, err = volume.Open(vault, pw, *pim)
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
	}
	defer r.Wipe()
	h := r.Usable()
	if h == nil {
		return noHeader(r, errw)
	}
	if r.Primary.Err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli: warning: the primary header is damaged; opening with the backup header. Run 'oppacrypt-cli header-restore' after closing to repair it.")
	}

	holdSignals()
	st, err := session.Open(session.OpenOptions{
		Vault: vault, VaultFile: vaultFile, Name: *name, Mountpoint: mountpoint, ReadOnly: *ro,
		Header: h, Layout: r.Layout, Owner: own,
	})
	switch {
	case errors.Is(err, session.ErrBusy):
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitBusy
	case errors.Is(err, session.ErrNoFS):
		fmt.Fprintln(errw, "oppacrypt-cli: the password is right but the vault holds no filesystem; nothing was mounted.")
		return exitError
	case err != nil:
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	mode := "read-write"
	if st.ReadOnly {
		mode = "read-only"
	}
	fmt.Fprintf(out, "Opened %s at %s (%s, %s). Close it with: sudo oppacrypt-cli close %s\n",
		st.Name, st.Mountpoint, st.FS, mode, st.Name)
	return exitOK
}

func cmdClose(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("close", flag.ContinueOnError)
	fs.SetOutput(errw)
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	if !needRoot("close", errw) {
		return exitError
	}
	own, err := invokingUserFn()
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	holdSignals()
	st, err := session.CloseFor(pos[0], own)
	switch {
	case errors.Is(err, session.ErrNotOpen):
		fmt.Fprintf(errw, "oppacrypt-cli: %s is not open.\n", pos[0])
		return exitError
	case errors.Is(err, session.ErrBusy):
		fmt.Fprintf(errw, "oppacrypt-cli: %s is in use and stays open: %v\n", st.Mountpoint, err)
		return exitBusy
	case err != nil:
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	fmt.Fprintf(out, "Closed %s (%s).\n", st.Name, st.Vault)
	return exitOK
}

type statusJSONOutput struct {
	Schema  int                `json:"schema"`
	Version string             `json:"version"`
	Open    []session.State    `json:"open"`
	Vaults  []vaultStatusEntry `json:"vaults"`
}

type vaultStatusEntry struct {
	Path  string `json:"path"`
	State string `json:"state"`
	Name  string `json:"name"`
}

func cmdStatus(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(errw)
	quiet := fs.Bool("quiet", false, "no output; exit 4 if open, 0 if closed")
	asJSON := fs.Bool("json", false, "output machine-readable JSON")
	pos, err := parse(fs, args)
	if err != nil || (*quiet && *asJSON) || (!*asJSON && len(pos) > 1) || (*quiet && len(pos) != 1) {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	if *asJSON {
		return cmdStatusJSON(pos, out, errw)
	}
	if len(pos) == 0 {
		all, err := session.List()
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
		if len(all) == 0 {
			fmt.Fprintln(out, "No vaults are open.")
			return exitOK
		}
		for _, s := range all {
			printState(out, &s)
		}
		return exitOK
	}

	// A vault counts as open if oppacrypt-cli recorded it, or if any loop
	// device is backed by the file (VeraCrypt or cryptsetup opened it).
	st, ferr := session.Find(pos[0])
	if ferr != nil && !errors.Is(ferr, session.ErrNotOpen) {
		fmt.Fprintln(errw, "oppacrypt-cli:", ferr)
		return exitError
	}
	loop, _ := session.LoopFor(pos[0])
	isOpen := (st != nil && st.Live()) || loop != ""
	if *quiet {
		if isOpen {
			return exitBusy
		}
		return exitOK
	}
	switch {
	case st != nil:
		printState(out, st)
	case loop != "":
		fmt.Fprintf(out, "%s is open, but not by oppacrypt-cli (attached to %s).\n", pos[0], loop)
	default:
		fmt.Fprintf(out, "%s is closed.\n", pos[0])
	}
	if isOpen {
		return exitBusy
	}
	return exitOK
}

func cmdStatusJSON(paths []string, out, errw io.Writer) int {
	all, err := session.List()
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	live := make([]session.State, 0, len(all))
	for _, s := range all {
		if s.Live() {
			live = append(live, s)
		}
	}
	vaults := make([]vaultStatusEntry, 0, len(paths))
	for _, p := range paths {
		vaults = append(vaults, inspectVaultStatus(p, live))
	}
	payload := statusJSONOutput{
		Schema:  1,
		Version: version,
		Open:    live,
		Vaults:  vaults,
	}
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	return exitOK
}

func inspectVaultStatus(p string, live []session.State) vaultStatusEntry {
	abs, _ := filepath.Abs(p)
	realPath := abs
	if abs != "" {
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			realPath = resolved
		}
	}
	for i := range live {
		if live[i].Name == p || (realPath != "" && live[i].Vault == realPath) || (abs != "" && live[i].Vault == abs) {
			return vaultStatusEntry{Path: p, State: "open", Name: live[i].Name}
		}
	}
	name, err := session.NameFor(p)
	if err != nil {
		name = ""
	}
	if loop, _ := session.LoopFor(p); loop != "" {
		return vaultStatusEntry{Path: p, State: "open-elsewhere", Name: name}
	}
	fi, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return vaultStatusEntry{Path: p, State: "missing", Name: name}
		}
		return vaultStatusEntry{Path: p, State: "unreadable", Name: name}
	}
	if !fi.Mode().IsRegular() {
		return vaultStatusEntry{Path: p, State: "unreadable", Name: name}
	}
	f, err := os.Open(p)
	if err != nil {
		return vaultStatusEntry{Path: p, State: "unreadable", Name: name}
	}
	_ = f.Close()
	return vaultStatusEntry{Path: p, State: "closed", Name: name}
}

func printState(out io.Writer, s *session.State) {
	mode := "read-write"
	if s.ReadOnly {
		mode = "read-only"
	}
	note := ""
	if !s.Live() {
		note = "  [stale record: the mapping is gone]"
	}
	fmt.Fprintf(out, "%s  %s\n  mounted at %s (%s, %s) since %s%s\n",
		s.Name, s.Vault, s.Mountpoint, s.FS, mode, s.Opened.Local().Format("2006-01-02 15:04:05"), note)
}
