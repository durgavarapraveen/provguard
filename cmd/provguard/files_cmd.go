package main

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/durgavarapraveen/provguard/internal/audit"
	"github.com/durgavarapraveen/provguard/internal/provenance"
)

// runFiles lists the labeled files (docs/PROVENANCE.md) and lets the user
// clear a label provguard got wrong. Labels pass from file to file, so one
// wrong label can spread; clearing is the user's call, never the agent's
// (internal/protect denies `provguard files clear` to agents).
//
//	provguard files [list] [DIR]
//	provguard files clear PATH... [--yes]
func runFiles(args []string, w, errw io.Writer) int {
	sub := "list"
	if len(args) > 0 && (args[0] == "list" || args[0] == "clear") {
		sub, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("files "+sub, flag.ContinueOnError)
	fs.SetOutput(errw)
	yes := fs.Bool("yes", false, "clear: write the change (without it, only show what would change)")
	var paths []string
	for len(args) > 0 { // flags may follow the paths
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		paths = append(paths, fs.Arg(0))
		args = fs.Args()[1:]
	}
	home, err := audit.Home()
	if err != nil {
		fmt.Fprintln(errw, "error:", err)
		return 1
	}
	st, err := provenance.Load(home)
	if err != nil {
		fmt.Fprintln(errw, "error:", err)
		return 1
	}
	if sub == "list" {
		dir := ""
		if len(paths) > 0 {
			dir, _ = provenance.Key(paths[0])
		}
		keys := make([]string, 0, len(st.Files))
		for k := range st.Files {
			if dir == "" || k == dir || strings.HasPrefix(k, strings.TrimSuffix(dir, "/")+"/") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if len(keys) == 0 {
			fmt.Fprintln(w, "No labeled files.")
			return 0
		}
		for _, k := range keys {
			e := st.Files[k]
			fmt.Fprintf(w, "%-22s %s  (session %s, %s)\n", fileLabels(e), filepath.FromSlash(e.Path), short(e.Session), e.At.UTC().Format("2006-01-02 15:04"))
		}
		fmt.Fprintln(w, "\nClear a wrong label: provguard files clear PATH --yes")
		return 0
	}
	if len(paths) == 0 {
		fmt.Fprintln(errw, "usage: provguard files clear PATH... [--yes]")
		return 2
	}
	var found []string
	for _, p := range paths {
		if e := st.Get(p); e != nil {
			found = append(found, p)
			fmt.Fprintf(w, "%s %s\n", fileLabels(e), filepath.FromSlash(e.Path))
		} else {
			fmt.Fprintf(w, "no label: %s\n", p)
		}
	}
	if len(found) == 0 {
		return 1
	}
	if !*yes {
		fmt.Fprintln(w, "\nNo change written. Add --yes to clear these labels. Sessions that already read the files keep their labels (provguard reset).")
		return 0
	}
	if err := provenance.Update(home, func(s *provenance.Store) error {
		for _, p := range found {
			s.Remove(p)
		}
		return nil
	}); err != nil {
		fmt.Fprintln(errw, "error:", err)
		return 1
	}
	fmt.Fprintf(w, "\nCleared %d file label(s).\n", len(found))
	return 0
}

func fileLabels(e *provenance.Entry) string {
	var l []string
	if e.Untrusted {
		l = append(l, "untrusted")
	}
	if e.Sensitive {
		l = append(l, "sensitive")
	}
	return "[" + strings.Join(l, ",") + "]"
}
