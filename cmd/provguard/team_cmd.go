package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/durgavarapraveen/provguard/internal/audit"
	"github.com/durgavarapraveen/provguard/internal/config"
	"github.com/durgavarapraveen/provguard/internal/team"
)

const teamUsage = `provguard team - share one policy across a team (docs/CONTROL_PLANE.md)

Admin:
  provguard team keygen [--out NAME]       make an admin key pair (NAME.key, NAME.pub)
  provguard team sign policy.json --key NAME.key [--team T] [--version N] [--days 30] [--out bundle.json]
                                           sign a policy bundle

Developer machine (you, not your agent: provguard blocks agents from these):
  provguard team enroll <url> <token> <pubkey>   join a team server; pins the admin key
  provguard team upload on|off             send redacted audit summaries (rule, decision, tool, time)
  provguard team upload-traces on|off      send redacted traces for the server's policy simulator
  provguard team leave                     leave the team; local config applies alone again

Any:
  provguard team status                    team, bundle version, expiry, last sync
  provguard team sync [--quiet]            fetch the latest bundle now (SessionStart does this in the background)
`

// syncInterval: a session start syncs only if the last one started earlier.
const syncInterval = 10 * time.Minute

// syncTimeout bounds one sync, foreground or background.
const syncTimeout = 10 * time.Second

func runTeam(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, teamUsage)
		return 2
	}
	home, err := audit.Home()
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	switch args[0] {
	case "keygen":
		return teamKeygen(args[1:], stdout, stderr)
	case "sign":
		return teamSign(args[1:], stdout, stderr)
	case "enroll":
		return teamEnroll(home, args[1:], stdout, stderr)
	case "upload":
		return teamUpload(home, args[1:], stdout, stderr)
	case "upload-traces":
		return teamUploadTraces(home, args[1:], stdout, stderr)
	case "leave":
		if err := team.Leave(home); err != nil {
			fmt.Fprintln(stderr, "provguard:", err)
			return 1
		}
		fmt.Fprintln(stdout, "Left the team. Your local config applies alone again.")
		return 0
	case "status":
		return teamStatus(home, stdout)
	case "sync":
		quiet := len(args) > 1 && args[1] == "--quiet"
		return teamSync(home, quiet, stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, teamUsage)
		return 0
	}
	fmt.Fprint(stderr, teamUsage)
	return 2
}

func teamKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("team keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "team-admin", "file name prefix")
	if fs.Parse(args) != nil {
		return 2
	}
	pub, priv, err := team.GenerateKey()
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	// O_EXCL: never overwrite a key that may already sign bundles.
	for _, f := range []struct {
		name string
		data string
		mode os.FileMode
	}{{*out + ".key", team.EncodeKey(priv), 0o600}, {*out + ".pub", team.EncodeKey(pub), 0o644}} {
		fh, err := os.OpenFile(f.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, f.mode)
		if err != nil {
			fmt.Fprintln(stderr, "provguard:", err)
			return 1
		}
		_, werr := fh.WriteString(f.data + "\n")
		if cerr := fh.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			fmt.Fprintln(stderr, "provguard:", werr)
			return 1
		}
	}
	fmt.Fprintf(stdout, "Wrote %s.key (secret: keep it off developer machines) and %s.pub.\nPublic key (give it to developers for provguard team enroll):\n%s\n", *out, *out, team.EncodeKey(pub))
	return 0
}

func teamSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("team sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "team-admin.key", "admin private key file")
	name := fs.String("team", "team", "team name")
	ver := fs.Int64("version", 0, "bundle version (default: the current Unix time)")
	days := fs.Int("days", 30, "days until the bundle expires")
	out := fs.String("out", "bundle.json", "output file")
	policyFile, rest := "", args
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		policyFile, rest = rest[0], rest[1:]
	}
	if fs.Parse(rest) != nil {
		return 2
	}
	if policyFile == "" && fs.NArg() > 0 {
		policyFile = fs.Arg(0)
	}
	if policyFile == "" {
		fmt.Fprint(stderr, teamUsage)
		return 2
	}
	pol, err := os.ReadFile(policyFile)
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	kb, err := os.ReadFile(*keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	priv, err := team.ParsePrivateKey(string(kb))
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", *keyFile+":", err)
		return 1
	}
	now := time.Now()
	v := *ver
	if v == 0 {
		v = now.Unix()
	}
	b, err := team.Sign(priv, *name, v, pol, now, time.Duration(*days)*24*time.Hour)
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Wrote %s: team %s, version %d, expires %s.\nPublish it: provguard server publish %s --dir D\n",
		*out, *name, v, now.Add(time.Duration(*days)*24*time.Hour).UTC().Format(time.RFC3339), *out)
	return 0
}

func teamEnroll(home string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 3 {
		fmt.Fprintln(stderr, "usage: provguard team enroll <url> <token> <pubkey>")
		return 2
	}
	if _, ok, _ := team.LoadEnrollment(home); ok {
		fmt.Fprintln(stderr, "provguard: already enrolled. Run provguard team leave first.")
		return 1
	}
	u, err := team.CheckServerURL(args[0])
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	if _, err := team.ParsePublicKey(args[2]); err != nil {
		fmt.Fprintln(stderr, "provguard: pubkey:", err)
		return 1
	}
	sb := make([]byte, 8)
	if _, err := rand.Read(sb); err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	en := team.Enrollment{Server: u, Token: strings.TrimSpace(args[1]), PublicKey: strings.TrimSpace(args[2]), Stream: hex.EncodeToString(sb)}
	if err := team.SaveEnrollment(home, en); err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Enrolled with %s. Audit upload is off (provguard team upload on to send summaries).\n", u)
	return teamSync(home, false, stdout, stderr)
}

func teamUpload(home string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "on" && args[0] != "off" {
		fmt.Fprintln(stderr, "usage: provguard team upload on|off")
		return 2
	}
	en, ok, err := team.LoadEnrollment(home)
	if err != nil || !ok {
		fmt.Fprintln(stderr, "provguard: not enrolled (provguard team enroll)")
		return 1
	}
	en.Upload = args[0] == "on"
	if err := team.SaveEnrollment(home, en); err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	if en.Upload {
		fmt.Fprintln(stdout, "Upload on. Each sync sends rule, decision, tool name, agent and time of each block or ask. Never commands, paths, prompts or file contents.")
	} else {
		fmt.Fprintln(stdout, "Upload off.")
	}
	return 0
}

func teamUploadTraces(home string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "on" && args[0] != "off" {
		fmt.Fprintln(stderr, "usage: provguard team upload-traces on|off")
		return 2
	}
	en, ok, err := team.LoadEnrollment(home)
	if err != nil || !ok {
		fmt.Fprintln(stderr, "provguard: not enrolled (provguard team enroll)")
		return 1
	}
	en.UploadTraces = args[0] == "on"
	if err := team.SaveEnrollment(home, en); err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	if !en.UploadTraces {
		fmt.Fprintln(stdout, "Trace upload off. Traces already sent stay on the server until its admin deletes them.")
		return 0
	}
	fmt.Fprintln(stdout, "Trace upload on. Each sync sends the recorded calls (`provguard config record-traces on`) to the team server, for its policy simulator.")
	fmt.Fprintln(stdout, "They are redacted on this machine: secrets become pseudonyms. Commands, paths and tool output are sent in that redacted form.")
	if cfg, err := config.Load(home); err == nil && !cfg.RecordTraces {
		fmt.Fprintln(stdout, "Note: trace recording is off, so there is nothing to send yet. Turn it on: provguard config record-traces on")
	}
	return 0
}

func teamSync(home string, quiet bool, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), syncTimeout)
	defer cancel()
	res, err := team.Sync(ctx, home, &http.Client{Timeout: syncTimeout}, time.Now())
	if err != nil {
		if !quiet {
			fmt.Fprintln(stderr, "provguard: sync:", err, "(the last good bundle stays in force)")
		}
		return 1
	}
	if quiet {
		return 0
	}
	switch {
	case res.Installed:
		fmt.Fprintf(stdout, "Installed team bundle version %d.\n", res.Version)
	case res.Version > 0:
		fmt.Fprintf(stdout, "Team bundle version %d is current.\n", res.Version)
	default:
		fmt.Fprintln(stdout, "The server has no bundle yet.")
	}
	if res.Uploaded > 0 {
		fmt.Fprintf(stdout, "Uploaded %d summaries.\n", res.Uploaded)
	}
	if res.TracesUploaded > 0 {
		fmt.Fprintf(stdout, "Uploaded %d trace entries.\n", res.TracesUploaded)
	}
	return 0
}

func teamStatus(home string, stdout io.Writer) int {
	en, ok, err := team.LoadEnrollment(home)
	if !ok {
		fmt.Fprintln(stdout, "Not in a team. Local config only.")
		return 0
	}
	if err != nil {
		fmt.Fprintln(stdout, "Enrollment unreadable:", err)
		return 1
	}
	st := team.LoadState(home)
	fmt.Fprintf(stdout, "server   %s\nupload   %s\n", en.Server, map[bool]string{true: "on", false: "off"}[en.Upload])
	cfg, _ := config.Load(home)
	_, p, aerr := team.Apply(home, cfg)
	switch {
	case aerr != nil:
		fmt.Fprintln(stdout, "bundle   PROBLEM:", aerr)
	case p == nil:
		fmt.Fprintln(stdout, "bundle   none yet")
	default:
		exp := p.Expires.UTC().Format(time.RFC3339)
		if time.Now().After(p.Expires) {
			exp += " (expired: still in force until a newer bundle arrives)"
		}
		fmt.Fprintf(stdout, "bundle   team %s, version %d, expires %s\n", p.Team, p.Version, exp)
	}
	last := "never"
	if !st.LastSync.IsZero() {
		last = st.LastSync.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(stdout, "synced   %s\n", last)
	if st.LastError != "" {
		fmt.Fprintln(stdout, "error   ", st.LastError)
	}
	return 0
}

// startTeamSync runs `provguard team sync --quiet` in its own process when
// the machine is enrolled and the last sync started over syncInterval ago.
// The hook does not wait for it: no decision waits on the network.
var startTeamSync = func(home string, now time.Time) {
	if _, ok, _ := team.LoadEnrollment(home); !ok {
		return
	}
	marker := team.SyncMarker(home)
	if fi, err := os.Stat(marker); err == nil && now.Sub(fi.ModTime()) < syncInterval {
		return
	}
	if err := os.WriteFile(marker, []byte(strconv.FormatInt(now.Unix(), 10)), 0o600); err != nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "team", "sync", "--quiet")
	cmd.Env = append(os.Environ(), "PROVGUARD_HOME="+home)
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	}
}

// --- server ---

const serverUsage = `provguard server - the team server (docs/CONTROL_PLANE.md)

  provguard server init --dir D                  make the folder; prints the dashboard token
  provguard server add-machine NAME --dir D      register a machine; prints its token
  provguard server remove-machine NAME --dir D   revoke a machine's token
  provguard server publish bundle.json --dir D   hand out this bundle (must be newer)
  provguard server simulate policy.json --dir D  replay uploaded traces under this policy; exit 1 if looser
  provguard server run --dir D [--addr 127.0.0.1:8787] [--tls-cert F --tls-key F]
                                                 serve the API and the dashboard (/)
`

func runServer(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, serverUsage)
		return 2
	}
	sub, rest := args[0], args[1:]
	var pos string
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		pos, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("server "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "server folder")
	addr := fs.String("addr", "127.0.0.1:8787", "listen address")
	cert := fs.String("tls-cert", "", "TLS certificate file")
	key := fs.String("tls-key", "", "TLS key file")
	if fs.Parse(rest) != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "provguard server: --dir is required")
		return 2
	}
	s := &team.Server{Dir: *dir}
	fail := func(err error) int { fmt.Fprintln(stderr, "provguard server:", err); return 1 }
	switch sub {
	case "init":
		tok, err := s.Init()
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Server folder %s is ready.\nDashboard token (password; shown once):\n%s\n", *dir, tok)
	case "add-machine":
		tok, err := s.AddMachine(pos)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Machine %s added. Token (shown once):\n%s\n", pos, tok)
	case "remove-machine":
		if err := s.RemoveMachine(pos); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Machine %s removed.\n", pos)
	case "publish":
		b, err := os.ReadFile(pos)
		if err != nil {
			return fail(err)
		}
		p, err := s.Publish(b)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Published version %d (expires %s).\n", p.Version, p.Expires.UTC().Format(time.RFC3339))
	case "simulate":
		b, err := os.ReadFile(pos)
		if err != nil {
			return fail(err)
		}
		p, err := team.ParsePolicy(b)
		if err != nil {
			return fail(err)
		}
		s.Simulate = simulateTraces
		rep, err := s.SimulateWith(p)
		if err != nil {
			return fail(err)
		}
		printSimReport(stdout, rep)
		if rep.Looser > 0 {
			return 1
		}
	case "run":
		if (*cert == "") != (*key == "") {
			return fail(errors.New("give both --tls-cert and --tls-key"))
		}
		s.Simulate = simulateTraces
		// A simulation replays many calls: give the page time to answer.
		srv := &http.Server{Addr: *addr, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: 5 * time.Minute}
		fmt.Fprintf(stdout, "provguard server on %s (folder %s)\n", *addr, *dir)
		var err error
		if *cert != "" {
			err = srv.ListenAndServeTLS(*cert, *key)
		} else {
			fmt.Fprintln(stdout, "No TLS: clients accept plain http only from localhost. Put it behind TLS for a team.")
			err = srv.ListenAndServe()
		}
		return fail(err)
	default:
		fmt.Fprint(stderr, serverUsage)
		return 2
	}
	return 0
}
