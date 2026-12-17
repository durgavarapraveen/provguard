package team

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/durgavarapraveen/provguard/internal/audit"
	"github.com/durgavarapraveen/provguard/internal/config"
	"github.com/durgavarapraveen/provguard/internal/trace"
)

// Enrollment is the machine's link to a team server. Self-protection keeps
// the agent from reading or writing it: it holds the machine token.
type Enrollment struct {
	Server    string `json:"server"`
	PublicKey string `json:"public_key"` // pinned admin key, base64
	Token     string `json:"token"`
	Upload    bool   `json:"upload"` // send audit summaries (opt-in)
	// UploadTraces sends the redacted traces that `config record-traces`
	// keeps, for the server's policy simulator (opt-in, off by default).
	UploadTraces bool `json:"upload_traces,omitempty"`
	// Stream names this enrollment's run of sequence numbers, so the
	// server can tell a re-enrollment (numbers start again) from replay.
	Stream string `json:"stream"`
}

// State is what the client remembers between syncs.
type State struct {
	Version    int64     `json:"version"` // highest bundle version accepted
	Team       string    `json:"team,omitempty"`
	Expires    time.Time `json:"expires,omitzero"`
	LastSync   time.Time `json:"last_sync,omitzero"`
	LastError  string    `json:"last_error,omitempty"`
	Cursor     time.Time `json:"cursor,omitzero"`    // audit records up to here are uploaded
	NextSeq    int64     `json:"next_seq,omitempty"` // sequence number of the next summary
	UploadedAt time.Time `json:"uploaded_at,omitzero"`
	// TracesSent counts, per session, the trace entries already uploaded.
	TracesSent map[string]int `json:"traces_sent,omitempty"`
}

// Dir is the team folder under provguard's home.
func Dir(home string) string { return filepath.Join(home, "team") }

func enrollPath(home string) string { return filepath.Join(Dir(home), "enrollment.json") }
func bundlePath(home string) string { return filepath.Join(Dir(home), "bundle.json") }
func statePath(home string) string  { return filepath.Join(Dir(home), "state.json") }

// SyncMarker is touched each time a background sync starts, so session
// starts close together do not each start one.
func SyncMarker(home string) string { return filepath.Join(Dir(home), "sync.started") }

// LoadEnrollment returns the enrollment, or ok=false when not enrolled.
func LoadEnrollment(home string) (Enrollment, bool, error) {
	var e Enrollment
	b, err := os.ReadFile(enrollPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return e, false, nil
	}
	if err != nil {
		return e, false, err
	}
	if err := json.Unmarshal(b, &e); err != nil {
		return e, true, fmt.Errorf("parse %s: %w", enrollPath(home), err)
	}
	return e, true, nil
}

// SaveEnrollment writes the enrollment.
func SaveEnrollment(home string, e Enrollment) error { return writeJSON(enrollPath(home), e) }

// LoadState returns the client state (zero when there is none).
func LoadState(home string) State {
	var s State
	if b, err := os.ReadFile(statePath(home)); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveState(home string, s State) error { return writeJSON(statePath(home), s) }

func writeJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p, b)
}

// writeFile replaces p in one step, so a hook never reads half a file.
func writeFile(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// CheckServerURL refuses a server URL that would send the token in clear
// text: https only, except for a loopback address.
func CheckServerURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" {
		return "", errors.New("server must be a URL like https://provguard.example.com")
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("server must use https (http is allowed only for localhost)")
		}
	default:
		return "", errors.New("server must use https")
	}
	return u.String(), nil
}

// Accept installs a bundle if it is signed by the pinned key, not expired,
// and newer than the last one accepted. The same bundle again is a no-op.
func Accept(home string, b []byte, pub ed25519.PublicKey, now time.Time) (Payload, bool, error) {
	p, err := Verify(b, pub)
	if err != nil {
		return p, false, err
	}
	st := LoadState(home)
	if p.Version < st.Version {
		return p, false, fmt.Errorf("bundle version %d is older than version %d in force (replay refused)", p.Version, st.Version)
	}
	if p.Version == st.Version {
		if cur, err := os.ReadFile(bundlePath(home)); err == nil && bytes.Equal(bytes.TrimSpace(cur), bytes.TrimSpace(b)) {
			return p, false, nil
		}
		return p, false, fmt.Errorf("bundle version %d is already in force with other content (refused)", p.Version)
	}
	if !now.Before(p.Expires) {
		return p, false, fmt.Errorf("bundle version %d expired at %s (refused)", p.Version, p.Expires.Format(time.RFC3339))
	}
	if err := writeFile(bundlePath(home), b); err != nil {
		return p, false, err
	}
	st.Version, st.Team, st.Expires = p.Version, p.Team, p.Expires
	return p, true, saveState(home, st)
}

// Apply merges the team policy in force into cfg. It reads only local
// files and never the network, so it is safe on the hook's path. When not
// enrolled, or enrolled but not yet synced, cfg is returned unchanged.
// A bundle that fails verification, or that is older than the version
// accepted, applies FailSafe and returns the error to log.
func Apply(home string, cfg config.Config) (config.Config, *Payload, error) {
	en, ok, err := LoadEnrollment(home)
	if !ok {
		return cfg, nil, err
	}
	if err != nil {
		return FailSafe(cfg), nil, err
	}
	b, err := os.ReadFile(bundlePath(home))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil, nil
	}
	if err != nil {
		return FailSafe(cfg), nil, fmt.Errorf("team bundle: %w", err)
	}
	pub, err := ParsePublicKey(en.PublicKey)
	if err != nil {
		return FailSafe(cfg), nil, fmt.Errorf("team enrollment: %w", err)
	}
	p, err := Verify(b, pub)
	if err != nil {
		return FailSafe(cfg), nil, fmt.Errorf("team %w (using the balanced profile until the next good sync)", err)
	}
	if st := LoadState(home); p.Version < st.Version {
		return FailSafe(cfg), nil, fmt.Errorf("team bundle version %d is older than version %d accepted (using the balanced profile)", p.Version, st.Version)
	}
	return Merge(cfg, p.Policy), &p, nil
}

// Summary is one audit decision as sent to the server. It holds no command,
// path, prompt, reason or file content.
type Summary struct {
	Seq      int64     `json:"seq"`
	Time     time.Time `json:"time"`
	Rule     string    `json:"rule"`
	Decision string    `json:"decision"`        // deny, ask, or none (audit profile)
	Would    string    `json:"would,omitempty"` // what balanced/strict would have done
	Tool     string    `json:"tool,omitempty"`
	Agent    string    `json:"agent,omitempty"`
}

// Report is one upload.
type Report struct {
	Stream        string    `json:"stream"`
	BundleVersion int64     `json:"bundle_version"`
	Events        []Summary `json:"events"`
}

// maxUpload caps the summaries sent in one sync; the rest go next time.
const maxUpload = 500

// Summaries returns the audit decisions after cursor, oldest first, at
// most max of them, numbered from seq.
func Summaries(home string, cursor time.Time, seq int64, max int) ([]Summary, error) {
	since := cursor
	if since.IsZero() {
		since = time.Now().AddDate(0, 0, -audit.DefaultRetentionDays)
	}
	recs, err := audit.Read(home, since, func(r *audit.Record) bool {
		return r.Rule != "" && r.Time.After(cursor) && (r.Decision == "deny" || r.Decision == "ask" || r.Would == "deny" || r.Would == "ask")
	})
	if err != nil {
		return nil, err
	}
	var out []Summary
	for _, r := range recs {
		if len(out) == max {
			break
		}
		out = append(out, Summary{Seq: seq, Time: r.Time.UTC(), Rule: r.Rule, Decision: r.Decision, Would: r.Would, Tool: r.ToolName, Agent: r.Agent})
		seq++
	}
	return out, nil
}

// SyncResult says what a sync did.
type SyncResult struct {
	Installed bool
	Version   int64
	Uploaded  int
	// TracesUploaded counts trace entries sent this sync.
	TracesUploaded int
}

// Sync fetches the latest bundle and, if upload is on, sends new audit
// summaries. Any failure keeps the last good bundle.
func Sync(ctx context.Context, home string, hc *http.Client, now time.Time) (SyncResult, error) {
	var res SyncResult
	en, ok, err := LoadEnrollment(home)
	if err != nil {
		return res, err
	}
	if !ok {
		return res, errors.New("not enrolled (provguard team enroll)")
	}
	err = syncOnce(ctx, home, hc, en, now, &res)
	st := LoadState(home)
	st.LastSync = now
	st.LastError = ""
	if err != nil {
		st.LastError = err.Error()
	}
	if e := saveState(home, st); err == nil {
		err = e
	}
	return res, err
}

func syncOnce(ctx context.Context, home string, hc *http.Client, en Enrollment, now time.Time, res *SyncResult) error {
	base, err := CheckServerURL(en.Server)
	if err != nil {
		return err
	}
	pub, err := ParsePublicKey(en.PublicKey)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/bundle", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+en.Token)
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("fetch bundle: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBundle+1))
	resp.Body.Close()
	switch {
	case err != nil:
		return fmt.Errorf("fetch bundle: %w", err)
	case resp.StatusCode == http.StatusNotFound:
		// The server has no bundle yet.
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("fetch bundle: server answered %s", resp.Status)
	default:
		p, installed, err := Accept(home, body, pub, now)
		if err != nil {
			return err
		}
		res.Installed, res.Version = installed, p.Version
	}
	if en.Upload {
		if err := upload(ctx, home, hc, base, en, res); err != nil {
			return err
		}
	}
	if en.UploadTraces {
		return uploadTraces(ctx, home, hc, base, en, res)
	}
	return nil
}

// Trace upload batches.
const (
	maxTraceSessionsPerSync = 20
	traceChunk              = 200
)

// uploadTraces sends trace entries the server does not have yet. The
// entries are already redacted on disk (internal/trace).
func uploadTraces(ctx context.Context, home string, hc *http.Client, base string, en Enrollment, res *SyncResult) error {
	infos, err := trace.List(home)
	if err != nil {
		return err
	}
	st := LoadState(home)
	if st.TracesSent == nil {
		st.TracesSent = map[string]int{}
	}
	live := map[string]bool{}
	for i, info := range infos {
		live[info.Session] = true
		if i >= maxTraceSessionsPerSync {
			continue
		}
		entries, err := trace.Read(home, info.Session)
		if err != nil {
			continue
		}
		sent := min(st.TracesSent[info.Session], len(entries))
		for sent < len(entries) {
			end := min(sent+traceChunk, len(entries))
			body, err := json.Marshal(TraceUpload{Session: en.Stream + "/" + info.Session, Entries: entries[sent:end]})
			if err != nil {
				return err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/traces", bytes.NewReader(body))
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+en.Token)
			req.Header.Set("Content-Type", "application/json")
			resp, err := hc.Do(req)
			if err != nil {
				return fmt.Errorf("upload traces: %w", err)
			}
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode/100 != 2 {
				return fmt.Errorf("upload traces: server answered %s", resp.Status)
			}
			res.TracesUploaded += end - sent
			sent = end
			st.TracesSent[info.Session] = sent
		}
	}
	for k := range st.TracesSent { // sessions GC removed
		if !live[k] {
			delete(st.TracesSent, k)
		}
	}
	cur := LoadState(home)
	cur.TracesSent = st.TracesSent
	return saveState(home, cur)
}

func upload(ctx context.Context, home string, hc *http.Client, base string, en Enrollment, res *SyncResult) error {
	st := LoadState(home)
	seq := max(st.NextSeq, 1)
	sums, err := Summaries(home, st.Cursor, seq, maxUpload)
	if err != nil || len(sums) == 0 {
		return err
	}
	body, err := json.Marshal(Report{Stream: en.Stream, BundleVersion: st.Version, Events: sums})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/report", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+en.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("upload: %w", err)
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("upload: server answered %s", resp.Status)
	}
	last := sums[len(sums)-1]
	st = LoadState(home)
	st.Cursor, st.NextSeq, st.UploadedAt = last.Time, last.Seq+1, time.Now().UTC()
	res.Uploaded = len(sums)
	return saveState(home, st)
}

// Leave removes the enrollment, bundle and state.
func Leave(home string) error { return os.RemoveAll(Dir(home)) }
