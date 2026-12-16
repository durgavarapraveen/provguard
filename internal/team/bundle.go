// Package team is provguard's team control plane: signed policy bundles, the
// client that enrolls a machine and syncs them, and the server that hands
// them out and collects audit summaries. See docs/CONTROL_PLANE.md.
package team

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/durgavarapraveen/provguard/internal/config"
)

// sigContext separates bundle signatures from any other use of the key.
const sigContext = "provguard-team-bundle-v1\n"

// maxBundle bounds a bundle read from disk or the network.
const maxBundle = 1 << 20

// Policy is the team policy an admin signs. Each key can only make
// provguard stricter than the developer's own config (see Merge). A nil
// trust list means the team has no opinion on it.
type Policy struct {
	Profile             string        `json:"profile,omitempty"`
	BlockMode           string        `json:"block_mode,omitempty"`
	OnFailure           string        `json:"on_failure,omitempty"`
	PackageCheck        bool          `json:"package_check,omitempty"`
	LocalhostIsExternal bool          `json:"localhost_is_external,omitempty"`
	TrustSDKMCPServers  *bool         `json:"trust_sdk_mcp_servers,omitempty"`
	SensitivePaths      []string      `json:"sensitive_paths,omitempty"`
	BlockedHosts        []string      `json:"blocked_hosts,omitempty"`
	Rules               []config.Rule `json:"rules,omitempty"`
	Packs               []string      `json:"packs,omitempty"`
	AllowedHosts        []string      `json:"allowed_hosts"`
	TrustedContentHosts []string      `json:"trusted_content_hosts"`
	TrustedMCPServers   []string      `json:"trusted_mcp_servers"`
	TrustedRepoOwners   []string      `json:"trusted_repo_owners"`
}

// Validate reports a policy value that cannot work.
func (p Policy) Validate() error {
	switch strings.ToLower(strings.TrimSpace(p.Profile)) {
	case "", config.Audit, config.Balanced, config.Strict:
	default:
		return fmt.Errorf("profile must be audit, balanced or strict, not %q", p.Profile)
	}
	switch strings.ToLower(strings.TrimSpace(p.BlockMode)) {
	case "", "deny", "ask":
	default:
		return fmt.Errorf("block_mode must be deny or ask, not %q", p.BlockMode)
	}
	switch strings.ToLower(strings.TrimSpace(p.OnFailure)) {
	case "", "open", "closed":
	default:
		return fmt.Errorf("on_failure must be closed, not %q", p.OnFailure)
	}
	return config.ValidateRules(p.Rules)
}

// Payload is the signed content of a bundle.
type Payload struct {
	Team    string    `json:"team"`
	Version int64     `json:"version"`
	Issued  time.Time `json:"issued"`
	Expires time.Time `json:"expires"`
	Policy  Policy    `json:"policy"`
}

// Bundle is what the server hands out: the payload bytes as signed.
type Bundle struct {
	Payload string `json:"payload"` // base64 of the payload JSON
	Sig     string `json:"sig"`     // base64 ed25519 signature
	KeyID   string `json:"key_id"`
}

// KeyID names a public key: the first 16 hex digits of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

// GenerateKey makes an admin key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodeKey and the parse functions use plain base64 so a public key fits
// on one command line.
func EncodeKey(k []byte) string { return base64.StdEncoding.EncodeToString(k) }

// ParsePublicKey reads a base64 ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not an ed25519 public key (base64, 32 bytes)")
	}
	return ed25519.PublicKey(b), nil
}

// ParsePrivateKey reads a base64 ed25519 private key.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, errors.New("not an ed25519 private key (base64, 64 bytes)")
	}
	return ed25519.PrivateKey(b), nil
}

// Sign makes a bundle. The policy JSON is decoded strictly, so an admin's
// typo in a key name is an error, not a silently ignored setting.
func Sign(priv ed25519.PrivateKey, team string, version int64, policyJSON []byte, issued time.Time, ttl time.Duration) ([]byte, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(policyJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if version <= 0 {
		return nil, errors.New("version must be positive")
	}
	if ttl <= 0 {
		return nil, errors.New("expiry must be in the future")
	}
	payload, err := json.Marshal(Payload{Team: team, Version: version, Issued: issued.UTC(), Expires: issued.Add(ttl).UTC(), Policy: p})
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, append([]byte(sigContext), payload...))
	return json.MarshalIndent(Bundle{
		Payload: base64.StdEncoding.EncodeToString(payload),
		Sig:     base64.StdEncoding.EncodeToString(sig),
		KeyID:   KeyID(priv.Public().(ed25519.PublicKey)),
	}, "", "  ")
}

// Parse reads a bundle without checking its signature (the server, which
// does not hold the public key, uses it to show the version).
func Parse(b []byte) (Bundle, Payload, error) {
	var bu Bundle
	var p Payload
	if len(b) > maxBundle {
		return bu, p, errors.New("bundle is larger than 1 MB")
	}
	if err := json.Unmarshal(b, &bu); err != nil {
		return bu, p, fmt.Errorf("bundle: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(bu.Payload)
	if err != nil {
		return bu, p, errors.New("bundle: payload is not base64")
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return bu, p, fmt.Errorf("bundle payload: %w", err)
	}
	return bu, p, nil
}

// Verify checks a bundle's signature with the pinned key and returns its
// payload. It does not check expiry or version: Accept does, because a
// bundle already in force stays in force after it expires.
func Verify(b []byte, pub ed25519.PublicKey) (Payload, error) {
	bu, _, err := Parse(b)
	if err != nil {
		return Payload{}, err
	}
	raw, _ := base64.StdEncoding.DecodeString(bu.Payload)
	sig, err := base64.StdEncoding.DecodeString(bu.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Payload{}, errors.New("bundle: bad signature encoding")
	}
	if !ed25519.Verify(pub, append([]byte(sigContext), raw...), sig) {
		return Payload{}, errors.New("bundle: signature does not match the pinned admin key")
	}
	// Decode the verified bytes again: never trust anything parsed before
	// the check.
	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return Payload{}, fmt.Errorf("bundle payload: %w", err)
	}
	if p.Version <= 0 || !p.Expires.After(p.Issued) {
		return Payload{}, errors.New("bundle: bad version or expiry")
	}
	if err := p.Policy.Validate(); err != nil {
		return Payload{}, fmt.Errorf("bundle policy: %w", err)
	}
	return p, nil
}

// strictness orders the profiles.
var strictness = map[string]int{config.Audit: 0, config.Balanced: 1, config.Strict: 2}

// Merge applies team policy p to the local config c. The result is never
// looser than p: see the table in docs/CONTROL_PLANE.md.
func Merge(c config.Config, p Policy) config.Config {
	if m := strings.ToLower(strings.TrimSpace(p.Profile)); strictness[m] > strictness[c.ProfileName()] {
		c.Profile = m
	}
	on := true
	c.SelfProtect = &on
	if strings.EqualFold(strings.TrimSpace(p.BlockMode), "deny") {
		c.BlockMode = "deny"
	}
	if strings.EqualFold(strings.TrimSpace(p.OnFailure), "closed") {
		c.OnFailure = "closed"
	}
	c.PackageCheck = c.PackageCheck || p.PackageCheck
	c.LocalhostIsExternal = c.LocalhostIsExternal || p.LocalhostIsExternal
	if p.TrustSDKMCPServers != nil && !*p.TrustSDKMCPServers {
		off := false
		c.TrustSDKMCPServers = &off
	}
	c.SensitivePaths = union(c.SensitivePaths, p.SensitivePaths)
	c.BlockedHosts = union(c.BlockedHosts, p.BlockedHosts)
	c.Packs = union(c.Packs, p.Packs)
	c.Rules = append(append([]config.Rule{}, c.Rules...), p.Rules...)
	c.AllowedHosts = ceiling(c.AllowedHosts, p.AllowedHosts, hostWithin)
	c.TrustedContentHosts = ceiling(c.TrustedContentHosts, p.TrustedContentHosts, hostWithin)
	c.TrustedMCPServers = ceiling(c.TrustedMCPServers, p.TrustedMCPServers, has)
	c.TrustedRepoOwners = ceiling(c.TrustedRepoOwners, p.TrustedRepoOwners, has)
	return c
}

// FailSafe is applied when a machine is enrolled but its bundle cannot be
// verified: the balanced profile as a floor, and self-protection on.
func FailSafe(c config.Config) config.Config {
	return Merge(c, Policy{Profile: config.Balanced, AllowedHosts: c.AllowedHosts,
		TrustedContentHosts: c.TrustedContentHosts, TrustedMCPServers: c.TrustedMCPServers,
		TrustedRepoOwners: c.TrustedRepoOwners})
}

func union(a, b []string) []string {
	out := append([]string{}, a...)
	for _, x := range b {
		if !has(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// ceiling: a team trust list caps the local one. Local entries outside it
// are dropped; if none is left, the team list applies, because an empty
// list can turn a check off (trusted_repo_owners).
func ceiling(local, team []string, within func([]string, string) bool) []string {
	if team == nil {
		return local
	}
	var out []string
	for _, x := range local {
		if within(team, x) {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return append([]string{}, team...)
	}
	return out
}

func has(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), strings.TrimSpace(v)) {
			return true
		}
	}
	return false
}

// hostWithin: host is a team host or a subdomain of one (allowed_hosts
// covers subdomains, so a local subdomain entry is narrower).
func hostWithin(team []string, host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, t := range team {
		t = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t), "."))
		if t != "" && (h == t || strings.HasSuffix(h, "."+t)) {
			return true
		}
	}
	return false
}
