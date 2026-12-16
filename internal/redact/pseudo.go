package redact

import (
	"crypto/sha256"
	"encoding/binary"
	"regexp"
	"sort"
	"strings"
)

// span is one secret found in a string: s[start:end], of rule r (nil for a
// high-entropy string).
type span struct {
	start, end int
	r          *rule
}

// spans returns the secrets in s with all patterns, without overlaps, in
// order. An earlier rule wins over a later one, as in String.
func spans(s string) []span {
	var out []span
	overlaps := func(a, b int) bool {
		for _, x := range out {
			if a < x.end && x.start < b {
				return true
			}
		}
		return false
	}
	for i := range rules {
		r := &rules[i]
		for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
			a, b := m[2*r.group], m[2*r.group+1]
			if a >= 0 && a < b && !overlaps(a, b) {
				out = append(out, span{a, b, r})
			}
		}
	}
	for _, sp := range highEntropy(s) {
		if !overlaps(sp[0], sp[1]) {
			out = append(out, span{sp[0], sp[1], nil})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// tokenPrefix is the public part of a token format. A pseudonym keeps it,
// so the same secret rule matches the pseudonym.
var tokenPrefix = regexp.MustCompile(`^(?:AKIA|ASIA|gh[pousr]_|github_pat_|sk-ant-|sk-proj-|sk-|xox[abprs]-|AIza|[rs]k_(?:live|test)_|eyJ)`)

// Pseudonymize replaces each secret in s (all patterns, as Find with
// all=true) with a pseudonym: every letter and digit becomes a letter or
// digit of the same class, from a stream seeded by seed(secret). Token
// prefixes and private-key header lines stay. seed should be a keyed hash
// (an HMAC), so the same secret gives the same pseudonym and the pseudonym
// tells nothing about the secret. The pseudonym still matches the rule that
// found the secret, so a replay labels it as the original was labeled.
func Pseudonymize(s string, seed func(secret string) []byte) string {
	sp := spans(s)
	if len(sp) == 0 {
		return s
	}
	var sb strings.Builder
	last := 0
	for _, x := range sp {
		sb.WriteString(s[last:x.start])
		sb.WriteString(pseudonym(s[x.start:x.end], x.r, seed(s[x.start:x.end])))
		last = x.end
	}
	sb.WriteString(s[last:])
	return sb.String()
}

func pseudonym(v string, r *rule, seed []byte) string {
	lo, hi := 0, len(v)
	if r != nil && r.kind == "private_key" {
		if i := strings.Index(v, "KEY-----"); i >= 0 {
			lo = i + len("KEY-----")
		}
		if j := strings.LastIndex(v, "-----END"); j >= lo {
			hi = j
		}
	} else if r != nil && r.group == 0 {
		lo = len(tokenPrefix.FindString(v))
	}
	fake := LooksFake(v)
	var p string
	for attempt := range uint32(8) {
		p = v[:lo] + mapClasses(v[lo:hi], seed, attempt) + v[hi:]
		if LooksFake(p) != fake {
			continue
		}
		if r == nil && entropy(p) <= minEntropy {
			continue
		}
		if r != nil && r.group == 0 && !r.re.MatchString(p) {
			continue
		}
		break
	}
	return p
}

// mapClasses replaces each ASCII letter and digit with a pseudo-random one
// of the same class. Other bytes stay.
func mapClasses(v string, seed []byte, attempt uint32) string {
	out := []byte(v)
	var block [sha256.Size]byte
	for i := range out {
		if i%len(block) == 0 {
			h := sha256.New()
			h.Write(seed)
			var n [8]byte
			binary.BigEndian.PutUint32(n[:4], attempt)
			binary.BigEndian.PutUint32(n[4:], uint32(i/len(block)))
			h.Write(n[:])
			h.Sum(block[:0])
		}
		b := block[i%len(block)]
		switch c := out[i]; {
		case c >= 'A' && c <= 'Z':
			out[i] = 'A' + b%26
		case c >= 'a' && c <= 'z':
			out[i] = 'a' + b%26
		case c >= '0' && c <= '9':
			out[i] = '0' + b%10
		}
	}
	return string(out)
}
