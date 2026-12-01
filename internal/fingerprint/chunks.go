package fingerprint

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"strings"

	"github.com/durgavarapraveen/provguard/internal/redact"
)

// ChunkLen is the length of the secret pieces that are fingerprinted, so a
// secret sent out in parts (one command each, or with text between them)
// is still recognized when a part has at least ChunkLen characters.
const ChunkLen = 10

// WordChunkLen is the piece length for a secret that is not random-looking:
// a passphrase or a word-like value. Ten characters of ordinary words can
// turn up in ordinary text by chance ("passphrase"), so these pieces are
// twice as long, which makes a chance match very unlikely while still
// catching a long secret sent out in parts.
const WordChunkLen = 20

// Chunks returns the fingerprints of every piece of v, or nil when v is too
// short or looks fake. A random-looking secret gives ChunkLen-long pieces.
// A word-like one ("correct horse battery staple") gives WordChunkLen-long
// pieces, and only when it is long enough for one to be distinctive.
func (k Key) Chunks(v string) []string {
	if redact.NamedFake(v) {
		return nil
	}
	n := ChunkLen
	if wordLike(v) {
		// A phrase of ordinary words reads as "too regular" to be random,
		// which is why such a secret had no pieces at all before (W7). Its
		// pieces are longer instead of absent.
		n = WordChunkLen
	} else if redact.LooksFake(v) {
		return nil
	}
	if len(v) < 2*n {
		return nil
	}
	h := k.Chunker()
	out := make([]string, 0, len(v)-n+1)
	for i := 0; i+n <= len(v); i++ {
		out = append(out, h.Of(v[i:i+n]))
	}
	return out
}

// Chunker fingerprints many pieces with one HMAC. Not safe for concurrent use.
type Chunker struct {
	mac hash.Hash
	sum []byte
	hex [16]byte
}

func (k Key) Chunker() *Chunker {
	return &Chunker{mac: hmac.New(sha256.New, k), sum: make([]byte, 0, sha256.Size)}
}

// Of returns the fingerprint of one piece. It is shorter than Key.Of's
// (64 bits), because a session keeps thousands of them.
func (c *Chunker) Of(piece string) string {
	c.mac.Reset()
	c.mac.Write([]byte("chunk\x00"))
	c.mac.Write([]byte(piece))
	c.sum = c.mac.Sum(c.sum[:0])
	hex.Encode(c.hex[:], c.sum[:8])
	return string(c.hex[:])
}

// wordLike: v holds whitespace, so it reads as a phrase rather than a token.
// A ChunkLen piece of ordinary words can turn up in ordinary text, so these
// get the longer pieces.
func wordLike(v string) bool { return strings.ContainsAny(v, " \t") }

func distinct(s string) int {
	seen := map[rune]bool{}
	for _, r := range s {
		seen[r] = true
	}
	return len(seen)
}
