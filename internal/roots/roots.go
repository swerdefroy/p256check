// Package roots holds the Chrome Root Store trust anchors, embedded at build
// time from the files published by the Chromium Root Program
// (net/data/ssl/chrome_root_store). Refresh them with scripts/update_roots.
package roots

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"p256check/internal/analyze"
)

// File names, shared with scripts/update_roots.
const (
	TextprotoFile = "root_store.textproto"
	CertsFile     = "root_store.certs"
	MetaFile      = "meta.json"
)

//go:embed data/root_store.textproto data/root_store.certs data/meta.json
var embedded embed.FS

// Meta describes where and when the list was obtained.
type Meta struct {
	Version   int    `json:"version"`    // version_major of root_store.textproto
	FetchedAt string `json:"fetched_at"` // YYYY-MM-DD
	Source    string `json:"source"`
}

// Date returns FetchedAt as a time (zero if malformed).
func (m Meta) Date() time.Time {
	t, _ := time.Parse("2006-01-02", m.FetchedAt)
	return t
}

// Anchor is one Chrome trust anchor.
type Anchor struct {
	Cert   *x509.Certificate
	SHA256 string
	// Constrained is true when Chrome applies constraints to the anchor
	// (e.g. sct_not_after for a CA being phased out); not evaluated here.
	Constrained bool
}

// Store is an immutable set of trust anchors.
type Store struct {
	Meta      Meta
	anchors   []*Anchor
	byKey     map[string]*Anchor   // subject + SPKI
	bySubject map[string][]*Anchor // subject
}

// Default returns the embedded Chrome Root Store.
func Default() (*Store, error) {
	tp, err1 := embedded.ReadFile("data/" + TextprotoFile)
	certs, err2 := embedded.ReadFile("data/" + CertsFile)
	meta, err3 := embedded.ReadFile("data/" + MetaFile)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("embedded roots: %w", err)
	}
	s, err := load(tp, certs, meta)
	if err != nil {
		return nil, fmt.Errorf("embedded roots: %w", err)
	}
	return s, nil
}

// LoadDir reads a store written by scripts/update_roots into dir.
func LoadDir(dir string) (*Store, error) {
	tp, err1 := os.ReadFile(filepath.Join(dir, TextprotoFile))
	certs, err2 := os.ReadFile(filepath.Join(dir, CertsFile))
	meta, err3 := os.ReadFile(filepath.Join(dir, MetaFile))
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("reading roots: %w", err)
	}
	s, err := load(tp, certs, meta)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	return s, nil
}

func load(textproto, certs, metaJSON []byte) (*Store, error) {
	var m Meta
	if err := json.Unmarshal(metaJSON, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", MetaFile, err)
	}
	s, version, err := Parse(textproto, certs)
	if err != nil {
		return nil, err
	}
	if m.Version != version {
		return nil, fmt.Errorf("%s says version %d, %s has %d", MetaFile, m.Version, TextprotoFile, version)
	}
	s.Meta = m
	return s, nil
}

// Parse builds a store from the two Chromium files and returns the
// textproto version_major. Every trust anchor of the textproto must be
// present in the certificates file.
func Parse(textproto, certsPEM []byte) (*Store, int, error) {
	entries, version, err := parseTextproto(textproto)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", TextprotoFile, err)
	}
	byHash, err := parseCerts(certsPEM)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", CertsFile, err)
	}
	if len(entries) == 0 {
		return nil, 0, fmt.Errorf("%s: no trust anchor", TextprotoFile)
	}
	anchors := make([]*Anchor, 0, len(entries))
	for _, e := range entries {
		c, ok := byHash[e.sha256]
		if !ok {
			return nil, 0, fmt.Errorf("trust anchor %s missing from %s", e.sha256, CertsFile)
		}
		anchors = append(anchors, &Anchor{Cert: c, SHA256: e.sha256, Constrained: e.constrained})
	}
	return newStore(anchors), version, nil
}

// New builds a store from certificates (for tests and custom stores).
func New(meta Meta, certs ...*x509.Certificate) *Store {
	anchors := make([]*Anchor, 0, len(certs))
	for _, c := range certs {
		sum := sha256.Sum256(c.Raw)
		anchors = append(anchors, &Anchor{Cert: c, SHA256: hex.EncodeToString(sum[:])})
	}
	s := newStore(anchors)
	s.Meta = meta
	return s
}

func newStore(anchors []*Anchor) *Store {
	s := &Store{
		anchors:   anchors,
		byKey:     make(map[string]*Anchor, len(anchors)),
		bySubject: make(map[string][]*Anchor, len(anchors)),
	}
	for _, a := range anchors {
		s.byKey[key(a.Cert)] = a
		subj := string(a.Cert.RawSubject)
		s.bySubject[subj] = append(s.bySubject[subj], a)
	}
	return s
}

func key(c *x509.Certificate) string {
	return string(c.RawSubject) + "\x00" + string(c.RawSubjectPublicKeyInfo)
}

// Len returns the number of trust anchors.
func (s *Store) Len() int { return len(s.anchors) }

// Anchor returns the trust anchor with the same subject and public key as c,
// or nil. This matches both the self-signed root and its cross-signed
// versions, which Chrome treats as the same trust anchor.
func (s *Store) Anchor(c *x509.Certificate) *Anchor {
	return s.byKey[key(c)]
}

// Issuers returns the anchors that issued c (name and signature match).
func (s *Store) Issuers(c *x509.Certificate) []*Anchor {
	var out []*Anchor
	for _, a := range s.bySubject[string(c.RawIssuer)] {
		if analyze.IssuedBy(c, a.Cert) {
			out = append(out, a)
		}
	}
	return out
}

type entry struct {
	sha256      string
	constrained bool
}

// parseTextproto reads the few fields we need from root_store.textproto:
// version_major and, for each trust_anchors block, sha256_hex and whether it
// has constraints. Other blocks (additional_certs...) are ignored.
func parseTextproto(b []byte) ([]entry, int, error) {
	var (
		entries  []entry
		version  int
		depth    int
		inAnchor bool
		cur      entry
	)
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.Contains(line, "{") && strings.HasSuffix(line, "}"):
			// One-line block, e.g. "constraints { min_version: "1.2" }".
			name := blockName(line[:strings.Index(line, "{")])
			if inAnchor && depth == 1 && name == "constraints" {
				cur.constrained = true
			}
		case strings.HasSuffix(line, "{"):
			name := blockName(strings.TrimSuffix(line, "{"))
			if depth == 0 && name == "trust_anchors" {
				inAnchor, cur = true, entry{}
			}
			if inAnchor && depth == 1 && name == "constraints" {
				cur.constrained = true
			}
			depth++
		case line == "}":
			depth--
			if depth < 0 {
				return nil, 0, fmt.Errorf("line %d: unbalanced '}'", n)
			}
			if depth == 0 && inAnchor {
				if cur.sha256 == "" {
					return nil, 0, fmt.Errorf("line %d: trust anchor without sha256_hex", n)
				}
				entries = append(entries, cur)
				inAnchor = false
			}
		default:
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			switch {
			case depth == 0 && k == "version_major":
				var err error
				if version, err = strconv.Atoi(v); err != nil {
					return nil, 0, fmt.Errorf("line %d: version_major: %w", n, err)
				}
			case inAnchor && depth == 1 && k == "sha256_hex":
				h := strings.ToLower(strings.Trim(v, `"`))
				if len(h) != 64 {
					return nil, 0, fmt.Errorf("line %d: bad sha256_hex %q", n, h)
				}
				cur.sha256 = h
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	if depth != 0 {
		return nil, 0, errors.New("unbalanced braces")
	}
	if version <= 0 {
		return nil, 0, errors.New("missing version_major")
	}
	return entries, version, nil
}

// blockName normalizes "name {" and "name: {" (both valid textproto).
func blockName(s string) string {
	return strings.TrimSuffix(strings.TrimSpace(s), ":")
}

// parseCerts reads every PEM CERTIFICATE block, keyed by SHA-256 of the DER.
func parseCerts(b []byte) (map[string]*x509.Certificate, error) {
	out := make(map[string]*x509.Certificate)
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		sum := sha256.Sum256(blk.Bytes)
		out[hex.EncodeToString(sum[:])] = c
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate")
	}
	return out, nil
}
