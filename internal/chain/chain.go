// Package chain builds the issuance path of a presented chain: through the
// certificates sent by the server, the Chrome Root Store and, when an issuer
// is missing, the AIA caIssuers URL. It approximates what Chrome would build;
// it is not a full path validation.
package chain

import (
	"context"
	"crypto/x509"
	"fmt"
	"slices"

	"p256check/internal/analyze"
	"p256check/internal/roots"
)

const (
	// DefaultMaxAIAFetches bounds AIA downloads per site (path depth via AIA).
	DefaultMaxAIAFetches = 4
	// MaxPresented bounds the certificates analysed from one server.
	MaxPresented   = 20
	maxPathLen     = 10
	maxURLsPerCert = 2
)

// Options configures Resolve.
type Options struct {
	Fetcher       Fetcher // nil disables AIA
	MaxAIAFetches int
}

// Resolve builds the path from the leaf (presented[0]) and returns the
// analysed chain: presented certificates first, in order, then the ones added
// from the store or AIA. In-path flags, sources and RootStatus are set.
//
// Path rules, in order, for each certificate of the path:
//   - an intermediate whose subject and key match a Chrome anchor ends the
//     path at that anchor (Chrome trusts the anchor, not the cross-signed copy);
//   - a self-signed certificate that is not an anchor ends the path: unknown
//     root (possibly a TLS inspection proxy);
//   - otherwise the issuer is taken from the store first, then from the
//     presented certificates, then from AIA.
func Resolve(ctx context.Context, presented []*x509.Certificate, store *roots.Store, opts Options) analyze.Chain {
	if len(presented) == 0 {
		ch := analyze.Analyze(nil)
		ch.RootStatus = analyze.RootIncomplete
		return ch
	}
	if store == nil {
		store = roots.New(roots.Meta{})
	}
	truncated := len(presented) > MaxPresented
	if truncated {
		presented = presented[:MaxPresented]
	}
	if opts.MaxAIAFetches <= 0 {
		opts.MaxAIAFetches = DefaultMaxAIAFetches
	}
	r := resolver{
		all:     slices.Clone(presented),
		sources: make([]analyze.Source, len(presented)),
		inPath:  map[int]bool{0: true},
		store:   store,
		opts:    opts,
	}
	for i := range r.sources {
		r.sources[i] = analyze.SourceServer
	}
	status := r.walk(ctx)

	ch := analyze.Analyze(r.all)
	ch.OrderOK = analyze.Analyze(presented).OrderOK // order of what the server sent
	ch.RootStatus = status
	ch.AlternativePath = r.alternative
	ch.AIAErrors = r.aiaErrors
	ch.Truncated = truncated
	for i := range ch.Certificates {
		c := &ch.Certificates[i]
		c.Source = r.sources[i]
		c.InPath = r.inPath[i]
		if i > 0 {
			if a := store.Anchor(c.Cert); a != nil {
				c.ChromeRoot = true
				c.Constrained = a.Constrained
			}
		}
	}
	return ch
}

type resolver struct {
	all         []*x509.Certificate
	sources     []analyze.Source
	inPath      map[int]bool
	store       *roots.Store
	opts        Options
	fetches     int
	alternative bool
	aiaErrors   []string
}

func (r *resolver) walk(ctx context.Context) analyze.RootStatus {
	cur := 0
	for range maxPathLen {
		c := r.all[cur]
		if cur != 0 {
			if a := r.store.Anchor(c); a != nil {
				if !c.Equal(a.Cert) {
					r.inPath[r.add(a.Cert, analyze.SourceChromeStore)] = true
				}
				return analyze.RootChrome
			}
		}
		if analyze.IssuedBy(c, c) {
			return analyze.RootUnknown
		}

		next := -1
		storeIssuers := r.store.Issuers(c)
		sent := r.sentIssuers(c, r.inPath)

		switch {
		case len(storeIssuers) > 0:
			// Chrome stops at a trust anchor as soon as one issues c.
			next = r.add(storeIssuers[0].Cert, analyze.SourceChromeStore)
		case len(sent) > 0:
			next = r.pickSent(cur, sent)
		default:
			next = r.fromAIA(ctx, c)
		}
		if next < 0 {
			return analyze.RootIncomplete
		}
		r.inPath[next] = true
		cur = next
	}
	return analyze.RootIncomplete
}

// add appends c unless already present, and returns its index.
func (r *resolver) add(c *x509.Certificate, src analyze.Source) int {
	for i, x := range r.all {
		if x.Equal(c) {
			return i
		}
	}
	r.all = append(r.all, c)
	r.sources = append(r.sources, src)
	return len(r.all) - 1
}

func (r *resolver) fromAIA(ctx context.Context, c *x509.Certificate) int {
	if r.opts.Fetcher == nil || len(c.IssuingCertificateURL) == 0 {
		return -1
	}
	for _, u := range c.IssuingCertificateURL[:min(len(c.IssuingCertificateURL), maxURLsPerCert)] {
		if r.fetches >= r.opts.MaxAIAFetches {
			r.aiaErrors = append(r.aiaErrors, fmt.Sprintf("limite de %d téléchargements AIA atteinte", r.opts.MaxAIAFetches))
			return -1
		}
		r.fetches++
		certs, err := r.opts.Fetcher.Fetch(ctx, u)
		if err != nil {
			r.aiaErrors = append(r.aiaErrors, err.Error())
			continue
		}
		var issuers []*x509.Certificate
		for _, x := range certs {
			if analyze.IssuedBy(c, x) {
				issuers = append(issuers, x)
			}
		}
		if len(issuers) == 0 {
			r.aiaErrors = append(r.aiaErrors, "AIA "+u+" : aucun certificat émetteur correspondant")
			continue
		}
		return r.add(issuers[0], analyze.SourceAIA)
	}
	return -1
}

// sentIssuers returns the indices of certificates (not in used) that issued c.
func (r *resolver) sentIssuers(c *x509.Certificate, used map[int]bool) []int {
	var out []int
	for i, x := range r.all {
		if !used[i] && analyze.IssuedBy(c, x) {
			out = append(out, i)
		}
	}
	return out
}

// pickSent chooses among several presented issuers of all[cur]. Several
// candidates happen with cross-signed intermediates: same subject and key,
// different parents. Without AIA, each candidate is followed to see whether
// it reaches a Chrome anchor and with which CA keys. The first candidate
// reaching an anchor is preferred (the next certificate in the list on a
// tie). If candidates reach anchors through different CA key types, Chrome
// could build either path: AlternativePath is set.
func (r *resolver) pickSent(cur int, sent []int) int {
	if len(sent) == 1 {
		return sent[0]
	}
	slices.SortStableFunc(sent, func(a, b int) int { // prefer cur+1
		switch {
		case a == cur+1:
			return -1
		case b == cur+1:
			return 1
		}
		return 0
	})
	best := -1
	var bestKeys string
	for _, i := range sent {
		used := map[int]bool{}
		for k, v := range r.inPath {
			used[k] = v
		}
		keys, ok := r.keysToAnchor(i, used)
		if !ok {
			continue
		}
		if best < 0 {
			best, bestKeys = i, keys
		} else if keys != bestKeys {
			r.alternative = true
		}
	}
	if best < 0 {
		return sent[0]
	}
	return best
}

// keysToAnchor follows presented certificates and the store from all[i]
// (no AIA) and returns the CA key types met up to a Chrome anchor.
func (r *resolver) keysToAnchor(i int, used map[int]bool) (string, bool) {
	used[i] = true
	c := r.all[i]
	key := keyDesc(c)
	if r.store.Anchor(c) != nil {
		return key, true
	}
	if is := r.store.Issuers(c); len(is) > 0 {
		return key + ">" + keyDesc(is[0].Cert), true
	}
	if analyze.IssuedBy(c, c) {
		return "", false
	}
	for _, j := range r.sentIssuers(c, used) {
		if rest, ok := r.keysToAnchor(j, used); ok {
			return key + ">" + rest, true
		}
	}
	return "", false
}

func keyDesc(c *x509.Certificate) string {
	pk := analyze.Analyze([]*x509.Certificate{c}).Certificates[0].PublicKey
	return fmt.Sprintf("%s/%s/%d", pk.Algorithm, pk.Curve, pk.Bits)
}
