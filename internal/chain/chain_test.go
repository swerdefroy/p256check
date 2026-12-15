package chain

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"p256check/internal/analyze"
	"p256check/internal/netguard"
	"p256check/internal/roots"
	"p256check/internal/testcert"
)

type spec = testcert.Spec

// threeLevel returns leaf, intermediate, root (P-384 root and intermediate).
func threeLevel(t *testing.T, interAIA ...string) (leaf, inter, root *testcert.Cert) {
	t.Helper()
	c := testcert.MustChain(t,
		spec{CommonName: "Racine", Key: testcert.P384},
		spec{CommonName: "Inter", Key: testcert.P384, IssuingCertificateURL: interAIA},
		spec{CommonName: "leaf", Key: testcert.P256})
	return c[0], c[1], c[2]
}

func storeOf(certs ...*testcert.Cert) *roots.Store {
	var xs []*x509.Certificate
	for _, c := range certs {
		xs = append(xs, c.Certificate)
	}
	return roots.New(roots.Meta{Version: 1}, xs...)
}

func x(cs ...*testcert.Cert) []*x509.Certificate {
	var out []*x509.Certificate
	for _, c := range cs {
		out = append(out, c.Certificate)
	}
	return out
}

type summary struct {
	sources []analyze.Source
	inPath  []bool
}

func summarize(ch analyze.Chain) summary {
	var s summary
	for _, c := range ch.Certificates {
		s.sources = append(s.sources, c.Source)
		s.inPath = append(s.inPath, c.InPath)
	}
	return s
}

func eqSources(got []analyze.Source, want ...analyze.Source) bool {
	return len(got) == len(want) && strings.Join(toStr(got), ",") == strings.Join(toStr(want), ",")
}

func toStr(s []analyze.Source) []string {
	var out []string
	for _, v := range s {
		out = append(out, string(v))
	}
	return out
}

func eqBools(got []bool, want ...bool) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

const (
	srv = analyze.SourceServer
	aia = analyze.SourceAIA
	crs = analyze.SourceChromeStore
)

func TestResolveRootSentAndKnown(t *testing.T) {
	leaf, inter, root := threeLevel(t)
	ch := Resolve(context.Background(), x(leaf, inter, root), storeOf(root), Options{})
	s := summarize(ch)
	if ch.RootStatus != analyze.RootChrome || !eqBools(s.inPath, true, true, true) || !eqSources(s.sources, srv, srv, srv) {
		t.Fatalf("status=%s %+v", ch.RootStatus, s)
	}
	if !ch.Certificates[2].ChromeRoot || ch.Certificates[1].ChromeRoot || !ch.OrderOK {
		t.Errorf("chrome_root flags / order wrong: %+v", ch)
	}
}

func TestResolveRootFromStore(t *testing.T) {
	leaf, inter, root := threeLevel(t)
	ch := Resolve(context.Background(), x(leaf, inter), storeOf(root), Options{})
	s := summarize(ch)
	if ch.RootStatus != analyze.RootChrome || !eqSources(s.sources, srv, srv, crs) || !eqBools(s.inPath, true, true, true) {
		t.Fatalf("status=%s %+v", ch.RootStatus, s)
	}
	if ch.Certificates[2].Role != analyze.RoleRoot {
		t.Errorf("store root role = %s", ch.Certificates[2].Role)
	}
}

// The server sends a cross-signed copy of the root (issued by another CA, as
// GTS Root R1/R4 or ISRG Root X2 do): Chrome stops at the anchor, and the
// cross-signed copy and its P-256 issuer are off path.
func TestResolveCrossSignedRoot(t *testing.T) {
	leaf, inter, root := threeLevel(t)
	other := testcert.MustChain(t, spec{CommonName: "Ancienne racine P-256", Key: testcert.P256})[0]
	cross, err := testcert.CrossSign(root, other)
	if err != nil {
		t.Fatal(err)
	}
	ch := Resolve(context.Background(), x(leaf, inter, cross, other), storeOf(root), Options{})
	s := summarize(ch)
	if ch.RootStatus != analyze.RootChrome {
		t.Fatalf("status = %s", ch.RootStatus)
	}
	// leaf, inter, cross, other (server) + root (store)
	if !eqSources(s.sources, srv, srv, srv, srv, crs) || !eqBools(s.inPath, true, true, false, false, true) {
		t.Errorf("%+v", s)
	}
	if !ch.Certificates[2].ChromeRoot {
		t.Error("cross-signed copy should be flagged chrome_root")
	}
}

func TestResolveUnknownRoot(t *testing.T) {
	leaf, inter, root := threeLevel(t)
	ch := Resolve(context.Background(), x(leaf, inter, root), storeOf(), Options{})
	if ch.RootStatus != analyze.RootUnknown {
		t.Errorf("status = %s", ch.RootStatus)
	}
	// A self-signed leaf alone is an unknown root too.
	self := testcert.MustChain(t, spec{CommonName: "seul", Key: testcert.P384})[0]
	if ch := Resolve(context.Background(), x(self), storeOf(), Options{}); ch.RootStatus != analyze.RootUnknown {
		t.Errorf("self-signed leaf: status = %s", ch.RootStatus)
	}
}

func TestResolveIncomplete(t *testing.T) {
	leaf, _, root := threeLevel(t)
	ch := Resolve(context.Background(), x(leaf), storeOf(root), Options{})
	if ch.RootStatus != analyze.RootIncomplete || len(ch.Certificates) != 1 {
		t.Errorf("status = %s, %d certs", ch.RootStatus, len(ch.Certificates))
	}
	if ch := Resolve(context.Background(), nil, nil, Options{}); ch.RootStatus != analyze.RootIncomplete {
		t.Errorf("empty: status = %s", ch.RootStatus)
	}
}

func TestResolveStrayAndOrder(t *testing.T) {
	leaf, inter, root := threeLevel(t)
	stray := testcert.MustChain(t, spec{CommonName: "Autre AC", Key: testcert.P256})[0]
	ch := Resolve(context.Background(), x(leaf, root, stray, inter), storeOf(root), Options{})
	s := summarize(ch)
	if ch.RootStatus != analyze.RootChrome || ch.OrderOK || !eqBools(s.inPath, true, true, false, true) {
		t.Errorf("status=%s order=%v %+v", ch.RootStatus, ch.OrderOK, s)
	}
}

func TestResolveAlternativePath(t *testing.T) {
	// Intermediate I exists in two versions with the same subject and key:
	// one issued by a P-384 anchor, one cross-signed by a P-256 anchor.
	r384 := testcert.MustChain(t, spec{CommonName: "Racine 384", Key: testcert.P384})[0]
	r256 := testcert.MustChain(t, spec{CommonName: "Racine 256", Key: testcert.P256})[0]
	rUnknown := testcert.MustChain(t, spec{CommonName: "Racine inconnue", Key: testcert.P384})[0]
	iA, err := testcert.Issue(spec{CommonName: "Inter", Key: testcert.P384, CA: true}, r384)
	if err != nil {
		t.Fatal(err)
	}
	iB, err := testcert.CrossSign(iA, r256)
	if err != nil {
		t.Fatal(err)
	}
	iC, err := testcert.CrossSign(iA, rUnknown)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := testcert.Issue(spec{CommonName: "leaf", Key: testcert.P256}, iA)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Both versions sent, both anchors trusted, different CA keys: ambiguous.
	ch := Resolve(ctx, x(leaf, iA, iB, r384, r256), storeOf(r384, r256), Options{})
	if !ch.AlternativePath || ch.RootStatus != analyze.RootChrome {
		t.Errorf("two trusted paths with different keys: alt=%v status=%s", ch.AlternativePath, ch.RootStatus)
	}
	// Only the P-384 anchor is trusted: no ambiguity, path through iA.
	ch = Resolve(ctx, x(leaf, iB, iA, r256, r384), storeOf(r384), Options{})
	s := summarize(ch)
	if ch.AlternativePath || ch.RootStatus != analyze.RootChrome || !eqBools(s.inPath, true, false, true, false, true) {
		t.Errorf("one trusted path: alt=%v status=%s %+v", ch.AlternativePath, ch.RootStatus, s)
	}
	// The other version leads to an unknown root: ignored, no ambiguity.
	ch = Resolve(ctx, x(leaf, iC, rUnknown, iA), storeOf(r384), Options{})
	s = summarize(ch)
	if ch.AlternativePath || ch.RootStatus != analyze.RootChrome || !eqBools(s.inPath, true, false, false, true, true) {
		t.Errorf("unknown other path: alt=%v status=%s %+v", ch.AlternativePath, ch.RootStatus, s)
	}
}

// fakeFetcher serves certificates from a map, counting calls.
type fakeFetcher struct {
	certs map[string][]*x509.Certificate
	calls int
}

func (f *fakeFetcher) Fetch(_ context.Context, u string) ([]*x509.Certificate, error) {
	f.calls++
	if c, ok := f.certs[u]; ok {
		return c, nil
	}
	return nil, errors.New("not found: " + u)
}

func TestResolveAIA(t *testing.T) {
	root := testcert.MustChain(t, spec{CommonName: "Racine", Key: testcert.P384})[0]
	inter, err := testcert.Issue(spec{CommonName: "Inter", Key: testcert.P256, CA: true}, root)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := testcert.Issue(spec{CommonName: "leaf", Key: testcert.P384,
		IssuingCertificateURL: []string{"http://aia.exemple/absent", "http://aia.exemple/inter.crt"}}, inter)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeFetcher{certs: map[string][]*x509.Certificate{"http://aia.exemple/inter.crt": {inter.Certificate}}}

	ch := Resolve(context.Background(), x(leaf), storeOf(root), Options{Fetcher: f})
	s := summarize(ch)
	if ch.RootStatus != analyze.RootChrome || !eqSources(s.sources, srv, aia, crs) || !eqBools(s.inPath, true, true, true) {
		t.Fatalf("status=%s %+v errors=%v", ch.RootStatus, s, ch.AIAErrors)
	}
	if len(ch.AIAErrors) != 1 || f.calls != 2 {
		t.Errorf("aia errors=%v calls=%d", ch.AIAErrors, f.calls)
	}

	// Without a fetcher, the chain stays incomplete.
	if ch := Resolve(context.Background(), x(leaf), storeOf(root), Options{}); ch.RootStatus != analyze.RootIncomplete {
		t.Errorf("no AIA: status = %s", ch.RootStatus)
	}
	// Fetch limit.
	f.calls = 0
	ch = Resolve(context.Background(), x(leaf), storeOf(root), Options{Fetcher: f, MaxAIAFetches: 1})
	if ch.RootStatus != analyze.RootIncomplete || f.calls != 1 {
		t.Errorf("limit: status=%s calls=%d", ch.RootStatus, f.calls)
	}
}

func pkcs7Of(t *testing.T, certs ...*testcert.Cert) []byte {
	t.Helper()
	var der []byte
	for _, c := range certs {
		der = append(der, c.Certificate.Raw...)
	}
	inner, err := asn1.Marshal(struct{ OID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := asn1.Marshal(struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue
		SignerInfos      asn1.RawValue
	}{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{Tag: asn1.TagSet, IsCompound: true},
		ContentInfo:      asn1.RawValue{FullBytes: inner},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der},
		SignerInfos:      asn1.RawValue{Tag: asn1.TagSet, IsCompound: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	ci, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd}})
	if err != nil {
		t.Fatal(err)
	}
	return ci
}

func TestParseCertificates(t *testing.T) {
	_, inter, root := threeLevel(t)
	pemBoth := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Certificate.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Certificate.Raw})...)
	cases := map[string]struct {
		body []byte
		n    int
	}{
		"DER":    {inter.Certificate.Raw, 1},
		"PEM":    {pemBoth, 2},
		"PKCS#7": {pkcs7Of(t, inter, root), 2},
	}
	for name, c := range cases {
		got, err := ParseCertificates(c.body)
		if err != nil || len(got) != c.n || !got[0].Equal(inter.Certificate) {
			t.Errorf("%s: %d certs, err %v", name, len(got), err)
		}
	}
	for name, body := range map[string][]byte{
		"garbage": []byte("bonjour"), "empty": nil, "PEM key only": []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
	} {
		if _, err := ParseCertificates(body); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestHTTPFetcher(t *testing.T) {
	_, inter, _ := threeLevel(t)
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/inter.crt", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(inter.Certificate.Raw)
	})
	mux.HandleFunc("/inter.p7c", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pkcs7Of(t, inter)) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), 100<<10)) })
	mux.HandleFunc("/404", http.NotFound)
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	mux.HandleFunc("/ftp", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "ftp://exemple/x", http.StatusFound)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	f := NewAIAFetcher(AIAOptions{AllowPrivate: true})
	ctx := context.Background()
	for _, p := range []string{"/inter.crt", "/inter.p7c"} {
		if got, err := f.Fetch(ctx, ts.URL+p); err != nil || len(got) != 1 || !got[0].Equal(inter.Certificate) {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/big", "/404", "/loop", "/ftp"} {
		if _, err := f.Fetch(ctx, ts.URL+p); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
	if _, err := f.Fetch(ctx, "ftp://exemple/x"); err == nil {
		t.Error("ftp scheme accepted")
	}

	// Default fetcher refuses 127.0.0.1 (SSRF guard), before any request.
	before := hits.Load()
	_, err := NewAIAFetcher(AIAOptions{}).Fetch(ctx, ts.URL+"/inter.crt")
	var be *netguard.BlockedError
	if !errors.As(err, &be) {
		t.Errorf("private AIA target: err = %v, want BlockedError", err)
	}
	if hits.Load() != before {
		t.Error("blocked request reached the server")
	}
}

func TestResolveTruncates(t *testing.T) {
	leaf, inter, root := threeLevel(t)
	certs := x(leaf, inter)
	for len(certs) <= MaxPresented+5 {
		certs = append(certs, root.Certificate)
	}
	ch := Resolve(context.Background(), certs, storeOf(root), Options{})
	if !ch.Truncated || len(ch.Certificates) != MaxPresented || ch.RootStatus != analyze.RootChrome {
		t.Errorf("truncated=%v n=%d status=%s", ch.Truncated, len(ch.Certificates), ch.RootStatus)
	}
}
