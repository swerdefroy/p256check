package roots

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"p256check/internal/analyze"
	"p256check/internal/testcert"
)

func TestDefaultStore(t *testing.T) {
	s, err := Default()
	if err != nil {
		t.Fatalf("Default: %v", err)
	}
	if s.Len() < 50 {
		t.Errorf("only %d anchors", s.Len())
	}
	if s.Meta.Version <= 0 || s.Meta.Date().IsZero() || s.Meta.Source == "" {
		t.Errorf("meta = %+v", s.Meta)
	}
	// Informative: key types of Chrome roots.
	counts := map[string]int{}
	constrained := 0
	for _, a := range s.anchors {
		d := analyze.Analyze([]*x509.Certificate{a.Cert}).Certificates[0].PublicKey
		counts[d.Algorithm+" "+d.Curve]++
		if d.Curve == "P-256" {
			t.Logf("racine Chrome P-256 : %s (contraintes : %v)", a.Cert.Subject, a.Constrained)
		}
		if a.Constrained {
			constrained++
		}
		if s.Anchor(a.Cert) != a {
			t.Errorf("anchor %s not found by subject+key", a.SHA256)
		}
	}
	t.Logf("version %d du %s : %d racines, %v, %d avec contraintes", s.Meta.Version, s.Meta.FetchedAt, s.Len(), counts, constrained)
}

func pemOf(c *testcert.Cert) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate.Raw}))
}

func hashOf(c *testcert.Cert) string {
	sum := sha256.Sum256(c.Certificate.Raw)
	return hex.EncodeToString(sum[:])
}

func TestParse(t *testing.T) {
	a := testcert.MustChain(t, testcert.Spec{CommonName: "Racine A", Key: testcert.P384})[0]
	b := testcert.MustChain(t, testcert.Spec{CommonName: "Racine B", Key: testcert.RSA2048})[0]
	extra := testcert.MustChain(t, testcert.Spec{CommonName: "Additional", Key: testcert.P256})[0]

	tp := `# comment
version_major: 7

# Racine A
trust_anchors {
  sha256_hex: "` + strings.ToUpper(hashOf(a)) + `"
  ev_policy_oids: "2.23.140.1.1"
}
trust_anchors {
  sha256_hex: "` + hashOf(b) + `"
  constraints { sct_not_after_sec: 1700000000 }
}
additional_certs {
  sha256_hex: "` + hashOf(extra) + `"
}
`
	certs := "# " + hashOf(a) + "\nCertificate:\n  Data: ...\n" + pemOf(a) + pemOf(b) + pemOf(extra)
	s, version, err := Parse([]byte(tp), []byte(certs))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if version != 7 || s.Len() != 2 {
		t.Fatalf("version=%d len=%d", version, s.Len())
	}
	if s.Anchor(a.Certificate) == nil || s.Anchor(a.Certificate).Constrained {
		t.Errorf("anchor A = %+v", s.Anchor(a.Certificate))
	}
	if ab := s.Anchor(b.Certificate); ab == nil || !ab.Constrained {
		t.Errorf("anchor B should be constrained: %+v", ab)
	}
	if s.Anchor(extra.Certificate) != nil {
		t.Error("additional_certs must not be trust anchors")
	}

	multiline := strings.Replace(tp, "constraints { sct_not_after_sec: 1700000000 }",
		"constraints {\n    sct_not_after_sec: 1700000000\n  }", 1)
	s, _, err = Parse([]byte(multiline), []byte(certs))
	if err != nil || !s.Anchor(b.Certificate).Constrained {
		t.Errorf("multi-line constraints: err=%v", err)
	}
	colon := strings.Replace(tp, "constraints { sct_not_after_sec: 1700000000 }",
		"constraints: {\n    sct_not_after_sec: 1700000000\n  }\n  constraints: {\n    max_version_exclusive: \"153.0\"\n  }", 1)
	s, _, err = Parse([]byte(colon), []byte(certs))
	if err != nil || !s.Anchor(b.Certificate).Constrained || s.Anchor(a.Certificate).Constrained {
		t.Errorf("\"constraints: {\" form: err=%v", err)
	}

	bad := map[string][2]string{
		"missing cert":     {tp, pemOf(a)},
		"no version":       {strings.Replace(tp, "version_major: 7", "", 1), certs},
		"unbalanced":       {tp + "}\n", certs},
		"open block":       {tp + "trust_anchors {\n", certs},
		"bad hash":         {strings.Replace(tp, hashOf(b), "abc", 1), certs},
		"no anchors":       {"version_major: 1\n", certs},
		"no certificates":  {tp, "rien"},
		"anchor sans hash": {"version_major: 1\ntrust_anchors {\n}\n", certs},
	}
	for name, in := range bad {
		if _, _, err := Parse([]byte(in[0]), []byte(in[1])); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestAnchorAndIssuers(t *testing.T) {
	// root R (self-signed) and a cross-signed copy of R (same subject and
	// key, issued by another root X).
	chain := testcert.MustChain(t,
		testcert.Spec{CommonName: "R", Key: testcert.P384},
		testcert.Spec{CommonName: "I", Key: testcert.P384},
		testcert.Spec{CommonName: "leaf", Key: testcert.P256})
	leaf, inter, root := chain[0], chain[1], chain[2]
	x := testcert.MustChain(t, testcert.Spec{CommonName: "X", Key: testcert.RSA2048})[0]
	cross, err := testcert.CrossSign(root, x)
	if err != nil {
		t.Fatal(err)
	}

	s := New(Meta{Version: 1}, root.Certificate)
	if s.Anchor(root.Certificate) == nil {
		t.Error("self-signed root not found")
	}
	if s.Anchor(cross.Certificate) == nil {
		t.Error("cross-signed version of the root must match the same anchor")
	}
	if s.Anchor(inter.Certificate) != nil || s.Anchor(leaf.Certificate) != nil {
		t.Error("non-anchors matched")
	}
	if got := s.Issuers(inter.Certificate); len(got) != 1 || got[0].Cert != root.Certificate {
		t.Errorf("Issuers(inter) = %v", got)
	}
	if got := s.Issuers(leaf.Certificate); len(got) != 0 {
		t.Errorf("Issuers(leaf) = %v", got)
	}
}
