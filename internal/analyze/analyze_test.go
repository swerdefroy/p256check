package analyze

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"testing"

	"p256check/internal/testcert"
)

func TestAnalyzeMixedChain(t *testing.T) {
	// Regression case from CLAUDE.md: P-256 intermediate signed in
	// sha384ECDSA by a P-384 root. The key must read P-256, the signature
	// algorithm ECDSA-SHA384, in separate fields.
	chain := testcert.MustChain(t,
		testcert.Spec{CommonName: "Root P384", Key: testcert.P384},
		testcert.Spec{CommonName: "Inter P256", Key: testcert.P256, SignatureAlgorithm: x509.ECDSAWithSHA384},
		testcert.Spec{CommonName: "leaf", Key: testcert.P256, DNSNames: []string{"exemple.test"}},
	)
	got := Analyze(testcert.X509(chain))

	if len(got.Certificates) != 3 {
		t.Fatalf("got %d certificates", len(got.Certificates))
	}
	roles := []Role{got.Certificates[0].Role, got.Certificates[1].Role, got.Certificates[2].Role}
	if want := []Role{RoleLeaf, RoleIntermediate, RoleRoot}; !slices.Equal(roles, want) {
		t.Errorf("roles = %v, want %v", roles, want)
	}
	inter := got.Certificates[1]
	if inter.PublicKey != (PublicKey{Algorithm: "ECDSA", Curve: "P-256", Bits: 256}) {
		t.Errorf("intermediate key = %+v", inter.PublicKey)
	}
	if inter.SignatureAlgorithm != "ECDSA-SHA384" {
		t.Errorf("intermediate signature = %q", inter.SignatureAlgorithm)
	}
	if !inter.IsCA || inter.SelfSigned {
		t.Errorf("intermediate IsCA=%v SelfSigned=%v", inter.IsCA, inter.SelfSigned)
	}
	root := got.Certificates[2]
	if root.PublicKey.Curve != "P-384" || !root.SelfSigned || !root.IsCA {
		t.Errorf("root = %+v", root)
	}
	if !got.OrderOK || !got.EndsWithRoot {
		t.Errorf("OrderOK=%v EndsWithRoot=%v", got.OrderOK, got.EndsWithRoot)
	}
	sum := sha256.Sum256(chain[0].Certificate.Raw)
	if got.Certificates[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("fingerprint mismatch")
	}
	if got.Certificates[0].Subject != "CN=leaf,O=p256check test" {
		t.Errorf("subject = %q", got.Certificates[0].Subject)
	}
	if got.Certificates[1].Issuer != "CN=Root P384,O=p256check test" {
		t.Errorf("issuer = %q", got.Certificates[1].Issuer)
	}
}

func TestAnalyzeKeyTypes(t *testing.T) {
	chain := testcert.MustChain(t,
		testcert.Spec{CommonName: "Root RSA", Key: testcert.RSA3072},
		testcert.Spec{CommonName: "Inter Ed25519", Key: testcert.Ed25519},
		testcert.Spec{CommonName: "Inter P521", Key: testcert.P521},
		testcert.Spec{CommonName: "leaf", Key: testcert.RSA2048},
	)
	got := Analyze(testcert.X509(chain))
	want := []PublicKey{
		{Algorithm: "RSA", Bits: 2048},
		{Algorithm: "ECDSA", Curve: "P-521", Bits: 521},
		{Algorithm: "Ed25519", Bits: 256},
		{Algorithm: "RSA", Bits: 3072},
	}
	for i, w := range want {
		if got.Certificates[i].PublicKey != w {
			t.Errorf("cert %d key = %+v, want %+v", i, got.Certificates[i].PublicKey, w)
		}
	}
	if got.Certificates[2].SignatureAlgorithm != "SHA256-RSA" {
		t.Errorf("Ed25519 cert signed by RSA root: signature = %q", got.Certificates[2].SignatureAlgorithm)
	}
	if !got.OrderOK || !got.EndsWithRoot {
		t.Errorf("OrderOK=%v EndsWithRoot=%v", got.OrderOK, got.EndsWithRoot)
	}
}

func TestAnalyzeOrderAndCompleteness(t *testing.T) {
	chain := testcert.X509(testcert.MustChain(t,
		testcert.Spec{CommonName: "Root", Key: testcert.P384},
		testcert.Spec{CommonName: "Inter", Key: testcert.P384},
		testcert.Spec{CommonName: "leaf", Key: testcert.P256},
	))

	t.Run("without root", func(t *testing.T) {
		got := Analyze(chain[:2])
		if !got.OrderOK || got.EndsWithRoot {
			t.Errorf("OrderOK=%v EndsWithRoot=%v", got.OrderOK, got.EndsWithRoot)
		}
	})
	t.Run("leaf only", func(t *testing.T) {
		got := Analyze(chain[:1])
		if got.EndsWithRoot || got.Certificates[0].Role != RoleLeaf {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("wrong order", func(t *testing.T) {
		got := Analyze([]*x509.Certificate{chain[0], chain[2], chain[1]})
		if got.OrderOK {
			t.Error("OrderOK = true for misordered chain")
		}
		if !got.EndsWithRoot || !inPath(got, 0, 1, 2) {
			t.Errorf("path not rebuilt: %+v", got)
		}
	})
	t.Run("extra certificate off path", func(t *testing.T) {
		stray := testcert.X509(testcert.MustChain(t,
			testcert.Spec{CommonName: "Autre racine", Key: testcert.P256},
		))
		got := Analyze([]*x509.Certificate{chain[0], chain[1], stray[0], chain[2]})
		if !got.EndsWithRoot || !inPath(got, 0, 1, 3) || got.Certificates[2].InPath {
			t.Errorf("in_path = %v", pathFlags(got))
		}
	})
	t.Run("foreign issuer with same name", func(t *testing.T) {
		other := testcert.X509(testcert.MustChain(t,
			testcert.Spec{CommonName: "Root", Key: testcert.P384},
			testcert.Spec{CommonName: "Inter", Key: testcert.P384},
		))
		// Same names, different keys: signature check must fail.
		got := Analyze([]*x509.Certificate{chain[0], other[0]})
		if got.OrderOK || got.Certificates[1].InPath {
			t.Error("impostor intermediate accepted as issuer")
		}
	})
	t.Run("empty", func(t *testing.T) {
		got := Analyze(nil)
		if got.OrderOK || got.EndsWithRoot || len(got.Certificates) != 0 {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("self-signed leaf alone", func(t *testing.T) {
		self := testcert.X509(testcert.MustChain(t, testcert.Spec{CommonName: "seul", Key: testcert.P384}))
		got := Analyze(self)
		if got.EndsWithRoot {
			t.Error("a lone self-signed leaf is not a path to a root")
		}
	})
}

func pathFlags(ch Chain) []bool {
	var out []bool
	for _, c := range ch.Certificates {
		out = append(out, c.InPath)
	}
	return out
}

func inPath(ch Chain, idx ...int) bool {
	for _, i := range idx {
		if !ch.Certificates[i].InPath {
			return false
		}
	}
	return true
}
