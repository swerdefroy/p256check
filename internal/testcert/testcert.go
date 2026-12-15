// Package testcert generates certificate chains for tests: any mix of
// P-256, P-384, P-521, RSA and Ed25519 keys, with the signature algorithm
// chosen independently from the subject key. It is only meant to be imported
// from _test.go files.
package testcert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"
)

// KeyType selects the subject key of a generated certificate.
type KeyType string

const (
	P256    KeyType = "P-256"
	P384    KeyType = "P-384"
	P521    KeyType = "P-521"
	RSA2048 KeyType = "RSA-2048"
	RSA3072 KeyType = "RSA-3072"
	RSA4096 KeyType = "RSA-4096"
	Ed25519 KeyType = "Ed25519"
)

// NewKey generates a private key of the given type.
func NewKey(kt KeyType) (crypto.Signer, error) {
	var (
		k   crypto.Signer
		err error
	)
	switch kt {
	case P256:
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case P384:
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case P521:
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case RSA2048:
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	case RSA4096:
		k, err = rsa.GenerateKey(rand.Reader, 4096)
	case Ed25519:
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		return nil, fmt.Errorf("unknown key type %q", kt)
	}
	if err != nil {
		return nil, fmt.Errorf("generating %s key: %w", kt, err)
	}
	return k, nil
}

// Spec describes one certificate to issue.
type Spec struct {
	CommonName string
	Key        KeyType
	// SignatureAlgorithm is the algorithm the issuer uses to sign this
	// certificate; zero lets crypto/x509 pick the default for the issuer key.
	SignatureAlgorithm x509.SignatureAlgorithm
	CA                 bool
	DNSNames           []string
	IPAddresses        []net.IP
	// IssuingCertificateURL sets the AIA caIssuers URLs.
	IssuingCertificateURL []string
	NotBefore             time.Time // zero: one hour ago
	NotAfter              time.Time // zero: in 24 hours
}

// Cert is an issued certificate with its private key.
type Cert struct {
	Certificate *x509.Certificate
	Key         crypto.Signer
}

// Issue creates a certificate for spec, signed by issuer, or self-signed when
// issuer is nil.
func Issue(spec Spec, issuer *Cert) (*Cert, error) {
	key, err := NewKey(spec.Key)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: spec.CommonName, Organization: []string{"p256check test"}},
		NotBefore:             spec.NotBefore,
		NotAfter:              spec.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  spec.CA,
		DNSNames:              spec.DNSNames,
		IPAddresses:           spec.IPAddresses,
		SignatureAlgorithm:    spec.SignatureAlgorithm,
		IssuingCertificateURL: spec.IssuingCertificateURL,
	}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = now.Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = now.Add(24 * time.Hour)
	}
	if spec.CA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}

	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.Certificate, issuer.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		return nil, fmt.Errorf("creating %q: %w", spec.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing %q: %w", spec.CommonName, err)
	}
	return &Cert{Certificate: cert, Key: key}, nil
}

// Chain issues certificates from root to leaf: specs[0] is self-signed and
// each following spec is issued by the previous one. Every certificate but
// the last is forced to be a CA. The result is leaf first, as a TLS server
// sends it.
func Chain(specs ...Spec) ([]*Cert, error) {
	out := make([]*Cert, len(specs))
	var issuer *Cert
	for i, s := range specs {
		s.CA = i < len(specs)-1
		c, err := Issue(s, issuer)
		if err != nil {
			return nil, err
		}
		out[len(specs)-1-i] = c
		issuer = c
	}
	return out, nil
}

// MustChain is Chain for tests: it fails tb on error.
func MustChain(tb testing.TB, specs ...Spec) []*Cert {
	tb.Helper()
	c, err := Chain(specs...)
	if err != nil {
		tb.Fatalf("testcert.Chain: %v", err)
	}
	return c
}

// CrossSign issues a CA certificate with the same subject and public key as
// c, signed by issuer: the "cross-signed" version of a root.
func CrossSign(c, issuer *Cert) (*Cert, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		RawSubject:            c.Certificate.RawSubject,
		SubjectKeyId:          c.Certificate.SubjectKeyId,
		NotBefore:             c.Certificate.NotBefore,
		NotAfter:              c.Certificate.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.Certificate, c.Key.Public(), issuer.Key)
	if err != nil {
		return nil, fmt.Errorf("cross-signing %q: %w", c.Certificate.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing cross-signed cert: %w", err)
	}
	return &Cert{Certificate: cert, Key: c.Key}, nil
}

// X509 returns the parsed certificates of chain, in the same order.
func X509(chain []*Cert) []*x509.Certificate {
	out := make([]*x509.Certificate, len(chain))
	for i, c := range chain {
		out[i] = c.Certificate
	}
	return out
}

// TLSCertificate builds a server certificate that sends the first n
// certificates of chain (leaf first); n <= 0 sends the whole chain.
func TLSCertificate(chain []*Cert, n int) tls.Certificate {
	if n <= 0 || n > len(chain) {
		n = len(chain)
	}
	tc := tls.Certificate{PrivateKey: chain[0].Key, Leaf: chain[0].Certificate}
	for _, c := range chain[:n] {
		tc.Certificate = append(tc.Certificate, c.Certificate.Raw)
	}
	return tc
}
