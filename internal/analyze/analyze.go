// Package analyze extracts the properties of each certificate of a chain as
// presented by a server. It makes no compliance decision: that is the job of
// package rules.
package analyze

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"time"
)

// Role of a certificate in the chain.
type Role string

const (
	RoleLeaf         Role = "final"
	RoleIntermediate Role = "intermediaire"
	RoleRoot         Role = "racine"
)

// PublicKey describes the subject public key of a certificate. This is what
// the Chrome P-256 rule looks at — never the signature algorithm.
type PublicKey struct {
	Algorithm string `json:"algorithm"`       // RSA, ECDSA, Ed25519 or the x509 name
	Curve     string `json:"curve,omitempty"` // P-256, P-384, P-521 for ECDSA
	Bits      int    `json:"bits,omitempty"`  // modulus size for RSA, field size for ECDSA
}

// Certificate holds the displayable properties of one certificate.
type Certificate struct {
	Index              int       `json:"index"` // position in the chain as sent, 0 = leaf
	Role               Role      `json:"role"`
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	PublicKey          PublicKey `json:"public_key"`
	SignatureAlgorithm string    `json:"signature_algorithm"` // how the issuer signed it; informative only
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	SHA256             string    `json:"sha256"` // fingerprint of the DER, lowercase hex
	IsCA               bool      `json:"is_ca"`
	SelfSigned         bool      `json:"self_signed"`

	Cert *x509.Certificate `json:"-"`
}

// Chain is the analysis of a presented chain.
type Chain struct {
	Certificates []Certificate `json:"certificates"`
	// OrderOK reports that each certificate is issued (name and signature)
	// by the next one in the list.
	OrderOK bool `json:"order_ok"`
	// EndsWithRoot reports that the last certificate is a self-signed CA.
	EndsWithRoot bool `json:"ends_with_root"`
}

// Analyze describes certs, given leaf first as sent by the server.
func Analyze(certs []*x509.Certificate) Chain {
	ch := Chain{Certificates: make([]Certificate, 0, len(certs)), OrderOK: len(certs) > 0}
	for i, c := range certs {
		sum := sha256.Sum256(c.Raw)
		ac := Certificate{
			Index:              i,
			Subject:            c.Subject.String(),
			Issuer:             c.Issuer.String(),
			PublicKey:          describeKey(c),
			SignatureAlgorithm: c.SignatureAlgorithm.String(),
			NotBefore:          c.NotBefore,
			NotAfter:           c.NotAfter,
			SHA256:             hex.EncodeToString(sum[:]),
			IsCA:               c.BasicConstraintsValid && c.IsCA,
			SelfSigned:         issuedBy(c, c),
			Cert:               c,
		}
		switch {
		case i == 0:
			ac.Role = RoleLeaf
		case ac.SelfSigned:
			ac.Role = RoleRoot
		default:
			ac.Role = RoleIntermediate
		}
		if i+1 < len(certs) && !issuedBy(c, certs[i+1]) {
			ch.OrderOK = false
		}
		ch.Certificates = append(ch.Certificates, ac)
	}
	if n := len(ch.Certificates); n > 1 {
		last := ch.Certificates[n-1]
		ch.EndsWithRoot = last.SelfSigned && last.IsCA
	}
	return ch
}

func describeKey(c *x509.Certificate) PublicKey {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return PublicKey{Algorithm: "RSA", Bits: k.N.BitLen()}
	case *ecdsa.PublicKey:
		p := k.Curve.Params()
		return PublicKey{Algorithm: "ECDSA", Curve: p.Name, Bits: p.BitSize}
	case ed25519.PublicKey:
		return PublicKey{Algorithm: "Ed25519", Bits: 256}
	default:
		return PublicKey{Algorithm: c.PublicKeyAlgorithm.String()}
	}
}

// issuedBy reports whether child's issuer name matches parent's subject and
// parent's key verifies child's signature. Signatures with algorithms that Go
// considers insecure (SHA-1, common on old roots) count as a match on names
// alone, since we only describe the chain here.
func issuedBy(child, parent *x509.Certificate) bool {
	if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
		return false
	}
	err := parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature)
	var insecure x509.InsecureAlgorithmError
	return err == nil || errors.As(err, &insecure)
}
