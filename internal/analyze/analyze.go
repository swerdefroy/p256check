// Package analyze extracts the properties of each certificate of a chain.
// Path building is done by package chain, compliance by package rules.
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

// Source tells where a certificate comes from.
type Source string

const (
	SourceServer      Source = "serveur"
	SourceAIA         Source = "aia"
	SourceChromeStore Source = "magasin_chrome"
)

// RootStatus is the outcome of path building (set by package chain).
type RootStatus string

const (
	RootChrome     RootStatus = "racine_chrome"     // path ends at a Chrome Root Store anchor
	RootUnknown    RootStatus = "racine_inconnue"   // path ends at a self-signed cert not in the store
	RootIncomplete RootStatus = "chaine_incomplete" // no issuer found, even through AIA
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
	Index              int       `json:"index"` // position in the list: server certs first (0 = leaf), then added ones
	Role               Role      `json:"role"`
	Subject            string    `json:"subject"`
	SubjectCN          string    `json:"subject_cn,omitempty"` // CommonName, for short displays
	Issuer             string    `json:"issuer"`
	PublicKey          PublicKey `json:"public_key"`
	SignatureAlgorithm string    `json:"signature_algorithm"` // how the issuer signed it; informative only
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	SHA256             string    `json:"sha256"` // fingerprint of the DER, lowercase hex
	IsCA               bool      `json:"is_ca"`
	SelfSigned         bool      `json:"self_signed"`
	Source             Source    `json:"source"`
	// InPath reports that the certificate is on the issuance path built by
	// package chain. Certificates sent by the server but not used by that
	// path are false.
	InPath bool `json:"in_path"`
	// ChromeRoot reports that subject and key match a Chrome Root Store
	// trust anchor (the root itself or a cross-signed copy of it).
	ChromeRoot bool `json:"chrome_root,omitempty"`
	// Constrained reports Chrome constraints on that anchor (e.g. a CA being
	// phased out); informative.
	Constrained bool `json:"constrained,omitempty"`

	Cert *x509.Certificate `json:"-"`
}

// Chain is the analysis of a presented chain.
type Chain struct {
	Certificates []Certificate `json:"certificates"`
	// OrderOK reports that each certificate is issued (name and signature)
	// by the next one in the list.
	OrderOK         bool       `json:"order_ok"`
	RootStatus      RootStatus `json:"root_status,omitempty"`
	AlternativePath bool       `json:"alternative_path,omitempty"` // cross-signed versions lead to anchors through different CA key types
	AIAErrors       []string   `json:"aia_errors,omitempty"`
	// Truncated reports that the server sent more certificates than analysed.
	Truncated bool `json:"truncated,omitempty"`
}

// Analyze describes certs, given leaf first as sent by the server. Every
// certificate gets SourceServer; path fields are left to package chain.
func Analyze(certs []*x509.Certificate) Chain {
	ch := Chain{Certificates: make([]Certificate, 0, len(certs)), OrderOK: len(certs) > 0}
	for i, c := range certs {
		sum := sha256.Sum256(c.Raw)
		ac := Certificate{
			Index:              i,
			Subject:            c.Subject.String(),
			SubjectCN:          c.Subject.CommonName,
			Issuer:             c.Issuer.String(),
			PublicKey:          describeKey(c),
			SignatureAlgorithm: c.SignatureAlgorithm.String(),
			NotBefore:          c.NotBefore,
			NotAfter:           c.NotAfter,
			SHA256:             hex.EncodeToString(sum[:]),
			IsCA:               c.BasicConstraintsValid && c.IsCA,
			SelfSigned:         IssuedBy(c, c),
			Source:             SourceServer,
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
		if i+1 < len(certs) && !IssuedBy(c, certs[i+1]) {
			ch.OrderOK = false
		}
		ch.Certificates = append(ch.Certificates, ac)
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

// IssuedBy reports whether child's issuer name matches parent's subject and
// parent's key verifies child's signature. Signatures with algorithms that Go
// considers insecure (SHA-1, common on old roots) count as a match on names
// alone, since we only describe the chain here.
func IssuedBy(child, parent *x509.Certificate) bool {
	if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
		return false
	}
	err := parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature)
	var insecure x509.InsecureAlgorithmError
	return err == nil || errors.As(err, &insecure)
}
