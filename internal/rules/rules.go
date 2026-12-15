// Package rules decides whether a certificate chain complies with Chrome's
// planned distrust of ECDSA P-256 CA keys. Only the subject public key of CA
// certificates is considered — never the signature algorithm, and never the
// leaf key.
package rules

import (
	"fmt"
	"slices"
	"strings"

	"p256check/internal/analyze"
)

// Status is the verdict for one site.
type Status string

const (
	StatusCompliant    Status = "conforme"
	StatusNonCompliant Status = "non_conforme"
	StatusToVerify     Status = "a_verifier"
	StatusError        Status = "erreur" // network or input failure, set by callers
)

// Code identifies a finding. Values are stable.
type Code string

const (
	CodeForbiddenKey        Code = "cle_ac_interdite"
	CodeForbiddenKeyOffPath Code = "cle_ac_interdite_hors_chemin"
	CodeUnexpectedKey       Code = "cle_inattendue"
	CodeRootNotVerified     Code = "racine_non_verifiee"
	CodeEmptyChain          Code = "chaine_vide"
	CodeOutsideCNSA         Code = "hors_cnsa"
)

// KeyResult is the classification of one CA key.
type KeyResult string

const (
	KeyAllowed    KeyResult = "conforme"
	KeyForbidden  KeyResult = "interdite"
	KeyUnexpected KeyResult = "inattendue"
)

// Finding explains a status or a warning.
type Finding struct {
	Code      Code   `json:"code"`
	CertIndex int    `json:"cert_index,omitempty"` // 0 (omitted) = whole chain; the leaf is never the subject
	Message   string `json:"message"`
}

// CAKey is the evaluation of one CA certificate (every certificate but the leaf).
type CAKey struct {
	CertIndex int       `json:"cert_index"`
	Result    KeyResult `json:"result"`
	InPath    bool      `json:"in_path"`
	CNSA      bool      `json:"cnsa"` // meets the CNSA 1.0 recommendation
}

// Verdict is the outcome for one chain.
type Verdict struct {
	Status           Status    `json:"status"`
	ForbiddenCACount int       `json:"forbidden_ca_count"` // CA keys on a forbidden curve, on or off path
	Reasons          []Finding `json:"reasons,omitempty"`
	Warnings         []Finding `json:"warnings,omitempty"` // informative, never change Status
	CAKeys           []CAKey   `json:"ca_keys"`
}

// Evaluate applies the rules to a chain analysed by package analyze.
func (c *Config) Evaluate(ch analyze.Chain) Verdict {
	v := Verdict{CAKeys: []CAKey{}}
	if len(ch.Certificates) == 0 {
		v.Status = StatusToVerify
		v.Reasons = append(v.Reasons, Finding{Code: CodeEmptyChain, Message: msgEmptyChain})
		return v
	}

	nonCompliant, toVerify := false, false
	deadline := c.Deadline.Format(displayDate)
	for _, cert := range ch.Certificates[1:] {
		res, cnsa := c.classify(cert.PublicKey)
		v.CAKeys = append(v.CAKeys, CAKey{CertIndex: cert.Index, Result: res, InPath: cert.InPath, CNSA: cnsa})
		key := describe(cert.PublicKey)

		switch {
		case res == KeyForbidden && cert.InPath:
			v.ForbiddenCACount++
			nonCompliant = true
			v.Reasons = append(v.Reasons, Finding{CodeForbiddenKey, cert.Index,
				fmt.Sprintf(msgForbiddenKey, cert.Index, cert.Subject, key, deadline)})
		case res == KeyForbidden:
			v.ForbiddenCACount++
			toVerify = true
			v.Reasons = append(v.Reasons, Finding{CodeForbiddenKeyOffPath, cert.Index,
				fmt.Sprintf(msgForbiddenKeyOffPath, cert.Index, cert.Subject, key)})
		case res == KeyUnexpected && cert.InPath:
			toVerify = true
			v.Reasons = append(v.Reasons, Finding{CodeUnexpectedKey, cert.Index,
				fmt.Sprintf(msgUnexpectedKey, cert.Index, cert.Subject, key)})
		case res == KeyAllowed && cert.InPath && !cnsa:
			v.Warnings = append(v.Warnings, Finding{CodeOutsideCNSA, cert.Index,
				fmt.Sprintf(msgOutsideCNSA, cert.Index, cert.Subject, key, c.cnsaSummary())})
		}
	}
	if !ch.EndsWithRoot {
		toVerify = true
		v.Reasons = append(v.Reasons, Finding{Code: CodeRootNotVerified, Message: msgRootNotVerified})
	}

	switch {
	case nonCompliant:
		v.Status = StatusNonCompliant
	case toVerify:
		v.Status = StatusToVerify
	default:
		v.Status = StatusCompliant
	}
	return v
}

// classify looks only at the key algorithm and curve/size.
func (c *Config) classify(pk analyze.PublicKey) (res KeyResult, cnsa bool) {
	switch pk.Algorithm {
	case "ECDSA":
		cnsa = slices.Contains(c.CNSA.ECDSACurves, pk.Curve)
		switch {
		case slices.Contains(c.CAKeys.ForbiddenECDSACurves, pk.Curve):
			return KeyForbidden, cnsa
		case slices.Contains(c.CAKeys.AllowedECDSACurves, pk.Curve):
			return KeyAllowed, cnsa
		}
	case "RSA":
		cnsa = pk.Bits >= c.CNSA.RSAMinBits
		if c.CAKeys.AllowedRSA {
			return KeyAllowed, cnsa
		}
	}
	return KeyUnexpected, false
}

// cnsaSummary renders the CNSA thresholds, e.g. "ECDSA P-384, RSA ≥ 3072 bits".
func (c *Config) cnsaSummary() string {
	var parts []string
	for _, cv := range c.CNSA.ECDSACurves {
		parts = append(parts, "ECDSA "+cv)
	}
	if c.CNSA.RSAMinBits > 0 {
		parts = append(parts, fmt.Sprintf("RSA ≥ %d bits", c.CNSA.RSAMinBits))
	}
	return strings.Join(parts, ", ")
}

func describe(pk analyze.PublicKey) string {
	switch {
	case pk.Curve != "":
		return pk.Algorithm + " " + pk.Curve
	case pk.Bits > 0:
		return fmt.Sprintf("%s %d bits", pk.Algorithm, pk.Bits)
	default:
		return pk.Algorithm
	}
}
