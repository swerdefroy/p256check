package rules

import (
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"p256check/internal/analyze"
	"p256check/internal/chain"
	"p256check/internal/roots"
	"p256check/internal/testcert"
)

type spec = testcert.Spec

// chainOf issues specs (root first), keeps the first n certificates as a
// server would send them (leaf first; n <= 0 keeps all) and resolves the
// path. When trusted, the root is in the Chrome store used for resolution.
func chainOf(t *testing.T, n int, trusted bool, specs ...spec) analyze.Chain {
	t.Helper()
	certs := testcert.X509(testcert.MustChain(t, specs...))
	store := roots.New(roots.Meta{Version: 1})
	if trusted {
		store = roots.New(roots.Meta{Version: 1}, certs[len(certs)-1])
	}
	if n > 0 {
		certs = certs[:n]
	}
	return chain.Resolve(context.Background(), certs, store, chain.Options{})
}

func defaultConfig(t *testing.T) *Config {
	t.Helper()
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func codes(fs []Finding) []Code {
	var out []Code
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

func TestEvaluate(t *testing.T) {
	cfg := defaultConfig(t)
	leafP256 := spec{CommonName: "leaf", Key: testcert.P256}

	tests := []struct {
		name          string
		chain         func(t *testing.T) analyze.Chain
		status        Status
		forbidden     int
		reasons       []Code
		warnings      []Code
		wantNoReasons bool
	}{
		{
			name: "P-384 root + P-256 intermediate",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 0, true, spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P256}, leafP256)
			},
			status: StatusNonCompliant, forbidden: 1, reasons: []Code{CodeForbiddenKey},
		},
		{
			// Essential regression case (CLAUDE.md): the signature algorithm
			// of the P-256 intermediate is sha384ECDSA; only its key matters.
			name: "P-256 intermediate signed sha384ECDSA by P-384 root",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 0, true,
					spec{CommonName: "R", Key: testcert.P384},
					spec{CommonName: "WE1-like", Key: testcert.P256, SignatureAlgorithm: x509.ECDSAWithSHA384},
					leafP256)
			},
			status: StatusNonCompliant, forbidden: 1, reasons: []Code{CodeForbiddenKey},
		},
		{
			name: "RSA root + P-384 intermediate",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 0, true, spec{CommonName: "R", Key: testcert.RSA4096}, spec{CommonName: "I", Key: testcert.P384}, leafP256)
			},
			status: StatusCompliant, wantNoReasons: true,
		},
		{
			name: "P-256 root",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 0, true, spec{CommonName: "R", Key: testcert.P256}, spec{CommonName: "I", Key: testcert.P384}, leafP256)
			},
			status: StatusNonCompliant, forbidden: 1, reasons: []Code{CodeForbiddenKey},
		},
		{
			name: "incomplete chain (root not sent, not in store)",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 2, false, spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P384}, leafP256)
			},
			status: StatusToVerify, reasons: []Code{CodeIncomplete},
		},
		{
			name: "root not sent but in Chrome store",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 2, true, spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P384}, leafP256)
			},
			status: StatusCompliant, wantNoReasons: true,
		},
		{
			name: "P-256 root not sent, found in Chrome store",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 2, true, spec{CommonName: "R", Key: testcert.P256}, spec{CommonName: "I", Key: testcert.P384}, leafP256)
			},
			status: StatusNonCompliant, forbidden: 1, reasons: []Code{CodeForbiddenKey},
		},
		{
			name: "unknown self-signed root (proxy?)",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 0, false, spec{CommonName: "Proxy", Key: testcert.RSA2048}, spec{CommonName: "I", Key: testcert.P384}, leafP256)
			},
			status: StatusToVerify, reasons: []Code{CodeRootUnknown},
			warnings: []Code{CodeOutsideCNSA, CodePossibleProxy},
		},
		{
			name: "incomplete chain with P-256 intermediate is still non-compliant",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 2, false, spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P256}, leafP256)
			},
			status: StatusNonCompliant, forbidden: 1, reasons: []Code{CodeForbiddenKey, CodeIncomplete},
		},
		{
			name: "leaf P-256 under compliant CAs",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 0, true, spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P384}, leafP256)
			},
			status: StatusCompliant, wantNoReasons: true,
		},
		{
			name: "leaf only",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 1, false, spec{CommonName: "R", Key: testcert.P256}, leafP256)
			},
			status: StatusToVerify, reasons: []Code{CodeIncomplete},
		},
		{
			name: "Ed25519 intermediate",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 0, true, spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.Ed25519}, leafP256)
			},
			status: StatusToVerify, reasons: []Code{CodeUnexpectedKey},
		},
		{
			name: "CNSA warnings do not change status",
			chain: func(t *testing.T) analyze.Chain {
				return chainOf(t, 0, true, spec{CommonName: "R", Key: testcert.RSA2048}, spec{CommonName: "I", Key: testcert.P521}, leafP256)
			},
			status: StatusCompliant, warnings: []Code{CodeOutsideCNSA, CodeOutsideCNSA},
		},
		{
			name:   "empty chain",
			chain:  func(t *testing.T) analyze.Chain { return analyze.Analyze(nil) },
			status: StatusToVerify, reasons: []Code{CodeEmptyChain},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := cfg.Evaluate(tt.chain(t))
			if v.Status != tt.status {
				t.Errorf("status = %s, want %s (reasons %+v)", v.Status, tt.status, v.Reasons)
			}
			if v.ForbiddenCACount != tt.forbidden {
				t.Errorf("forbidden = %d, want %d", v.ForbiddenCACount, tt.forbidden)
			}
			if tt.reasons != nil || tt.wantNoReasons {
				if got := codes(v.Reasons); strings.Join(toStrings(got), ",") != strings.Join(toStrings(tt.reasons), ",") {
					t.Errorf("reasons = %v, want %v", got, tt.reasons)
				}
			}
			if got := codes(v.Warnings); strings.Join(toStrings(got), ",") != strings.Join(toStrings(tt.warnings), ",") {
				t.Errorf("warnings = %v, want %v", got, tt.warnings)
			}
			for _, f := range append(v.Reasons, v.Warnings...) {
				if f.Message == "" || strings.Contains(f.Message, "%!") {
					t.Errorf("bad message for %s: %q", f.Code, f.Message)
				}
			}
		})
	}
}

func toStrings(cs []Code) []string {
	var out []string
	for _, c := range cs {
		out = append(out, string(c))
	}
	return out
}

// The verdict must not depend on SignatureAlgorithm: same keys, different
// signature algorithms, same result.
func TestSignatureAlgorithmIgnored(t *testing.T) {
	cfg := defaultConfig(t)
	for _, sig := range []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512} {
		ch := chainOf(t, 0, true,
			spec{CommonName: "R", Key: testcert.P384},
			spec{CommonName: "I", Key: testcert.P256, SignatureAlgorithm: sig},
			spec{CommonName: "leaf", Key: testcert.P384, SignatureAlgorithm: sig})
		if v := cfg.Evaluate(ch); v.Status != StatusNonCompliant {
			t.Errorf("sig %v: status = %s", sig, v.Status)
		}
		// Tampering with the reported signature algorithm changes nothing.
		ch.Certificates[1].SignatureAlgorithm = "RSA-PSS-SHA512"
		if v := cfg.Evaluate(ch); v.Status != StatusNonCompliant {
			t.Errorf("tampered sig: status = %s", v.Status)
		}
	}
}

func TestForbiddenKeyOffPath(t *testing.T) {
	cfg := defaultConfig(t)
	good := testcert.X509(testcert.MustChain(t,
		spec{CommonName: "R", Key: testcert.P384},
		spec{CommonName: "I", Key: testcert.P384},
		spec{CommonName: "leaf", Key: testcert.P256}))
	stray := testcert.X509(testcert.MustChain(t, spec{CommonName: "Autre AC", Key: testcert.P256}))

	v := cfg.Evaluate(chain.Resolve(context.Background(), []*x509.Certificate{good[0], good[1], stray[0], good[2]},
		roots.New(roots.Meta{}, good[2]), chain.Options{}))
	if v.Status != StatusToVerify || v.ForbiddenCACount != 1 {
		t.Fatalf("verdict = %+v", v)
	}
	if got := codes(v.Reasons); len(got) != 1 || got[0] != CodeForbiddenKeyOffPath || v.Reasons[0].CertIndex != 2 {
		t.Errorf("reasons = %+v", v.Reasons)
	}
	if len(v.CAKeys) != 3 || v.CAKeys[1].InPath || v.CAKeys[1].Result != KeyForbidden {
		t.Errorf("ca_keys = %+v", v.CAKeys)
	}
}

func TestConfigOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	custom := `{
		"version": 1,
		"source": "test",
		"deadline": "2030-01-01",
		"ca_keys": {"forbidden_ecdsa_curves": ["P-256", "P-384"], "allowed_ecdsa_curves": ["P-521"], "allowed_rsa": true},
		"cnsa": {"ecdsa_curves": ["P-521"], "rsa_min_bits": 2048}
	}`
	if err := os.WriteFile(path, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	ch := chainOf(t, 0, true, spec{CommonName: "R", Key: testcert.RSA2048}, spec{CommonName: "I", Key: testcert.P384}, spec{CommonName: "leaf", Key: testcert.P256})
	v := cfg.Evaluate(ch)
	if v.Status != StatusNonCompliant {
		t.Errorf("P-384 forbidden by config: status = %s", v.Status)
	}
	if !strings.Contains(v.Reasons[0].Message, "01/01/2030") {
		t.Errorf("deadline not taken from config: %q", v.Reasons[0].Message)
	}
	if len(v.Warnings) != 0 {
		t.Errorf("RSA 2048 meets custom CNSA threshold, got warnings %+v", v.Warnings)
	}
}

func TestConfigValidation(t *testing.T) {
	bad := map[string]string{
		"not json":         `{`,
		"unknown field":    `{"version":1,"deadline":"2027-03-15","ca_keys":{"forbidden_ecdsa_curves":["P-256"]},"oops":1}`,
		"bad version":      `{"version":2,"deadline":"2027-03-15","ca_keys":{"forbidden_ecdsa_curves":["P-256"]}}`,
		"bad date":         `{"version":1,"deadline":"15/03/2027","ca_keys":{"forbidden_ecdsa_curves":["P-256"]}}`,
		"missing deadline": `{"version":1,"ca_keys":{"forbidden_ecdsa_curves":["P-256"]}}`,
		"no forbidden":     `{"version":1,"deadline":"2027-03-15","ca_keys":{"forbidden_ecdsa_curves":[]}}`,
		"contradiction":    `{"version":1,"deadline":"2027-03-15","ca_keys":{"forbidden_ecdsa_curves":["P-256"],"allowed_ecdsa_curves":["P-256"]}}`,
	}
	for name, js := range bad {
		if _, err := parse([]byte(js)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("Load of a missing file: no error")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := defaultConfig(t)
	if got := cfg.Deadline.Format(dateLayout); got != "2027-03-15" {
		t.Errorf("deadline = %s", got)
	}
	now := time.Date(2026, 12, 15, 23, 59, 0, 0, time.UTC)
	if d := cfg.DaysLeft(now); d != 90 {
		t.Errorf("DaysLeft(2026-12-15) = %d, want 90", d)
	}
	if d := cfg.DaysLeft(time.Date(2027, 3, 16, 1, 0, 0, 0, time.UTC)); d != -1 {
		t.Errorf("DaysLeft after deadline = %d, want -1", d)
	}
}

func TestRootFindings(t *testing.T) {
	cfg := defaultConfig(t)
	base := chainOf(t, 0, true,
		spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P384}, spec{CommonName: "leaf", Key: testcert.P256})

	t.Run("alternative path", func(t *testing.T) {
		ch := base
		ch.AlternativePath = true
		v := cfg.Evaluate(ch)
		if v.Status != StatusToVerify || !slices.Contains(codes(v.Reasons), CodeAlternativePath) {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("constrained root is a warning only", func(t *testing.T) {
		ch := base
		ch.Certificates = slices.Clone(base.Certificates)
		ch.Certificates[2].Constrained = true
		v := cfg.Evaluate(ch)
		if v.Status != StatusCompliant || !slices.Contains(codes(v.Warnings), CodeConstrainedRoot) {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("AIA errors are reported on incomplete chains", func(t *testing.T) {
		ch := chainOf(t, 2, false,
			spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P384}, spec{CommonName: "leaf", Key: testcert.P256})
		ch.AIAErrors = []string{"AIA exemple.fr: délai dépassé"}
		v := cfg.Evaluate(ch)
		if v.Status != StatusToVerify || !slices.Contains(codes(v.Warnings), CodeAIAUnavailable) {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("ca_keys carry the source", func(t *testing.T) {
		ch := chainOf(t, 2, true,
			spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P384}, spec{CommonName: "leaf", Key: testcert.P256})
		v := cfg.Evaluate(ch)
		if len(v.CAKeys) != 2 || v.CAKeys[1].Source != analyze.SourceChromeStore {
			t.Errorf("ca_keys = %+v", v.CAKeys)
		}
	})
}

func TestTruncatedWarning(t *testing.T) {
	cfg := defaultConfig(t)
	ch := chainOf(t, 0, true, spec{CommonName: "R", Key: testcert.P384}, spec{CommonName: "I", Key: testcert.P384}, spec{CommonName: "leaf", Key: testcert.P256})
	ch.Truncated = true
	v := cfg.Evaluate(ch)
	if v.Status != StatusCompliant || !slices.Contains(codes(v.Warnings), CodeTruncated) {
		t.Errorf("verdict = %+v", v)
	}
}
