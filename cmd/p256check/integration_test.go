//go:build integration

// Network integration tests against public sites. They are never run by
// default: go test -tags integration ./cmd/p256check
//
// Their expectations reflect the public chains observed in December 2026 and
// may need updating when those sites change certificate authority.
package main

import (
	"encoding/json"
	"slices"
	"testing"

	"p256check/internal/report"
	"p256check/internal/rules"
)

func TestIntegrationPublicSites(t *testing.T) {
	cases := []struct {
		input   string
		status  rules.Status
		reason  rules.Code // expected among reasons, if set
		warning rules.Code // expected among warnings, if set
		kind    string     // expected error kind, if set
	}{
		// Google Trust Services WE1: P-256 intermediate signed by P-384 GTS Root R4.
		{input: "https://www.cloudflare.com/", status: rules.StatusNonCompliant, reason: rules.CodeForbiddenKey},
		// Sectigo E36: P-256 intermediate.
		{input: "github.com", status: rules.StatusNonCompliant, reason: rules.CodeForbiddenKey},
		{input: "letsencrypt.org", status: rules.StatusCompliant},
		// Server omits the intermediate: completed through AIA.
		{input: "incomplete-chain.badssl.com", status: rules.StatusCompliant},
		{input: "self-signed.badssl.com", status: rules.StatusToVerify, reason: rules.CodeRootUnknown, warning: rules.CodePossibleProxy},
		{input: "p256check.invalid", status: rules.StatusError, kind: "dns"},
		// A public name resolving to loopback must be refused without --allow-private.
		{input: "localhost", status: rules.StatusError, kind: "cible_refusee"},
	}
	stdin := ""
	for _, c := range cases {
		stdin += c.input + "\n"
	}
	code, out, errOut := runArgs(t, stdin, "check", "--file", "-")
	if code != exitNonCompliant {
		t.Errorf("exit code = %d, want %d; stderr: %s", code, exitNonCompliant, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if len(rep.Sites) != len(cases) {
		t.Fatalf("got %d sites, want %d", len(rep.Sites), len(cases))
	}
	codes := func(fs []rules.Finding) []rules.Code {
		var out []rules.Code
		for _, f := range fs {
			out = append(out, f.Code)
		}
		return out
	}
	for i, c := range cases {
		s := rep.Sites[i]
		t.Run(c.input, func(t *testing.T) {
			if s.Status != c.status {
				t.Fatalf("status = %s, want %s (reasons %v, error %+v)", s.Status, c.status, codes(s.Reasons), s.Error)
			}
			if c.reason != "" && !slices.Contains(codes(s.Reasons), c.reason) {
				t.Errorf("reasons = %v, want %s", codes(s.Reasons), c.reason)
			}
			if c.warning != "" && !slices.Contains(codes(s.Warnings), c.warning) {
				t.Errorf("warnings = %v, want %s", codes(s.Warnings), c.warning)
			}
			if c.kind != "" && (s.Error == nil || s.Error.Kind != c.kind) {
				t.Errorf("error = %+v, want kind %s", s.Error, c.kind)
			}
			if c.status != rules.StatusError && (s.Chain == nil || s.Chain.RootStatus == "") {
				t.Errorf("no chain")
			}
		})
	}
}
