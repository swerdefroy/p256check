package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"p256check/internal/rules"
	"p256check/internal/testcert"
)

// startServer serves a P-384 root / interKey intermediate / P-256 leaf chain
// on 127.0.0.1 and returns its host:port. The root is sent too, so that the
// verdict does not depend on the (future) Chrome root store.
func startServer(t *testing.T, interKey testcert.KeyType) string {
	t.Helper()
	chain := testcert.MustChain(t,
		testcert.Spec{CommonName: "Root P384", Key: testcert.P384},
		testcert.Spec{CommonName: "Inter", Key: interKey, SignatureAlgorithm: x509.ECDSAWithSHA384},
		testcert.Spec{CommonName: "leaf", Key: testcert.P256},
	)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{testcert.TLSCertificate(chain, 0)},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	return ln.Addr().String()
}

func runArgs(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCheckJSON(t *testing.T) {
	addr := startServer(t, testcert.P256)
	stdin := "# liste\n" + addr + "\nhttp://refuse.fr\n" + addr + "\n"
	code, out, errOut := runArgs(t, stdin, "check", "--file", "-")
	if code != exitNonCompliant { // non-compliance wins over the input error
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitNonCompliant, errOut)
	}
	var rep report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if rep.Rules.Deadline.Format("2006-01-02") != "2027-03-15" || rep.Rules.Source == "" {
		t.Errorf("rules = %+v", rep.Rules)
	}
	if rep.Summary[rules.StatusNonCompliant] != 1 || rep.Summary[rules.StatusError] != 1 {
		t.Errorf("summary = %v", rep.Summary)
	}
	if rep.Duplicates != 1 || len(rep.Sites) != 2 {
		t.Fatalf("duplicates=%d sites=%d", rep.Duplicates, len(rep.Sites))
	}
	ok, bad := rep.Sites[0], rep.Sites[1]
	if ok.Line != 2 || ok.Status != rules.StatusNonCompliant || ok.ForbiddenCACount != 1 || ok.Chain == nil || ok.TLSVersion == "" {
		t.Fatalf("site 0 = %+v", ok)
	}
	if n := len(ok.Chain.Certificates); n != 3 {
		t.Fatalf("chain has %d certificates, want 3", n)
	}
	if len(ok.Reasons) != 1 || ok.Reasons[0].Code != rules.CodeForbiddenKey || ok.Reasons[0].CertIndex != 1 {
		t.Errorf("reasons = %+v", ok.Reasons)
	}
	inter := ok.Chain.Certificates[1]
	if inter.PublicKey.Curve != "P-256" || inter.SignatureAlgorithm != "ECDSA-SHA384" {
		t.Errorf("intermediate = %+v", inter)
	}
	if bad.Line != 3 || bad.Status != rules.StatusError || bad.Error == nil || bad.Error.Kind != kindInput {
		t.Errorf("site 1 = %+v", bad)
	}
	// Keys and signatures are separate JSON fields.
	if !strings.Contains(out, `"public_key"`) || !strings.Contains(out, `"signature_algorithm"`) {
		t.Errorf("JSON lacks public_key/signature_algorithm fields")
	}
}

func TestCheckCompliant(t *testing.T) {
	addr := startServer(t, testcert.P384)
	code, out, errOut := runArgs(t, "", "check", addr)
	if code != exitOK {
		t.Fatalf("exit code = %d, want 0; stderr: %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, `"status": "conforme"`) {
		t.Errorf("output:\n%s", out)
	}
}

func TestCheckCustomRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	js := `{"version":1,"source":"test","deadline":"2030-01-01",
		"ca_keys":{"forbidden_ecdsa_curves":["P-384"],"allowed_ecdsa_curves":["P-256"],"allowed_rsa":true},
		"cnsa":{"ecdsa_curves":["P-384"],"rsa_min_bits":3072}}`
	if err := os.WriteFile(path, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := startServer(t, testcert.P384)
	if code, _, errOut := runArgs(t, "", "check", "--rules", path, addr); code != exitNonCompliant {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitNonCompliant, errOut)
	}
}

func TestCheckFetchError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	code, out, _ := runArgs(t, "", "check", addr)
	if code != exitIncomplete || !strings.Contains(out, `"kind": "connexion"`) {
		t.Fatalf("exit code = %d, output:\n%s", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"inconnue"},
		{"check"},
		{"check", "--format", "csv", "exemple.fr"},
		{"check", "--concurrency", "0", "exemple.fr"},
		{"check", "--file", "fichier-inexistant.txt"},
		{"check", "--max", "1", "a.fr", "b.fr"},
		{"check", "--nope"},
		{"check", "--rules", "regles-inexistantes.json", "exemple.fr"},
		{"serve"},
	}
	for _, args := range cases {
		code, _, _ := runArgs(t, "", args...)
		if code != exitUsage {
			t.Errorf("run(%q) = %d, want %d", args, code, exitUsage)
		}
	}
}
