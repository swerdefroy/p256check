package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"p256check/internal/testcert"
)

// startServer serves a P-384 root / P-256 intermediate / P-256 leaf chain on
// 127.0.0.1 and returns its host:port.
func startServer(t *testing.T) string {
	t.Helper()
	chain := testcert.MustChain(t,
		testcert.Spec{CommonName: "Root P384", Key: testcert.P384},
		testcert.Spec{CommonName: "Inter P256", Key: testcert.P256, SignatureAlgorithm: x509.ECDSAWithSHA384},
		testcert.Spec{CommonName: "leaf", Key: testcert.P256},
	)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{testcert.TLSCertificate(chain, 2)},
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
	addr := startServer(t)
	stdin := "# liste\n" + addr + "\nhttp://refuse.fr\n" + addr + "\n"
	code, out, errOut := runArgs(t, stdin, "check", "--file", "-")
	if code != exitIncomplete { // the http:// line is an input error
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitIncomplete, errOut)
	}
	var rep report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if rep.Duplicates != 1 || len(rep.Sites) != 2 {
		t.Fatalf("duplicates=%d sites=%d", rep.Duplicates, len(rep.Sites))
	}
	ok, bad := rep.Sites[0], rep.Sites[1]
	if ok.Line != 2 || ok.Status != statusRead || ok.Chain == nil || ok.TLSVersion == "" {
		t.Fatalf("site 0 = %+v", ok)
	}
	if n := len(ok.Chain.Certificates); n != 2 {
		t.Fatalf("chain has %d certificates, want 2", n)
	}
	inter := ok.Chain.Certificates[1]
	if inter.PublicKey.Curve != "P-256" || inter.SignatureAlgorithm != "ECDSA-SHA384" {
		t.Errorf("intermediate = %+v", inter)
	}
	if bad.Line != 3 || bad.Status != statusError || bad.Error == nil || bad.Error.Kind != kindInput {
		t.Errorf("site 1 = %+v", bad)
	}
	// Keys and signatures are separate JSON fields.
	if !strings.Contains(out, `"public_key"`) || !strings.Contains(out, `"signature_algorithm"`) {
		t.Errorf("JSON lacks public_key/signature_algorithm fields")
	}
}

func TestCheckAllReadable(t *testing.T) {
	addr := startServer(t)
	code, _, errOut := runArgs(t, "", "check", addr)
	if code != exitOK {
		t.Fatalf("exit code = %d, want 0; stderr: %s", code, errOut)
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
		{"serve"},
	}
	for _, args := range cases {
		code, _, _ := runArgs(t, "", args...)
		if code != exitUsage {
			t.Errorf("run(%q) = %d, want %d", args, code, exitUsage)
		}
	}
}
