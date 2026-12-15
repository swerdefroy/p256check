package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"p256check/internal/report"
	"p256check/internal/rules"
	"p256check/internal/testcert"
)

// startServer serves a P-384 root / interKey intermediate / P-256 leaf chain
// on 127.0.0.1 and returns its host:port. The root is sent too, so that the
// verdict does not depend on the (future) Chrome root store.
func startServer(t *testing.T, interKey testcert.KeyType) (string, *testcert.Cert) {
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
	return ln.Addr().String(), chain[2]
}

// writeRoots writes a Chrome-store directory (as scripts/update_roots does)
// trusting the given roots, for --roots.
func writeRoots(t *testing.T, rs ...*testcert.Cert) string {
	t.Helper()
	dir := t.TempDir()
	tp := "version_major: 3\n"
	var certs []byte
	for _, r := range rs {
		sum := sha256.Sum256(r.Certificate.Raw)
		tp += "trust_anchors {\n  sha256_hex: \"" + hex.EncodeToString(sum[:]) + "\"\n}\n"
		certs = append(certs, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.Certificate.Raw})...)
	}
	meta := `{"version": 3, "fetched_at": "` + time.Now().Format("2006-01-02") + `", "source": "test"}`
	for name, data := range map[string][]byte{
		"root_store.textproto": []byte(tp), "root_store.certs": certs, "meta.json": []byte(meta),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runArgs(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCheckJSON(t *testing.T) {
	addr, _ := startServer(t, testcert.P256)
	stdin := "# liste\n" + addr + "\nhttp://refuse.fr\n" + addr + "\n"
	code, out, errOut := runArgs(t, stdin, "check", "--allow-private", "--no-aia", "--file", "-")
	if code != exitNonCompliant { // non-compliance wins over the input error
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitNonCompliant, errOut)
	}
	var rep report.Report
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
	// P-256 intermediate, plus the test root unknown to the embedded store.
	if len(ok.Reasons) != 2 || ok.Reasons[0].Code != rules.CodeForbiddenKey || ok.Reasons[0].CertIndex != 1 ||
		ok.Reasons[1].Code != rules.CodeRootUnknown {
		t.Errorf("reasons = %+v", ok.Reasons)
	}
	inter := ok.Chain.Certificates[1]
	if inter.PublicKey.Curve != "P-256" || inter.SignatureAlgorithm != "ECDSA-SHA384" {
		t.Errorf("intermediate = %+v", inter)
	}
	if bad.Line != 3 || bad.Status != rules.StatusError || bad.Error == nil || bad.Error.Kind != report.KindInput {
		t.Errorf("site 1 = %+v", bad)
	}
	// Keys and signatures are separate JSON fields.
	if !strings.Contains(out, `"public_key"`) || !strings.Contains(out, `"signature_algorithm"`) {
		t.Errorf("JSON lacks public_key/signature_algorithm fields")
	}
}

func TestCheckCompliant(t *testing.T) {
	addr, root := startServer(t, testcert.P384)
	code, out, errOut := runArgs(t, "", "check", "--allow-private", "--no-aia", "--roots", writeRoots(t, root), addr)
	if code != exitOK {
		t.Fatalf("exit code = %d, want 0; stderr: %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, `"status": "conforme"`) || !strings.Contains(out, `"root_status": "racine_chrome"`) {
		t.Errorf("output:\n%s", out)
	}
}

func TestCheckUnknownRoot(t *testing.T) {
	// The test root is not in the embedded Chrome store: a_verifier, with
	// the proxy warning.
	addr, _ := startServer(t, testcert.P384)
	code, out, _ := runArgs(t, "", "check", "--allow-private", "--no-aia", addr)
	if code != exitIncomplete || !strings.Contains(out, `"racine_inconnue"`) || !strings.Contains(out, `"proxy_possible"`) {
		t.Fatalf("exit code = %d, output:\n%s", code, out)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Roots.Version < 1 || rep.Roots.FetchedAt == "" {
		t.Errorf("chrome_root_store = %+v", rep.Roots)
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
	addr, _ := startServer(t, testcert.P384)
	if code, _, errOut := runArgs(t, "", "check", "--allow-private", "--rules", path, addr); code != exitNonCompliant {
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
	code, out, _ := runArgs(t, "", "check", "--allow-private", addr)
	if code != exitIncomplete || !strings.Contains(out, `"kind": "connexion"`) {
		t.Fatalf("exit code = %d, output:\n%s", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"inconnue"},
		{"check"},
		{"check", "--format", "xml", "exemple.fr"},
		{"check", "--concurrency", "0", "exemple.fr"},
		{"check", "--file", "fichier-inexistant.txt"},
		{"check", "--max", "1", "a.fr", "b.fr"},
		{"check", "--nope"},
		{"check", "--rules", "regles-inexistantes.json", "exemple.fr"},
		{"check", "--roots", "dossier-inexistant", "exemple.fr"},
		{"serve", "--addr", "0.0.0.0:0"},
		{"serve", "--addr", "192.168.1.10:8080"},
		{"serve", "inattendu"},
	}
	for _, args := range cases {
		code, _, _ := runArgs(t, "", args...)
		if code != exitUsage {
			t.Errorf("run(%q) = %d, want %d", args, code, exitUsage)
		}
	}
}

func TestCheckFormats(t *testing.T) {
	addr, root := startServer(t, testcert.P256)
	dir := writeRoots(t, root)
	code, out, errOut := runArgs(t, "", "check", "--allow-private", "--no-aia", "--roots", dir, "--format", "csv", addr)
	if code != exitNonCompliant || !strings.HasPrefix(out, "\ufeffligne;saisie;") || !strings.Contains(out, ";non conforme;1;racine Chrome;") {
		t.Errorf("csv: code %d, stderr %s\n%s", code, errOut, out)
	}
	code, out, _ = runArgs(t, "", "check", "--allow-private", "--no-aia", "--roots", dir, "--format", "table", addr)
	if code != exitNonCompliant || !strings.Contains(out, "✖ non conforme") || !strings.Contains(out, "Inter : ECDSA P-256 [interdite]") {
		t.Errorf("table: code %d\n%s", code, out)
	}
}

func TestPrivateTargetRefused(t *testing.T) {
	addr, _ := startServer(t, testcert.P384)
	code, out, _ := runArgs(t, "", "check", "--no-aia", addr)
	if code != exitIncomplete || !strings.Contains(out, `"kind": "cible_refusee"`) {
		t.Fatalf("exit code = %d, output:\n%s", code, out)
	}
}

func TestVersion(t *testing.T) {
	code, out, errOut := runArgs(t, "", "version")
	if code != exitOK || !strings.HasPrefix(out, "p256check ") ||
		!strings.Contains(out, "Racines Chrome intégrées : version ") || !strings.Contains(out, "échéance 2027-03-15") {
		t.Errorf("code %d, stderr %s\n%s", code, errOut, out)
	}
}
