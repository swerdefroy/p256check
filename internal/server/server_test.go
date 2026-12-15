package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"p256check/internal/report"
	"p256check/internal/roots"
	"p256check/internal/rules"
	"p256check/internal/runner"
	"p256check/internal/testcert"
)

var webFS = fstest.MapFS{
	"index.html":    {Data: []byte("<!DOCTYPE html><title>t</title>")},
	"app.js":        {Data: []byte("'use strict';")},
	"style.css":     {Data: []byte("body{}")},
	"strings.fr.js": {Data: []byte("window.S={};")},
}

// tlsTarget serves a P-384 root / P-256 intermediate chain and returns its
// address and root.
func tlsTarget(t *testing.T) (string, *testcert.Cert) {
	t.Helper()
	ch := testcert.MustChain(t,
		testcert.Spec{CommonName: "Racine", Key: testcert.P384},
		testcert.Spec{CommonName: "Inter", Key: testcert.P256},
		testcert.Spec{CommonName: "leaf", Key: testcert.P256})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{testcert.TLSCertificate(ch, 2)}})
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
			go func() { defer c.Close(); _ = c.(*tls.Conn).Handshake() }()
		}
	}()
	return ln.Addr().String(), ch[2]
}

func newTestServer(t *testing.T, trusted ...*testcert.Cert) (*httptest.Server, *Server) {
	t.Helper()
	cfg, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	var certs []*testcert.Cert
	certs = append(certs, trusted...)
	store := roots.New(roots.Meta{Version: 9, FetchedAt: "2026-12-01"}, testcert.X509(certs)...)
	env := &runner.Env{Rules: cfg, Roots: store, Concurrency: 2}
	ts := httptest.NewUnstartedServer(nil)
	_, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	srv := New(Config{Env: env, MaxTargets: 3, Web: webFS}, port)
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(ts.Close)
	return ts, srv
}

func post(t *testing.T, ts *httptest.Server, path, ctype, body string, hdr map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestStaticAndHeaders(t *testing.T) {
	ts, _ := newTestServer(t)
	for path, ct := range map[string]string{
		"/":              "text/html; charset=utf-8",
		"/app.js":        "text/javascript; charset=utf-8",
		"/style.css":     "text/css; charset=utf-8",
		"/strings.fr.js": "text/javascript; charset=utf-8",
	} {
		resp, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != ct {
			t.Errorf("%s: %d %q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		h := resp.Header
		if !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: security headers missing: %v", path, h)
		}
		if h.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: CORS header sent", path)
		}
	}
	resp, _ := ts.Client().Get(ts.URL + "/../server.go")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestHostCheck(t *testing.T) {
	ts, _ := newTestServer(t)
	for _, host := range []string{"evil.example", "evil.example:80", "127.0.0.1:1", "localhost"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
		req.Host = host
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: status %d, want 421", host, resp.StatusCode)
		}
	}
	_, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/info", nil)
	req.Host = "LOCALHOST:" + port
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("localhost: status %d", resp.StatusCode)
	}
}

func TestCrossSiteRejected(t *testing.T) {
	ts, _ := newTestServer(t)
	body := `{"targets":"exemple.fr"}`
	cases := []struct {
		name  string
		ctype string
		hdr   map[string]string
	}{
		{"form post", "application/x-www-form-urlencoded", nil},
		{"text/plain", "text/plain", nil},
		{"no content type", "", nil},
		{"foreign origin", "application/json", map[string]string{"Origin": "http://evil.example"}},
		{"cross-site fetch", "application/json", map[string]string{"Sec-Fetch-Site": "cross-site"}},
	}
	for _, c := range cases {
		if resp := post(t, ts, "/api/check", c.ctype, body, c.hdr); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", c.name, resp.StatusCode)
		}
	}
	// Same origin is accepted (fails later on validation, not on origin).
	resp := post(t, ts, "/api/check", "application/json", `{"targets":""}`,
		map[string]string{"Origin": ts.URL, "Sec-Fetch-Site": "same-origin"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("same origin: status %d, want 400 (no target)", resp.StatusCode)
	}
}

func TestCheckValidation(t *testing.T) {
	ts, srv := newTestServer(t)
	cases := map[string]string{
		"bad JSON":     `{"targets":`,
		"trailing":     `{"targets":"a.fr"} {}`,
		"no target":    `{"targets":"# rien\n"}`,
		"too many":     `{"targets":"a.fr\nb.fr\nc.fr\nd.fr"}`,
		"unknown type": `["a.fr"]`,
		"too large":    `{"targets":"` + strings.Repeat("a", maxCheckBody) + `"}`,
	}
	for name, body := range cases {
		resp := post(t, ts, "/api/check", "application/json", body, nil)
		var e map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&e)
		if resp.StatusCode != http.StatusBadRequest || e["error"] == "" {
			t.Errorf("%s: status %d, error %q", name, resp.StatusCode, e["error"])
		}
	}
	// All batch slots taken: 429.
	for range cap(srv.sem) {
		srv.sem <- struct{}{}
	}
	resp := post(t, ts, "/api/check", "application/json", `{"targets":"a.fr"}`, nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("busy: status %d, want 429", resp.StatusCode)
	}
	for range cap(srv.sem) {
		<-srv.sem
	}
}

func TestCheckStream(t *testing.T) {
	addr, root := tlsTarget(t)
	ts, _ := newTestServer(t, root)
	resp := post(t, ts, "/api/check", "application/json",
		`{"targets":"`+addr+`\nhttp://refuse.fr\n`+addr+`"}`, nil)
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("status %d, type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var types []string
	var sites []report.Site
	var hdr *report.Report
	var summary map[rules.Status]int
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var l struct {
			Type    string               `json:"type"`
			Report  *report.Report       `json:"report"`
			Total   int                  `json:"total"`
			Site    *report.Site         `json:"site"`
			Summary map[rules.Status]int `json:"summary"`
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("bad line %q: %v", sc.Text(), err)
		}
		types = append(types, l.Type)
		switch l.Type {
		case "header":
			hdr = l.Report
			if l.Total != 2 {
				t.Errorf("total = %d, want 2", l.Total)
			}
		case "site":
			sites = append(sites, *l.Site)
		case "done":
			summary = l.Summary
		}
	}
	if strings.Join(types, ",") != "header,site,site,done" {
		t.Fatalf("lines = %v", types)
	}
	if hdr.Roots.Version != 9 || hdr.Rules.Deadline.Format("2006-01-02") != "2027-03-15" || hdr.Duplicates != 1 {
		t.Errorf("header = %+v", hdr)
	}
	if summary[rules.StatusNonCompliant] != 1 || summary[rules.StatusError] != 1 {
		t.Errorf("summary = %v", summary)
	}
	for _, s := range sites {
		if s.Line == 1 && (s.Status != rules.StatusNonCompliant || s.Chain.RootStatus != "racine_chrome") {
			t.Errorf("site 1 = %+v", s)
		}
	}
}

func TestExport(t *testing.T) {
	ts, _ := newTestServer(t)
	rep := `{"rules":{"deadline":"2027-03-15","days_left":90,"source":"s"},"chrome_root_store":{"version":45},
		"summary":{"conforme":1},"sites":[{"line":1,"input":"=cmd","status":"conforme","duration_ms":5}]}`
	resp := post(t, ts, "/api/export?format=csv", "application/json", rep, nil)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/csv; charset=utf-8" ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), `.csv"`) {
		t.Fatalf("csv: %d %v", resp.StatusCode, resp.Header)
	}
	if !strings.HasPrefix(string(b), "\ufeffligne;") || !strings.Contains(string(b), "1;'=cmd;;conforme") {
		t.Errorf("csv body = %q", b)
	}
	resp = post(t, ts, "/api/export?format=json", "application/json", rep, nil)
	b, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"deadline": "2027-03-15"`) {
		t.Errorf("json export: %d %s", resp.StatusCode, b)
	}
	if resp := post(t, ts, "/api/export?format=xml", "application/json", rep, nil); resp.StatusCode != 400 {
		t.Errorf("bad format: %d", resp.StatusCode)
	}
}

func TestInfo(t *testing.T) {
	ts, _ := newTestServer(t)
	resp, err := ts.Client().Get(ts.URL + "/api/info")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var info struct {
		Rules      report.RulesInfo `json:"rules"`
		Roots      roots.Meta       `json:"chrome_root_store"`
		MaxTargets int              `json:"max_targets"`
		AIA        bool             `json:"aia"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info.Roots.Version != 9 || info.MaxTargets != 3 || info.AIA || info.Rules.Source == "" {
		t.Errorf("info = %+v", info)
	}
}

func TestListenAndServe(t *testing.T) {
	cfg := Config{Env: &runner.Env{}, Web: webFS}
	for _, addr := range []string{"0.0.0.0:0", "192.168.1.10:8080", "localhost:0", "[::]:0", "sans-port"} {
		err := ListenAndServe(context.Background(), addr, cfg, nil)
		if !errors.Is(err, ErrNotLoopback) && addr != "sans-port" {
			t.Errorf("%s: err = %v, want ErrNotLoopback", addr, err)
		}
		if err == nil {
			t.Errorf("%s: no error", addr)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	urls := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- ListenAndServe(ctx, "127.0.0.1:0", cfg, func(u string) { urls <- u }) }()
	u := <-urls
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("GET %s: %d", u, resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not stop")
	}
}
