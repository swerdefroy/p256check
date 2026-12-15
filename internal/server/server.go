// Package server serves the embedded web UI and its JSON API on a loopback
// address only. It defends against DNS rebinding (Host check) and cross-site
// requests (JSON content type, Origin and Sec-Fetch-Site checks), and sends
// no CORS headers.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"p256check/internal/input"
	"p256check/internal/report"
	"p256check/internal/runner"
)

const (
	maxCheckBody      = 256 << 10
	maxExportBody     = 32 << 20
	defaultMaxBatches = 2
	shutdownTimeout   = 5 * time.Second
)

// ErrNotLoopback is returned when asked to listen on a non-loopback address.
var ErrNotLoopback = errors.New("the server only listens on a loopback address (127.0.0.1 or [::1])")

// Config configures the server.
type Config struct {
	Env        *runner.Env
	MaxTargets int
	MaxBatches int   // simultaneous analyses; 0 means 2
	Web        fs.FS // index.html, app.js, style.css, strings.fr.js
}

// Server is the HTTP handler.
type Server struct {
	cfg   Config
	hosts map[string]bool
	sem   chan struct{}
	mux   *http.ServeMux
}

var contentTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".css":  "text/css; charset=utf-8",
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// New returns a handler accepting requests addressed to the given port.
func New(cfg Config, port string) *Server {
	if cfg.MaxBatches <= 0 {
		cfg.MaxBatches = defaultMaxBatches
	}
	if cfg.MaxTargets <= 0 {
		cfg.MaxTargets = input.DefaultMaxTargets
	}
	s := &Server{
		cfg: cfg,
		hosts: map[string]bool{
			"127.0.0.1:" + port: true,
			"localhost:" + port: true,
			"[::1]:" + port:     true,
		},
		sem: make(chan struct{}, cfg.MaxBatches),
		mux: http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /{$}", s.static("index.html"))
	for _, f := range []string{"app.js", "style.css", "strings.fr.js"} {
		s.mux.HandleFunc("GET /"+f, s.static(f))
	}
	s.mux.HandleFunc("GET /api/info", s.handleInfo)
	s.mux.HandleFunc("POST /api/check", s.handleCheck)
	s.mux.HandleFunc("POST /api/export", s.handleExport)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")

	if !s.hosts[strings.ToLower(r.Host)] {
		jsonError(w, http.StatusMisdirectedRequest, msgBadHost)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if err := checkSameOrigin(r); err != nil {
			jsonError(w, http.StatusForbidden, err.Error())
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

// checkSameOrigin rejects requests that a browser would send from another
// site. A JSON content type cannot be sent cross-site without a CORS
// preflight, which this server never answers.
func checkSameOrigin(r *http.Request) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return errors.New(msgBadContentType)
	}
	if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
		return errors.New(msgBadOrigin)
	}
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return errors.New(msgBadOrigin)
	}
	return nil
}

func (s *Server) static(name string) http.HandlerFunc {
	ct := contentTypes[path.Ext(name)]
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := fs.ReadFile(s.cfg.Web, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write(b)
	}
}

type infoResponse struct {
	Rules      report.RulesInfo `json:"rules"`
	Roots      any              `json:"chrome_root_store"`
	MaxTargets int              `json:"max_targets"`
	AIA        bool             `json:"aia"`
}

func (s *Server) handleInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, infoResponse{
		Rules:      report.NewRulesInfo(s.cfg.Env.Rules, time.Now()),
		Roots:      s.cfg.Env.Roots.Meta,
		MaxTargets: s.cfg.MaxTargets,
		AIA:        s.cfg.Env.Chain.Fetcher != nil,
	})
}

type checkRequest struct {
	Targets string `json:"targets"`
}

// Stream lines of POST /api/check (NDJSON).
type streamLine struct {
	Type    string         `json:"type"` // header, site, done
	Report  *report.Report `json:"report,omitempty"`
	Total   int            `json:"total,omitempty"`
	Site    *report.Site   `json:"site,omitempty"`
	Summary any            `json:"summary,omitempty"`
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	var req checkRequest
	if err := decodeBody(w, r, maxCheckBody, &req); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	parsed, err := input.Parse(strings.NewReader(req.Targets), s.cfg.MaxTargets)
	if errors.Is(err, input.ErrTooManyErrors) {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf(msgTooManyErrors, input.MaxLineErrors))
		return
	}
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf(msgTooMany, s.cfg.MaxTargets))
		return
	}
	if len(parsed.Targets) == 0 && len(parsed.Errors) == 0 {
		jsonError(w, http.StatusBadRequest, msgNoTarget)
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		jsonError(w, http.StatusTooManyRequests, msgBusy)
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	var mu sync.Mutex
	enc := json.NewEncoder(w)
	send := func(l streamLine) {
		mu.Lock()
		defer mu.Unlock()
		_ = enc.Encode(l) // a closed connection cancels r.Context(); nothing else to do
		if flusher != nil {
			flusher.Flush()
		}
	}

	hdr := s.cfg.Env.Header(parsed, time.Now())
	send(streamLine{Type: "header", Report: &hdr, Total: len(parsed.Targets) + len(parsed.Errors)})
	rep := s.cfg.Env.Run(r.Context(), parsed, func(site report.Site) {
		send(streamLine{Type: "site", Site: &site})
	})
	send(streamLine{Type: "done", Summary: rep.Summary})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "json" {
		jsonError(w, http.StatusBadRequest, msgBadFormat)
		return
	}
	var rep report.Report
	if err := decodeBody(w, r, maxExportBody, &rep); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := "p256check-" + time.Now().Format("20060102-1504") + "." + format
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_ = report.WriteCSV(w, &rep)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = report.WriteJSON(w, &rep)
}

func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errors.New(msgTooLarge)
		}
		return fmt.Errorf("%s : %w", msgBadJSON, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New(msgBadJSON)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// ListenAndServe listens on addr, which must be a loopback IP and port
// (port 0 picks a free one), calls ready with the UI URL, and serves until
// ctx is cancelled.
func ListenAndServe(ctx context.Context, addr string, cfg Config, ready func(url string)) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return ErrNotLoopback
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", addr, err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	srv := &http.Server{
		Handler:           New(cfg, port),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if ready != nil {
		ready("http://" + net.JoinHostPort(host, port) + "/")
	}
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serving: %w", err)
	}
	return nil
}
