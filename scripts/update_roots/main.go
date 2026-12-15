// Command update_roots refreshes the embedded Chrome Root Store from the
// public Chromium sources (net/data/ssl/chrome_root_store).
//
//	go run ./scripts/update_roots [-out internal/roots/data] [-ref main]
//
// It downloads root_store.textproto and root_store.certs, checks that every
// trust anchor has its certificate and that the version does not go back,
// then writes both files and meta.json. Rebuild p256check afterwards, or pass
// the output directory to `p256check check --roots`.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"p256check/internal/roots"
)

const (
	baseURL  = "https://chromium.googlesource.com/chromium/src/+/%s/net/data/ssl/chrome_root_store/"
	maxBytes = 8 << 20
)

func main() {
	out := flag.String("out", filepath.Join("internal", "roots", "data"), "dossier de sortie")
	ref := flag.String("ref", "main", "branche, tag ou commit Chromium")
	force := flag.Bool("force", false, "accepter une version antérieure à celle déjà présente")
	flag.Parse()
	if err := run(*out, *ref, *force); err != nil {
		fmt.Fprintln(os.Stderr, "update_roots :", err)
		os.Exit(1)
	}
}

func run(out, ref string, force bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	base := fmt.Sprintf(baseURL, ref)

	tp, err := download(ctx, base+roots.TextprotoFile)
	if err != nil {
		return err
	}
	certs, err := download(ctx, base+roots.CertsFile)
	if err != nil {
		return err
	}
	store, version, err := roots.Parse(tp, certs)
	if err != nil {
		return fmt.Errorf("downloaded files are inconsistent: %w", err)
	}

	if old, err := roots.LoadDir(out); err == nil && version < old.Meta.Version && !force {
		return fmt.Errorf("downloaded version %d is older than current %d (use -force)", version, old.Meta.Version)
	}

	meta := roots.Meta{
		Version:   version,
		FetchedAt: time.Now().UTC().Format("2006-01-02"),
		Source:    base,
	}
	mj, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		roots.TextprotoFile: tp,
		roots.CertsFile:     certs,
		roots.MetaFile:      append(mj, '\n'),
	} {
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("Chrome Root Store version %d : %d racines écrites dans %s\n", version, store.Len(), out)
	return nil
}

// download fetches a gitiles file in its base64 ?format=TEXT form.
func download(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"?format=TEXT", nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if len(b) > maxBytes {
		return nil, fmt.Errorf("GET %s: response too large", url)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), ""))
	if err != nil {
		return nil, fmt.Errorf("GET %s: not base64: %w", url, err)
	}
	if len(raw) == 0 {
		return nil, errors.New("empty file: " + url)
	}
	return raw, nil
}
