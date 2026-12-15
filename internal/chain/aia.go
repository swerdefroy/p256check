package chain

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"p256check/internal/netguard"
)

// AIA fetch limits.
const (
	DefaultAIATimeout  = 5 * time.Second
	DefaultAIAMaxBytes = 64 << 10
	maxAIARedirects    = 3
)

// Fetcher downloads the certificates published at an AIA caIssuers URL.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string) ([]*x509.Certificate, error)
}

// AIAOptions configures the HTTP AIA fetcher. The zero value is safe.
type AIAOptions struct {
	Timeout  time.Duration
	MaxBytes int64
	// AllowPrivate lets AIA requests reach local and private addresses
	// (internal PKI). Off by default: AIA URLs come from untrusted certificates.
	AllowPrivate bool
}

type httpFetcher struct {
	client   *http.Client
	maxBytes int64
}

// NewAIAFetcher returns a Fetcher that refuses local and private addresses,
// ignores proxy environment variables (a proxy would bypass that check),
// limits size, time and redirects, and accepts DER, PEM and PKCS#7 bodies.
func NewAIAFetcher(o AIAOptions) Fetcher {
	if o.Timeout <= 0 {
		o.Timeout = DefaultAIATimeout
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultAIAMaxBytes
	}
	d := &net.Dialer{Timeout: o.Timeout}
	if !o.AllowPrivate {
		d.Control = netguard.Control
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   o.Timeout,
		ResponseHeaderTimeout: o.Timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &httpFetcher{
		maxBytes: o.MaxBytes,
		client: &http.Client{
			Transport: tr,
			Timeout:   o.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > maxAIARedirects {
					return errors.New("too many redirects")
				}
				return checkScheme(req.URL)
			},
		},
	}
}

func checkScheme(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported AIA scheme %q", u.Scheme)
	}
	return nil
}

func (f *httpFetcher) Fetch(ctx context.Context, rawURL string) ([]*x509.Certificate, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("AIA URL: %w", err)
	}
	if err := checkScheme(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("AIA request: %w", err)
	}
	req.Header.Set("User-Agent", "p256check")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("AIA %s: %w", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("AIA %s: HTTP %s", u.Host, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("AIA %s: %w", u.Host, err)
	}
	if int64(len(body)) > f.maxBytes {
		return nil, fmt.Errorf("AIA %s: response larger than %d bytes", u.Host, f.maxBytes)
	}
	certs, err := ParseCertificates(body)
	if err != nil {
		return nil, fmt.Errorf("AIA %s: %w", u.Host, err)
	}
	return certs, nil
}

// ParseCertificates decodes a DER certificate, PEM certificates or a
// degenerate PKCS#7 SignedData (.p7c), the formats seen at AIA URLs.
func ParseCertificates(b []byte) ([]*x509.Certificate, error) {
	if bytes.Contains(b, []byte("-----BEGIN")) {
		var out []*x509.Certificate
		for {
			var blk *pem.Block
			blk, b = pem.Decode(b)
			if blk == nil {
				break
			}
			if blk.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("PEM certificate: %w", err)
			}
			out = append(out, c)
		}
		if len(out) == 0 {
			return nil, errors.New("no PEM certificate")
		}
		return out, nil
	}
	if c, err := x509.ParseCertificate(b); err == nil {
		return []*x509.Certificate{c}, nil
	}
	certs, err := parsePKCS7(b)
	if err != nil {
		return nil, fmt.Errorf("neither DER, PEM nor PKCS#7: %w", err)
	}
	return certs, nil
}

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

// signedData lists the leading fields of PKCS#7 SignedData; encoding/asn1
// ignores the trailing ones (crls, signerInfos).
type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
}

func parsePKCS7(b []byte) ([]*x509.Certificate, error) {
	var ci contentInfo
	if _, err := asn1.Unmarshal(b, &ci); err != nil {
		return nil, fmt.Errorf("PKCS#7: %w", err)
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("PKCS#7: content type %v is not SignedData", ci.ContentType)
	}
	var sd signedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("PKCS#7 SignedData: %w", err)
	}
	if len(sd.Certificates.Bytes) == 0 {
		return nil, errors.New("PKCS#7: no certificates")
	}
	certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil {
		return nil, fmt.Errorf("PKCS#7 certificates: %w", err)
	}
	return certs, nil
}
