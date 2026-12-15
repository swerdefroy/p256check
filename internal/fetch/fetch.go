// Package fetch opens a TLS connection to a target and reads the certificate
// chain the server presents. It never sends application data.
package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"p256check/internal/input"
)

const (
	// DefaultDialTimeout bounds DNS resolution plus TCP connection.
	DefaultDialTimeout = 5 * time.Second
	// DefaultTimeout bounds the whole fetch (dial + TLS handshake).
	DefaultTimeout = 10 * time.Second
)

// Options tunes a fetch. The zero value uses the defaults.
type Options struct {
	DialTimeout time.Duration
	Timeout     time.Duration
	// Control, if set, is called on each socket before connecting, with the
	// resolved address. Returning an error aborts the connection (used to
	// refuse private targets).
	Control func(network, address string, c syscall.RawConn) error
}

// Result is what was read from the server.
type Result struct {
	RemoteAddr   string              // IP:port actually contacted
	TLSVersion   string              // e.g. "TLS 1.3"
	CipherSuite  string              // e.g. "TLS_AES_128_GCM_SHA256"
	Certificates []*x509.Certificate // as sent by the server, leaf first
	Duration     time.Duration
}

// Fetch connects to t and returns the presented chain. Errors are *Error.
func Fetch(ctx context.Context, t input.Target, opts Options) (*Result, error) {
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = DefaultDialTimeout
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	d := net.Dialer{Timeout: opts.DialTimeout, Control: opts.Control}
	conn, err := d.DialContext(ctx, "tcp", t.Address())
	if err != nil {
		return nil, classifyDial(ctx, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return nil, &Error{Kind: KindConnect, Err: fmt.Errorf("setting deadline: %w", err)}
		}
	}

	tc := tls.Client(conn, &tls.Config{
		ServerName:         t.ServerName, // empty for IP targets: no SNI
		InsecureSkipVerify: true,         // we read the chain, we do not trust it
		MinVersion:         tls.VersionTLS10,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, classifyHandshake(ctx, err)
	}
	// Close right after the handshake: no application data is ever sent.
	st := tc.ConnectionState()
	_ = tc.Close()

	if len(st.PeerCertificates) == 0 {
		return nil, &Error{Kind: KindTLS, Err: errors.New("server sent no certificate")}
	}
	return &Result{
		RemoteAddr:   conn.RemoteAddr().String(),
		TLSVersion:   tls.VersionName(st.Version),
		CipherSuite:  tls.CipherSuiteName(st.CipherSuite),
		Certificates: st.PeerCertificates,
		Duration:     time.Since(start),
	}, nil
}

func classifyDial(ctx context.Context, err error) *Error {
	if k, ok := contextKind(ctx, err); ok {
		return &Error{Kind: k, Err: err}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return &Error{Kind: KindTimeout, Err: err}
		}
		return &Error{Kind: KindDNS, Err: err}
	}
	var blocked *BlockedError
	if errors.As(err, &blocked) {
		return &Error{Kind: KindBlocked, Err: err}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &Error{Kind: KindTimeout, Err: err}
	}
	return &Error{Kind: KindConnect, Err: err}
}

func classifyHandshake(ctx context.Context, err error) *Error {
	if k, ok := contextKind(ctx, err); ok {
		return &Error{Kind: k, Err: err}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &Error{Kind: KindTimeout, Err: err}
	}
	return &Error{Kind: KindTLS, Err: err}
}

func contextKind(ctx context.Context, err error) (ErrorKind, bool) {
	switch {
	case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
		return KindCanceled, true
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		return KindTimeout, true
	}
	return "", false
}

// BlockedError can be returned by Options.Control to refuse an address; the
// fetch then fails with KindBlocked.
type BlockedError struct {
	Address string
	Reason  string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("address %s blocked: %s", e.Address, e.Reason)
}
