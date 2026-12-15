package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"p256check/internal/input"
	"p256check/internal/netguard"
	"p256check/internal/testcert"
)

// serverReport is what the test TLS server observed for one connection.
type serverReport struct {
	sni      string
	appBytes int
	err      error
}

// startTLSServer serves cert on a local port. For each connection it records
// the SNI and how many application bytes the client sent before closing.
func startTLSServer(t *testing.T, cert tls.Certificate) (input.Target, <-chan serverReport) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	reports := make(chan serverReport, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var rep serverReport
				srv := tls.Server(c, &tls.Config{
					Certificates: []tls.Certificate{cert},
					GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
						rep.sni = h.ServerName
						return nil, nil
					},
				})
				if err := srv.Handshake(); err != nil {
					rep.err = err
					reports <- rep
					return
				}
				n, err := io.Copy(io.Discard, srv)
				rep.appBytes = int(n)
				if err != nil && !errors.Is(err, io.EOF) {
					rep.err = err
				}
				reports <- rep
			}(c)
		}
	}()
	return targetFor(t, ln.Addr(), "exemple.test"), reports
}

func targetFor(t *testing.T, addr net.Addr, sni string) input.Target {
	t.Helper()
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return input.Target{Host: host, Port: uint16(p), ServerName: sni}
}

func mixedChain(t *testing.T) []*testcert.Cert {
	return testcert.MustChain(t,
		testcert.Spec{CommonName: "Root P384", Key: testcert.P384},
		testcert.Spec{CommonName: "Inter P256", Key: testcert.P256, SignatureAlgorithm: x509.ECDSAWithSHA384},
		testcert.Spec{CommonName: "leaf", Key: testcert.P256, DNSNames: []string{"exemple.test"}},
	)
}

func wantKind(t *testing.T, err error, kind ErrorKind) {
	t.Helper()
	var fe *Error
	if !errors.As(err, &fe) {
		t.Fatalf("err = %v (%T), want *fetch.Error kind %s", err, err, kind)
	}
	if fe.Kind != kind {
		t.Fatalf("kind = %s, want %s (err: %v)", fe.Kind, kind, err)
	}
	if fe.Message() == "" {
		t.Errorf("no message for kind %s", kind)
	}
}

func TestFetchReadsChainWithoutAppData(t *testing.T) {
	chain := mixedChain(t)
	target, reports := startTLSServer(t, testcert.TLSCertificate(chain, 0))

	res, err := Fetch(context.Background(), target, Options{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(res.Certificates) != 3 {
		t.Fatalf("got %d certificates, want 3", len(res.Certificates))
	}
	for i, c := range res.Certificates {
		if !c.Equal(chain[i].Certificate) {
			t.Errorf("certificate %d differs from the one served", i)
		}
	}
	if res.TLSVersion != "TLS 1.3" || res.CipherSuite == "" || res.Duration <= 0 {
		t.Errorf("result = %+v", res)
	}
	if res.RemoteAddr != target.Address() {
		t.Errorf("RemoteAddr = %q, want %q", res.RemoteAddr, target.Address())
	}

	rep := <-reports
	if rep.err != nil {
		t.Fatalf("server: %v", rep.err)
	}
	if rep.sni != "exemple.test" {
		t.Errorf("SNI = %q, want exemple.test", rep.sni)
	}
	if rep.appBytes != 0 {
		t.Errorf("client sent %d application bytes, want 0", rep.appBytes)
	}
}

func TestFetchPartialChainAndNoSNI(t *testing.T) {
	chain := mixedChain(t)
	target, reports := startTLSServer(t, testcert.TLSCertificate(chain, 2)) // leaf + intermediate
	target.ServerName = ""                                                  // IP target

	res, err := Fetch(context.Background(), target, Options{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(res.Certificates) != 2 {
		t.Errorf("got %d certificates, want 2", len(res.Certificates))
	}
	if rep := <-reports; rep.sni != "" {
		t.Errorf("SNI = %q, want none for an IP target", rep.sni)
	}
}

func TestFetchNotTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	_, err = Fetch(context.Background(), targetFor(t, ln.Addr(), "exemple.test"), Options{})
	wantKind(t, err, KindTLS)
}

func TestFetchTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	held := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			held <- c // accept, then stay silent
		}
	}()
	defer func() {
		select {
		case c := <-held:
			c.Close()
		default:
		}
	}()

	start := time.Now()
	_, err = Fetch(context.Background(), targetFor(t, ln.Addr(), "exemple.test"),
		Options{Timeout: 300 * time.Millisecond})
	wantKind(t, err, KindTimeout)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("timeout took %v", d)
	}
}

func TestFetchConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr()
	ln.Close()
	_, err = Fetch(context.Background(), targetFor(t, addr, "exemple.test"), Options{})
	wantKind(t, err, KindConnect)
}

func TestFetchDNSFailure(t *testing.T) {
	// .invalid is reserved (RFC 6761) and never resolves.
	tg := input.Target{Host: "inexistant.invalid", Port: 443, ServerName: "inexistant.invalid"}
	_, err := Fetch(context.Background(), tg, Options{})
	wantKind(t, err, KindDNS)
}

func TestFetchBlockedByControl(t *testing.T) {
	target, _ := startTLSServer(t, testcert.TLSCertificate(mixedChain(t), 0))
	opts := Options{Control: func(network, address string, _ syscall.RawConn) error {
		return &netguard.BlockedError{Address: address}
	}}
	_, err := Fetch(context.Background(), target, opts)
	wantKind(t, err, KindBlocked)
}

func TestFetchCanceled(t *testing.T) {
	target, _ := startTLSServer(t, testcert.TLSCertificate(mixedChain(t), 0))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Fetch(ctx, target, Options{})
	wantKind(t, err, KindCanceled)
}
