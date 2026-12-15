// Package input parses and normalizes the list of targets given by the user:
// URLs, host names, host:port pairs and IP addresses, one per line.
package input

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	// DefaultPort is used when a target does not specify one.
	DefaultPort = 443
	// DefaultMaxTargets is the default limit of distinct targets per batch.
	DefaultMaxTargets = 500
	// MaxLineErrors bounds rejected lines per batch, so that a huge invalid
	// file cannot exhaust memory.
	MaxLineErrors = 1000
	// maxLineLen bounds a single input line; longer lines are rejected.
	maxLineLen = 2048
	maxHostLen = 253
	maxLabel   = 63
)

// Target is a normalized TLS endpoint to check.
type Target struct {
	Line       int    // 1-based line number in the input (0 for ParseLine)
	Raw        string // the input as typed, trimmed
	Host       string // lowercase ASCII host name or canonical IP, without brackets
	Port       uint16
	ServerName string // SNI value; empty when Host is an IP address
}

// Address returns host:port, with brackets around IPv6 addresses.
func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port)))
}

// IsIP reports whether the target is an IP literal rather than a host name.
func (t Target) IsIP() bool { return t.ServerName == "" }

// ErrorCode identifies why a line was rejected. Values are stable.
type ErrorCode string

const (
	ErrEmptyHost         ErrorCode = "empty_host"
	ErrUnsupportedScheme ErrorCode = "unsupported_scheme"
	ErrUserInfo          ErrorCode = "userinfo"
	ErrInvalidURL        ErrorCode = "invalid_url"
	ErrInvalidPort       ErrorCode = "invalid_port"
	ErrInvalidHost       ErrorCode = "invalid_host"
	ErrIPv6Zone          ErrorCode = "ipv6_zone"
	ErrIDN               ErrorCode = "idn_unsupported"
	ErrTrailingText      ErrorCode = "trailing_text"
	ErrLineTooLong       ErrorCode = "line_too_long"
)

// LineError describes a rejected input line.
type LineError struct {
	Line    int
	Raw     string
	Code    ErrorCode
	Message string // French, user-facing
}

func (e *LineError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("ligne %d : %s : %q", e.Line, e.Message, e.Raw)
	}
	return fmt.Sprintf("%s : %q", e.Message, e.Raw)
}

func newLineError(code ErrorCode, raw string) *LineError {
	return &LineError{Raw: raw, Code: code, Message: messages[code]}
}

// ErrTooManyTargets is returned (wrapped) when a batch exceeds the limit.
var ErrTooManyTargets = errors.New("too many targets")

// ErrTooManyErrors is returned (wrapped) when a batch has more than
// MaxLineErrors invalid lines.
var ErrTooManyErrors = errors.New("too many invalid lines")

// Result is the outcome of parsing a batch.
type Result struct {
	Targets    []Target    // distinct targets, in order of first appearance
	Errors     []LineError // rejected lines
	Duplicates int         // lines dropped because their host:port was already listed
}

// Parse reads one target per line. Blank lines and lines starting with '#'
// are ignored; text after whitespace followed by '#' is a comment. Invalid
// lines are reported in Result.Errors without stopping the batch.
// maxTargets <= 0 means DefaultMaxTargets. The returned error is non-nil only
// for read failures or when the number of distinct targets exceeds the limit.
func Parse(r io.Reader, maxTargets int) (Result, error) {
	if maxTargets <= 0 {
		maxTargets = DefaultMaxTargets
	}
	var res Result
	seen := make(map[string]bool)

	br := bufio.NewReader(r)
	for lineNo := 1; ; lineNo++ {
		line, tooLong, readErr := readLine(br)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return res, fmt.Errorf("reading input: %w", readErr)
		}
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\ufeff") // UTF-8 BOM (Windows editors)
		}
		if tooLong {
			le := newLineError(ErrLineTooLong, truncate(line, 80))
			le.Line = lineNo
			res.Errors = append(res.Errors, *le)
		} else if t, ok, err := parseNonBlank(line); err != nil {
			var le *LineError
			if !errors.As(err, &le) {
				return res, err
			}
			le.Line = lineNo
			res.Errors = append(res.Errors, *le)
		} else if ok {
			t.Line = lineNo
			key := t.Address()
			if seen[key] {
				res.Duplicates++
			} else {
				seen[key] = true
				res.Targets = append(res.Targets, t)
				if len(res.Targets) > maxTargets {
					return res, fmt.Errorf("%w: %s", ErrTooManyTargets,
						fmt.Sprintf(msgTooManyTargets, len(res.Targets), maxTargets))
				}
			}
		}
		if len(res.Errors) > MaxLineErrors {
			return res, fmt.Errorf("%w: %s", ErrTooManyErrors, fmt.Sprintf(msgTooManyErrors, MaxLineErrors))
		}
		if readErr != nil { // io.EOF
			return res, nil
		}
	}
}

// readLine returns the next line without its terminator. An over-long line is
// consumed entirely, truncated, and flagged with tooLong.
func readLine(br *bufio.Reader) (line string, tooLong bool, err error) {
	var b []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(b) <= maxLineLen {
			b = append(b, chunk...)
		} else {
			tooLong = true
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		line = strings.TrimRight(string(b), "\r\n")
		if len(line) > maxLineLen {
			tooLong = true
		}
		return line, tooLong, err
	}
}

// parseNonBlank handles comments and blank lines; ok is false when the line
// carries no target.
func parseNonBlank(line string) (Target, bool, error) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return Target{}, false, nil
	}
	if i := strings.IndexFunc(s, isSpace); i >= 0 {
		rest := strings.TrimSpace(s[i:])
		if !strings.HasPrefix(rest, "#") {
			return Target{}, false, newLineError(ErrTrailingText, s)
		}
		s = s[:i]
	}
	t, err := ParseLine(s)
	return t, err == nil, err
}

func isSpace(r rune) bool { return r == ' ' || r == '\t' }

// ParseLine parses a single target (no comment handling). Errors are *LineError.
func ParseLine(s string) (Target, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return Target{}, newLineError(ErrEmptyHost, raw)
	}

	var hostport string
	if i := strings.Index(raw, "://"); i >= 0 {
		u, err := url.Parse(raw)
		if err != nil {
			return Target{}, newLineError(ErrInvalidURL, raw)
		}
		if u.Scheme != "https" {
			return Target{}, newLineError(ErrUnsupportedScheme, raw)
		}
		if u.User != nil {
			return Target{}, newLineError(ErrUserInfo, raw)
		}
		hostport = u.Host
	} else {
		hostport = raw
		if j := strings.IndexAny(hostport, "/?#"); j >= 0 {
			hostport = hostport[:j]
		}
		if strings.Contains(hostport, "@") {
			return Target{}, newLineError(ErrUserInfo, raw)
		}
	}

	host, portStr, err := splitHostPort(hostport)
	if err != nil {
		var le *LineError
		if errors.As(err, &le) {
			le.Raw = raw
		}
		return Target{}, err
	}

	port := uint16(DefaultPort)
	if portStr != "" {
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || p == 0 {
			return Target{}, newLineError(ErrInvalidPort, raw)
		}
		port = uint16(p)
	}

	t := Target{Raw: raw, Port: port}
	if host == "" {
		return Target{}, newLineError(ErrEmptyHost, raw)
	}
	if strings.Contains(host, "%") {
		return Target{}, newLineError(ErrIPv6Zone, raw)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		t.Host = addr.Unmap().String()
		return t, nil
	}
	name, code := normalizeHostName(host)
	if code != "" {
		return Target{}, newLineError(code, raw)
	}
	t.Host = name
	t.ServerName = name
	return t, nil
}

// splitHostPort separates host and optional port. It accepts "host",
// "host:port", "[v6]", "[v6]:port" and a bare IPv6 address without port.
// A trailing ':' with no port is an error.
func splitHostPort(hp string) (host, port string, err error) {
	switch {
	case hp == "":
		return "", "", newLineError(ErrEmptyHost, hp)
	case strings.HasPrefix(hp, "["):
		end := strings.IndexByte(hp, ']')
		if end < 0 {
			return "", "", newLineError(ErrInvalidHost, hp)
		}
		host = hp[1:end]
		rest := hp[end+1:]
		if rest == "" {
			if _, err := netip.ParseAddr(host); err != nil && !strings.Contains(host, "%") {
				return "", "", newLineError(ErrInvalidHost, hp)
			}
			return host, "", nil
		}
		if !strings.HasPrefix(rest, ":") || len(rest) == 1 {
			return "", "", newLineError(ErrInvalidPort, hp)
		}
		if _, err := netip.ParseAddr(host); err != nil && !strings.Contains(host, "%") {
			return "", "", newLineError(ErrInvalidHost, hp)
		}
		return host, rest[1:], nil
	case strings.Count(hp, ":") > 1:
		// Bare IPv6 without brackets: cannot carry a port.
		return hp, "", nil
	case strings.Contains(hp, ":"):
		h, p, _ := strings.Cut(hp, ":")
		if p == "" {
			return "", "", newLineError(ErrInvalidPort, hp)
		}
		return h, p, nil
	default:
		return hp, "", nil
	}
}

// normalizeHostName lowercases, strips one trailing dot and validates a DNS
// name. It returns an ErrorCode when the name is rejected.
func normalizeHostName(h string) (string, ErrorCode) {
	h = strings.TrimSuffix(h, ".")
	ascii, ok := toASCII(h)
	if !ok {
		return "", ErrIDN
	}
	h = strings.ToLower(ascii)
	if h == "" || len(h) > maxHostLen {
		return "", ErrInvalidHost
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !validLabel(l) {
			return "", ErrInvalidHost
		}
	}
	// A numeric last label means a malformed IPv4 address (e.g. 256.1.1.1).
	if allDigits(labels[len(labels)-1]) {
		return "", ErrInvalidHost
	}
	return h, ""
}

func validLabel(l string) bool {
	if l == "" || len(l) > maxLabel || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
