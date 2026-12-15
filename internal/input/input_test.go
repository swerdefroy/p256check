package input

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseLine(t *testing.T) {
	tests := []struct {
		in       string
		wantAddr string
		wantSNI  string
		wantCode ErrorCode
	}{
		// URLs
		{in: "https://exemple.fr/chemin", wantAddr: "exemple.fr:443", wantSNI: "exemple.fr"},
		{in: "https://exemple.fr/chemin?q=1#frag", wantAddr: "exemple.fr:443", wantSNI: "exemple.fr"},
		{in: "HTTPS://WWW.Exemple.FR:8443/", wantAddr: "www.exemple.fr:8443", wantSNI: "www.exemple.fr"},
		{in: "https://exemple.fr.", wantAddr: "exemple.fr:443", wantSNI: "exemple.fr"},
		{in: "https://[2001:db8::1]:8443/x", wantAddr: "[2001:db8::1]:8443"},
		{in: "http://exemple.fr", wantCode: ErrUnsupportedScheme},
		{in: "ftp://exemple.fr", wantCode: ErrUnsupportedScheme},
		{in: "https://user:pass@exemple.fr", wantCode: ErrUserInfo},
		{in: "https://", wantCode: ErrEmptyHost},
		{in: "https://exemple.fr:0", wantCode: ErrInvalidPort},

		// host / host:port
		{in: "exemple.fr", wantAddr: "exemple.fr:443", wantSNI: "exemple.fr"},
		{in: "exemple.fr:8443", wantAddr: "exemple.fr:8443", wantSNI: "exemple.fr"},
		{in: "Exemple.FR/chemin", wantAddr: "exemple.fr:443", wantSNI: "exemple.fr"},
		{in: "_dmarc.exemple.fr", wantAddr: "_dmarc.exemple.fr:443", wantSNI: "_dmarc.exemple.fr"},
		{in: "exemple.fr:", wantCode: ErrInvalidPort},
		{in: "exemple.fr:65536", wantCode: ErrInvalidPort},
		{in: "exemple.fr:-1", wantCode: ErrInvalidPort},
		{in: "exemple.fr:abc", wantCode: ErrInvalidPort},
		{in: "user@exemple.fr", wantCode: ErrUserInfo},
		{in: "-exemple.fr", wantCode: ErrInvalidHost},
		{in: "exe mple.fr", wantCode: ErrInvalidHost},
		{in: "exemple..fr", wantCode: ErrInvalidHost},
		{in: strings.Repeat("a", 64) + ".fr", wantCode: ErrInvalidHost},

		// IPv4
		{in: "192.0.2.10", wantAddr: "192.0.2.10:443"},
		{in: "192.0.2.10:8443", wantAddr: "192.0.2.10:8443"},
		{in: "256.1.1.1", wantCode: ErrInvalidHost},

		// IPv6
		{in: "[2001:db8::1]", wantAddr: "[2001:db8::1]:443"},
		{in: "[2001:DB8:0:0::1]:8443", wantAddr: "[2001:db8::1]:8443"},
		{in: "2001:db8::1", wantAddr: "[2001:db8::1]:443"},
		{in: "[::ffff:192.0.2.1]", wantAddr: "192.0.2.1:443"},
		{in: "[2001:db8::1", wantCode: ErrInvalidHost},
		{in: "[2001:db8::1]8443", wantCode: ErrInvalidPort},
		{in: "[2001:db8::1]:", wantCode: ErrInvalidPort},
		{in: "[exemple.fr]:443", wantCode: ErrInvalidHost},
		{in: "[fe80::1%eth0]:443", wantCode: ErrIPv6Zone},
		{in: "2001:db8::zz", wantCode: ErrInvalidHost},

		// IDN: punycode accepted, Unicode rejected until an IDNA library is chosen.
		{in: "xn--caf-dma.fr", wantAddr: "xn--caf-dma.fr:443", wantSNI: "xn--caf-dma.fr"},
		{in: "https://XN--CAF-DMA.FR", wantAddr: "xn--caf-dma.fr:443", wantSNI: "xn--caf-dma.fr"},
		{in: "café.fr", wantCode: ErrIDN},
		{in: "https://café.fr/", wantCode: ErrIDN},

		{in: "   ", wantCode: ErrEmptyHost},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseLine(tt.in)
			if tt.wantCode != "" {
				var le *LineError
				if !errors.As(err, &le) {
					t.Fatalf("ParseLine(%q) err = %v, want code %s", tt.in, err, tt.wantCode)
				}
				if le.Code != tt.wantCode {
					t.Fatalf("ParseLine(%q) code = %s, want %s", tt.in, le.Code, tt.wantCode)
				}
				if le.Message == "" {
					t.Errorf("ParseLine(%q): empty message for code %s", tt.in, le.Code)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseLine(%q) unexpected error: %v", tt.in, err)
			}
			if got.Address() != tt.wantAddr {
				t.Errorf("Address() = %q, want %q", got.Address(), tt.wantAddr)
			}
			if got.ServerName != tt.wantSNI {
				t.Errorf("ServerName = %q, want %q", got.ServerName, tt.wantSNI)
			}
			if got.IsIP() != (tt.wantSNI == "") {
				t.Errorf("IsIP() = %v", got.IsIP())
			}
		})
	}
}

func TestParseBatch(t *testing.T) {
	in := "\ufeff# liste de test\r\n" +
		"\r\n" +
		"https://exemple.fr/chemin\r\n" +
		"   exemple.fr   # même cible, autre écriture\n" +
		"EXEMPLE.FR:443\n" +
		"exemple.fr:8443\n" +
		"\t# commentaire indenté\n" +
		"http://refuse.fr\n" +
		"exemple.fr texte parasite\n" +
		"[2001:db8::1]:443\n" +
		"2001:db8::1" // no final newline

	res, err := Parse(strings.NewReader(in), 0)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var addrs []string
	var lines []int
	for _, tg := range res.Targets {
		addrs = append(addrs, tg.Address())
		lines = append(lines, tg.Line)
	}
	wantAddrs := "exemple.fr:443 exemple.fr:8443 [2001:db8::1]:443"
	if got := strings.Join(addrs, " "); got != wantAddrs {
		t.Errorf("targets = %q, want %q", got, wantAddrs)
	}
	if wantLines := []int{3, 6, 10}; !slices.Equal(lines, wantLines) {
		t.Errorf("lines = %v, want %v", lines, wantLines)
	}
	if res.Duplicates != 3 {
		t.Errorf("Duplicates = %d, want 3", res.Duplicates)
	}
	if len(res.Errors) != 2 {
		t.Fatalf("Errors = %+v, want 2", res.Errors)
	}
	if e := res.Errors[0]; e.Line != 8 || e.Code != ErrUnsupportedScheme {
		t.Errorf("Errors[0] = %+v", e)
	}
	if e := res.Errors[1]; e.Line != 9 || e.Code != ErrTrailingText {
		t.Errorf("Errors[1] = %+v", e)
	}
	if !strings.Contains(res.Errors[0].Error(), "ligne 8") {
		t.Errorf("Error() = %q, want line number", res.Errors[0].Error())
	}
}

func TestParseEmpty(t *testing.T) {
	for _, in := range []string{"", "\n\n", "# rien\n  \n"} {
		res, err := Parse(strings.NewReader(in), 0)
		if err != nil || len(res.Targets) != 0 || len(res.Errors) != 0 {
			t.Errorf("Parse(%q) = %+v, %v", in, res, err)
		}
	}
}

func TestParseLimit(t *testing.T) {
	var b strings.Builder
	for i := range 4 {
		b.WriteString("h")
		b.WriteByte(byte('a' + i))
		b.WriteString(".exemple.fr\n")
	}
	b.WriteString("ha.exemple.fr\n") // duplicate: does not count

	if _, err := Parse(strings.NewReader(b.String()), 4); err != nil {
		t.Fatalf("limit 4: unexpected error %v", err)
	}
	_, err := Parse(strings.NewReader(b.String()), 3)
	if !errors.Is(err, ErrTooManyTargets) {
		t.Fatalf("limit 3: err = %v, want ErrTooManyTargets", err)
	}
}

func TestParseLongLine(t *testing.T) {
	in := "a.fr\n" + strings.Repeat("x", 10000) + "\nb.fr\n"
	res, err := Parse(strings.NewReader(in), 0)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Targets) != 2 || res.Targets[1].Line != 3 {
		t.Errorf("Targets = %+v", res.Targets)
	}
	if len(res.Errors) != 1 || res.Errors[0].Code != ErrLineTooLong || res.Errors[0].Line != 2 {
		t.Errorf("Errors = %+v", res.Errors)
	}
	if len(res.Errors[0].Raw) > 100 {
		t.Errorf("Raw not truncated: %d bytes", len(res.Errors[0].Raw))
	}
}

func TestAllCodesHaveMessages(t *testing.T) {
	for _, c := range []ErrorCode{ErrEmptyHost, ErrUnsupportedScheme, ErrUserInfo, ErrInvalidURL,
		ErrInvalidPort, ErrInvalidHost, ErrIPv6Zone, ErrIDN, ErrTrailingText, ErrLineTooLong} {
		if messages[c] == "" {
			t.Errorf("no message for %s", c)
		}
	}
}

func TestParseTooManyErrors(t *testing.T) {
	in := strings.Repeat("http://refuse.fr\n", MaxLineErrors) + "a.fr\n"
	res, err := Parse(strings.NewReader(in), 0)
	if err != nil || len(res.Errors) != MaxLineErrors || len(res.Targets) != 1 {
		t.Fatalf("at the limit: err=%v errors=%d", err, len(res.Errors))
	}
	_, err = Parse(strings.NewReader(in+"ftp://x\n"), 0)
	if !errors.Is(err, ErrTooManyErrors) {
		t.Fatalf("over the limit: err = %v", err)
	}
}
