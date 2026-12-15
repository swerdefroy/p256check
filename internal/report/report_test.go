package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"p256check/internal/analyze"
	"p256check/internal/input"
	"p256check/internal/roots"
	"p256check/internal/rules"
)

func sample(t *testing.T) *Report {
	t.Helper()
	cfg, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	sites := []Site{
		{
			Line: 2, Input: "https://exemple.fr/", Target: "exemple.fr:443", Status: rules.StatusNonCompliant,
			ForbiddenCACount: 1, TLSVersion: "TLS 1.3", DurationMS: 1234,
			Reasons:  []rules.Finding{{Code: rules.CodeForbiddenKey, CertIndex: 1, Message: "m"}},
			Warnings: []rules.Finding{{Code: rules.CodeOutsideCNSA, Message: "w"}},
			CAKeys: []rules.CAKey{
				{CertIndex: 1, Result: rules.KeyForbidden, InPath: true},
				{CertIndex: 2, Result: rules.KeyAllowed, InPath: false},
				{CertIndex: 3, Result: rules.KeyAllowed, InPath: true},
			},
			Chain: &analyze.Chain{RootStatus: analyze.RootChrome, Certificates: []analyze.Certificate{
				{Index: 0, InPath: true, SubjectCN: "exemple.fr", PublicKey: analyze.PublicKey{Algorithm: "ECDSA", Curve: "P-256"}},
				{Index: 1, InPath: true, SubjectCN: "WE1", PublicKey: analyze.PublicKey{Algorithm: "ECDSA", Curve: "P-256"}},
				{Index: 2, InPath: false, SubjectCN: "Croisé", PublicKey: analyze.PublicKey{Algorithm: "ECDSA", Curve: "P-384"}},
				{Index: 3, InPath: true, SubjectCN: "", Subject: "O=Racine sans CN", PublicKey: analyze.PublicKey{Algorithm: "RSA", Bits: 4096}},
			}},
		},
		InputErrorSite(input.LineError{Line: 1, Raw: "=HYPERLINK(\"http://x\")", Code: input.ErrInvalidHost, Message: "nom d'hôte invalide"}),
	}
	SortSites(sites)
	return &Report{
		CheckedAt: now,
		Rules:     NewRulesInfo(cfg, now),
		Roots:     roots.Meta{Version: 45, FetchedAt: "2026-12-15"},
		Summary:   Summarize(sites),
		Sites:     sites,
	}
}

func TestSummarizeAndSort(t *testing.T) {
	r := sample(t)
	if r.Sites[0].Line != 1 || r.Sites[1].Line != 2 {
		t.Errorf("not sorted by line")
	}
	if r.Summary[rules.StatusNonCompliant] != 1 || r.Summary[rules.StatusError] != 1 || len(r.Summary) != 4 {
		t.Errorf("summary = %v", r.Summary)
	}
}

func TestChainSummary(t *testing.T) {
	got := ChainSummary(sample(t).Sites[1])
	want := "WE1 : ECDSA P-256 [interdite] > O=Racine sans CN : RSA 4096 bits"
	if got != want {
		t.Errorf("ChainSummary = %q, want %q", got, want)
	}
	if ChainSummary(Site{}) != "" {
		t.Error("no chain should give an empty summary")
	}
}

func TestWriteCSV(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCSV(&b, sample(t)); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasPrefix(out, "\ufeffligne;saisie;") {
		t.Fatalf("missing BOM or ';' header: %q", out[:min(len(out), 40)])
	}
	rd := csv.NewReader(strings.NewReader(strings.TrimPrefix(out, "\ufeff")))
	rd.Comma = ';'
	rows, err := rd.ReadAll()
	if err != nil {
		t.Fatalf("CSV not parseable: %v", err)
	}
	if len(rows) != 3 || len(rows[0]) != len(csvHeader) {
		t.Fatalf("rows = %d, cols = %d", len(rows), len(rows[0]))
	}
	errRow, okRow := rows[1], rows[2]
	if errRow[1] != `'=HYPERLINK("http://x")` {
		t.Errorf("formula not neutralised: %q", errRow[1])
	}
	if errRow[3] != "erreur" || !strings.Contains(errRow[11], "saisie") {
		t.Errorf("error row = %q", errRow)
	}
	if okRow[3] != "non conforme" || okRow[4] != "1" || okRow[5] != "racine Chrome" ||
		okRow[7] != "cle_ac_interdite" || okRow[8] != "hors_cnsa" || okRow[10] != "1234" {
		t.Errorf("site row = %q", okRow)
	}
}

func TestNeutralize(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+33": "'+33", "-2": "'-2", "@SUM": "'@SUM", "\tx": "'\tx",
		"exemple.fr": "exemple.fr", "": "",
	} {
		if got := neutralize(in); got != want {
			t.Errorf("neutralize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteTable(t *testing.T) {
	var b bytes.Buffer
	if err := WriteTable(&b, sample(t)); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"✖ non conforme", "! erreur", "exemple.fr:443", "WE1 : ECDSA P-256 [interdite]",
		"Non conformes : 1", "Échéance Chrome : 15/03/2027 (dans 90 jours)", "version 45 du 2026-12-15",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	r := sample(t)
	r.Rules.DaysLeft = -3
	b.Reset()
	_ = WriteTable(&b, r)
	if !strings.Contains(b.String(), "dépassée depuis 3 jours") {
		t.Errorf("passed deadline not shown:\n%s", b.String())
	}
}

func TestWriteJSONRoundTrip(t *testing.T) {
	var b bytes.Buffer
	if err := WriteJSON(&b, sample(t)); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if back.Rules.Deadline.Format("2006-01-02") != "2027-03-15" || len(back.Sites) != 2 ||
		back.Sites[1].Chain.Certificates[1].PublicKey.Curve != "P-256" {
		t.Errorf("round trip lost data: %+v", back)
	}
}
