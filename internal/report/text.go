package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"p256check/internal/analyze"
	"p256check/internal/rules"
)

// utf8BOM lets spreadsheet software detect UTF-8.
const utf8BOM = "\ufeff"

// WriteCSV writes one row per site, ';'-separated with a UTF-8 BOM (as
// expected by spreadsheets in French locales). Cells that a spreadsheet
// would read as a formula are neutralised.
func WriteCSV(w io.Writer, r *Report) error {
	if _, err := io.WriteString(w, utf8BOM); err != nil {
		return fmt.Errorf("writing CSV: %w", err)
	}
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	if err := cw.Write(csvHeader); err != nil {
		return fmt.Errorf("writing CSV: %w", err)
	}
	for _, s := range r.Sites {
		row := []string{
			strconv.Itoa(s.Line),
			s.Input,
			s.Target,
			StatusLabel(s.Status),
			strconv.Itoa(s.ForbiddenCACount),
			rootLabel(s),
			ChainSummary(s),
			codes(s.Reasons),
			codes(s.Warnings),
			s.TLSVersion,
			strconv.FormatInt(s.DurationMS, 10),
			errorText(s),
		}
		for i := range row {
			row[i] = neutralize(row[i])
		}
		if err := cw.Write(row); err != nil {
			return fmt.Errorf("writing CSV: %w", err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("writing CSV: %w", err)
	}
	return nil
}

// neutralize prefixes cells starting like a formula (CSV injection).
func neutralize(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// WriteTable writes a human-readable table followed by a summary.
func WriteTable(w io.Writer, r *Report) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(tableHeader, "\t"))
	for _, s := range r.Sites {
		site := s.Input
		if s.Target != "" && s.Target != s.Input {
			site += " (" + s.Target + ")"
		}
		detail := ChainSummary(s)
		if s.Error != nil {
			detail = errorText(s)
		}
		fmt.Fprintf(tw, "%s\t%s %s\t%d\t%s\t%s\t%s\n", site, StatusSymbol(s.Status), StatusLabel(s.Status),
			s.ForbiddenCACount, rootLabel(s), formatDuration(s.DurationMS), detail)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("writing table: %w", err)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, msgTableSummary,
		r.Summary[rules.StatusCompliant], r.Summary[rules.StatusNonCompliant],
		r.Summary[rules.StatusToVerify], r.Summary[rules.StatusError])
	if r.Duplicates > 0 {
		fmt.Fprintf(w, msgTableDuplicates, r.Duplicates)
	}
	if d := r.Rules.DaysLeft; d >= 0 {
		fmt.Fprintf(w, msgTableDeadline, r.Rules.Deadline.Format("02/01/2006"), d)
	} else {
		fmt.Fprintf(w, msgTableDeadlinePassed, r.Rules.Deadline.Format("02/01/2006"), -d)
	}
	fmt.Fprintf(w, msgTableRoots, r.Roots.Version, r.Roots.FetchedAt)
	return nil
}

// ChainSummary describes the CA certificates on the path, e.g.
// "WE1 : ECDSA P-256 [interdite] > GTS Root R4 : ECDSA P-384".
func ChainSummary(s Site) string {
	if s.Chain == nil {
		return ""
	}
	results := map[int]rules.KeyResult{}
	for _, k := range s.CAKeys {
		results[k.CertIndex] = k.Result
	}
	var parts []string
	for _, c := range s.Chain.Certificates {
		if c.Index == 0 || !c.InPath {
			continue
		}
		name := c.SubjectCN
		if name == "" {
			name = c.Subject
		}
		p := name + " : " + KeyLabel(c.PublicKey)
		if res := results[c.Index]; res != "" && res != rules.KeyAllowed {
			p += " [" + string(res) + "]"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, " > ")
}

// KeyLabel renders a public key, e.g. "ECDSA P-256" or "RSA 2048 bits".
func KeyLabel(pk analyze.PublicKey) string {
	switch {
	case pk.Curve != "":
		return pk.Algorithm + " " + pk.Curve
	case pk.Bits > 0:
		return fmt.Sprintf("%s %d bits", pk.Algorithm, pk.Bits)
	default:
		return pk.Algorithm
	}
}

// StatusLabel is the French label of a status.
func StatusLabel(st rules.Status) string {
	if l, ok := statusLabels[st]; ok {
		return l
	}
	return string(st)
}

// StatusSymbol is a text symbol, so that status never relies on color alone.
func StatusSymbol(st rules.Status) string {
	if l, ok := statusSymbols[st]; ok {
		return l
	}
	return "·"
}

func rootLabel(s Site) string {
	if s.Chain == nil {
		return ""
	}
	if l, ok := rootLabels[s.Chain.RootStatus]; ok {
		return l
	}
	return string(s.Chain.RootStatus)
}

func codes(fs []rules.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, string(f.Code))
	}
	return strings.Join(out, ",")
}

func errorText(s Site) string {
	if s.Error == nil {
		return ""
	}
	return s.Error.Message + " (" + s.Error.Kind + ")"
}

func formatDuration(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%d ms", ms)
	}
	return fmt.Sprintf("%.1f s", float64(ms)/1000)
}
