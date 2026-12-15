// Package report defines the result document of a batch and writes it as
// JSON, CSV or a text table. The CLI and the web UI share it, so both produce
// the same exports.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	"p256check/internal/analyze"
	"p256check/internal/input"
	"p256check/internal/roots"
	"p256check/internal/rules"
)

// KindInput is the error kind of a rejected input line.
const KindInput = "saisie"

// Report is the result of a batch.
type Report struct {
	CheckedAt  time.Time            `json:"checked_at"`
	Rules      RulesInfo            `json:"rules"`
	Roots      roots.Meta           `json:"chrome_root_store"`
	Summary    map[rules.Status]int `json:"summary"`
	Duplicates int                  `json:"duplicates_ignored"`
	Sites      []Site               `json:"sites"`
}

// RulesInfo recalls the rule parameters used.
type RulesInfo struct {
	Deadline rules.Date `json:"deadline"`
	DaysLeft int        `json:"days_left"`
	Source   string     `json:"source"`
}

// NewRulesInfo describes cfg as of now.
func NewRulesInfo(cfg *rules.Config, now time.Time) RulesInfo {
	return RulesInfo{Deadline: cfg.Deadline, DaysLeft: cfg.DaysLeft(now), Source: cfg.Source}
}

// Site is the result for one target or rejected input line.
type Site struct {
	Line       int          `json:"line"`
	Input      string       `json:"input"`
	Target     string       `json:"target,omitempty"`
	ServerName string       `json:"server_name,omitempty"`
	Status     rules.Status `json:"status"`
	Error      *Error       `json:"error,omitempty"`
	// Verdict details, absent on error.
	ForbiddenCACount int             `json:"forbidden_ca_count"`
	Reasons          []rules.Finding `json:"reasons,omitempty"`
	Warnings         []rules.Finding `json:"warnings,omitempty"`
	CAKeys           []rules.CAKey   `json:"ca_keys,omitempty"`
	RemoteAddr       string          `json:"remote_addr,omitempty"`
	TLSVersion       string          `json:"tls_version,omitempty"`
	Cipher           string          `json:"cipher_suite,omitempty"`
	DurationMS       int64           `json:"duration_ms"`
	Chain            *analyze.Chain  `json:"chain,omitempty"`
}

// Error describes why a site could not be analysed.
type Error struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

// InputErrorSite reports a rejected input line as a site in error.
func InputErrorSite(le input.LineError) Site {
	return Site{
		Line:   le.Line,
		Input:  le.Raw,
		Status: rules.StatusError,
		Error:  &Error{Kind: KindInput, Message: le.Message, Detail: string(le.Code)},
	}
}

// SortSites orders sites by input line.
func SortSites(s []Site) {
	slices.SortStableFunc(s, func(a, b Site) int { return cmp.Compare(a.Line, b.Line) })
}

// Summarize counts sites per status; every status is present.
func Summarize(sites []Site) map[rules.Status]int {
	sum := map[rules.Status]int{
		rules.StatusCompliant: 0, rules.StatusNonCompliant: 0, rules.StatusToVerify: 0, rules.StatusError: 0,
	}
	for _, s := range sites {
		sum[s.Status]++
	}
	return sum
}

// WriteJSON writes r as indented JSON.
func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return fmt.Errorf("writing JSON: %w", err)
	}
	return nil
}
