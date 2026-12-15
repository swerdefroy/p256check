// Package runner checks a batch of targets: fetch, path resolution and
// verdict, with a bounded worker pool. The CLI and the web server share it.
package runner

import (
	"context"
	"errors"
	"sync"
	"time"

	"p256check/internal/chain"
	"p256check/internal/fetch"
	"p256check/internal/input"
	"p256check/internal/report"
	"p256check/internal/roots"
	"p256check/internal/rules"
)

// MaxConcurrency bounds the number of simultaneous connections.
const MaxConcurrency = 64

// Env is everything a check needs. It is read-only once built and safe for
// concurrent use.
type Env struct {
	Rules       *rules.Config
	Roots       *roots.Store
	Fetch       fetch.Options
	Chain       chain.Options
	Concurrency int
}

// Header returns the report fields known before any site is checked.
func (e *Env) Header(parsed input.Result, now time.Time) report.Report {
	return report.Report{
		CheckedAt:  now.UTC(),
		Rules:      report.NewRulesInfo(e.Rules, now),
		Roots:      e.Roots.Meta,
		Duplicates: parsed.Duplicates,
	}
}

// Run checks every target of parsed. Input errors are reported as sites in
// error. onSite, if not nil, is called once per site as soon as it is done,
// from worker goroutines (it must be safe for concurrent use). The returned
// report lists sites in input order.
func (e *Env) Run(ctx context.Context, parsed input.Result, onSite func(report.Site)) report.Report {
	rep := e.Header(parsed, time.Now())
	sites := make([]report.Site, 0, len(parsed.Targets)+len(parsed.Errors))
	var mu sync.Mutex
	emit := func(s report.Site) {
		mu.Lock()
		sites = append(sites, s)
		mu.Unlock()
		if onSite != nil {
			onSite(s)
		}
	}
	for _, le := range parsed.Errors {
		emit(report.InputErrorSite(le))
	}

	workers := min(max(e.Concurrency, 1), MaxConcurrency, max(len(parsed.Targets), 1))
	jobs := make(chan input.Target)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for t := range jobs {
				emit(e.CheckOne(ctx, t))
			}
		})
	}
	for _, t := range parsed.Targets {
		jobs <- t
	}
	close(jobs)
	wg.Wait()

	report.SortSites(sites)
	rep.Sites = sites
	rep.Summary = report.Summarize(sites)
	return rep
}

// CheckOne fetches, resolves and evaluates a single target. The whole check,
// AIA downloads included, is bounded by twice the fetch timeout.
func (e *Env) CheckOne(ctx context.Context, t input.Target) report.Site {
	timeout := e.Fetch.Timeout
	if timeout <= 0 {
		timeout = fetch.DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, 2*timeout)
	defer cancel()
	s := report.Site{Line: t.Line, Input: t.Raw, Target: t.Address(), ServerName: t.ServerName}
	start := time.Now()
	res, err := fetch.Fetch(ctx, t, e.Fetch)
	if err != nil {
		s.DurationMS = time.Since(start).Milliseconds()
		s.Status = rules.StatusError
		var fe *fetch.Error
		if errors.As(err, &fe) {
			s.Error = &report.Error{Kind: string(fe.Kind), Message: fe.Message(), Detail: fe.Err.Error()}
		} else {
			s.Error = &report.Error{Kind: "inconnu", Message: "erreur inattendue", Detail: err.Error()}
		}
		return s
	}
	ch := chain.Resolve(ctx, res.Certificates, e.Roots, e.Chain)
	s.DurationMS = time.Since(start).Milliseconds()
	v := e.Rules.Evaluate(ch)
	s.Status = v.Status
	s.ForbiddenCACount = v.ForbiddenCACount
	s.Reasons = v.Reasons
	s.Warnings = v.Warnings
	s.CAKeys = v.CAKeys
	s.RemoteAddr = res.RemoteAddr
	s.TLSVersion = res.TLSVersion
	s.Cipher = res.CipherSuite
	s.Chain = &ch
	return s
}
