// Command p256check reads the certificate chains of a list of TLS sites and
// reports, for each CA key, its algorithm and curve (Chrome P-256 CA distrust).
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"time"

	"p256check/internal/analyze"
	"p256check/internal/chain"
	"p256check/internal/fetch"
	"p256check/internal/input"
	"p256check/internal/roots"
	"p256check/internal/rules"
)

// Exit codes (CLAUDE.md). exitNonCompliant will be used once rules give a verdict.
const (
	exitOK           = 0
	exitNonCompliant = 1
	exitIncomplete   = 2
	exitUsage        = 3
)

const (
	maxConcurrency = 64
	kindInput      = "saisie"
	// rootsMaxAge triggers a warning when the root list is older.
	rootsMaxAge = 180 * 24 * time.Hour
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "check":
		return runCheck(ctx, args[1:], stdin, stdout, stderr)
	case "serve":
		fmt.Fprintln(stderr, "p256check serve : pas encore disponible")
		return exitUsage
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "sous-commande inconnue : %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

const usage = `Usage :
  p256check check [--format json] [--concurrency 8] [--timeout 10s] [--max 500]
                  [--rules rules.json] [--roots dossier] [--no-aia]
                  [--file urls.txt|-] [url ...]
  p256check serve [--addr 127.0.0.1:8080]   (pas encore disponible)

Codes de sortie : 0 tout est conforme, 1 au moins un site non conforme,
2 au moins un site à vérifier ou en erreur (et aucun non conforme), 3 erreur d'usage.
`

type checkFlags struct {
	format      string
	concurrency int
	timeout     time.Duration
	max         int
	file        string
	rules       string
	roots       string
	noAIA       bool
}

func runCheck(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var f checkFlags
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.format, "format", "json", "format de sortie (json)")
	fs.IntVar(&f.concurrency, "concurrency", 8, "nombre de connexions simultanées")
	fs.DurationVar(&f.timeout, "timeout", fetch.DefaultTimeout, "délai maximal par site")
	fs.IntVar(&f.max, "max", input.DefaultMaxTargets, "nombre maximal de cibles par lot")
	fs.StringVar(&f.file, "file", "", "fichier d'URL, une par ligne (- pour l'entrée standard)")
	fs.StringVar(&f.rules, "rules", "", "fichier de règles JSON remplaçant les règles intégrées")
	fs.StringVar(&f.roots, "roots", "", "dossier de racines Chrome produit par scripts/update_roots, à la place de la liste intégrée")
	fs.BoolVar(&f.noAIA, "no-aia", false, "ne pas télécharger les certificats intermédiaires manquants (AIA)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if f.format != "json" {
		fmt.Fprintf(stderr, "format %q pas encore disponible (seul json l'est)\n", f.format)
		return exitUsage
	}
	if f.concurrency < 1 || f.concurrency > maxConcurrency {
		fmt.Fprintf(stderr, "--concurrency doit être entre 1 et %d\n", maxConcurrency)
		return exitUsage
	}
	if f.timeout <= 0 || f.max < 1 {
		fmt.Fprintln(stderr, "--timeout et --max doivent être positifs")
		return exitUsage
	}

	cfg, err := loadRules(f.rules)
	if err != nil {
		fmt.Fprintf(stderr, "règles invalides : %v\n", err)
		return exitUsage
	}

	store, err := loadRoots(f.roots)
	if err != nil {
		fmt.Fprintf(stderr, "racines Chrome invalides : %v\n", err)
		return exitUsage
	}
	if age := time.Since(store.Meta.Date()); age > rootsMaxAge {
		fmt.Fprintf(stderr, "attention : liste des racines Chrome datée du %s (version %d) ; pensez à la mettre à jour (go run ./scripts/update_roots)\n",
			store.Meta.FetchedAt, store.Meta.Version)
	}

	src, closeSrc, err := openInput(f.file, fs.Args(), stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	parsed, err := input.Parse(src, f.max)
	closeSrc()
	if err != nil {
		fmt.Fprintf(stderr, "lecture de la liste : %v\n", err)
		return exitUsage
	}
	if len(parsed.Targets) == 0 && len(parsed.Errors) == 0 {
		fmt.Fprint(stderr, "aucune cible à analyser\n\n"+usage)
		return exitUsage
	}

	env := checkEnv{
		cfg:   cfg,
		store: store,
		fetch: fetch.Options{Timeout: f.timeout},
	}
	if !f.noAIA {
		env.chain.Fetcher = chain.NewAIAFetcher(chain.AIAOptions{})
	}
	rep := checkAll(ctx, env, parsed, f.concurrency)

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintf(stderr, "écriture du résultat : %v\n", err)
		return exitUsage
	}
	return exitCode(rep.Summary)
}

func loadRoots(dir string) (*roots.Store, error) {
	if dir == "" {
		return roots.Default()
	}
	return roots.LoadDir(dir)
}

// checkEnv groups what every site check needs; it is read-only and shared by
// the workers.
type checkEnv struct {
	cfg   *rules.Config
	store *roots.Store
	fetch fetch.Options
	chain chain.Options
}

func loadRules(path string) (*rules.Config, error) {
	if path == "" {
		return rules.Default()
	}
	return rules.Load(path)
}

func exitCode(sum map[rules.Status]int) int {
	switch {
	case sum[rules.StatusNonCompliant] > 0:
		return exitNonCompliant
	case sum[rules.StatusToVerify] > 0 || sum[rules.StatusError] > 0:
		return exitIncomplete
	default:
		return exitOK
	}
}

// openInput combines --file and positional arguments into one reader.
func openInput(file string, args []string, stdin io.Reader) (io.Reader, func(), error) {
	var readers []io.Reader
	closeFn := func() {}
	switch file {
	case "":
	case "-":
		readers = append(readers, stdin)
	default:
		fh, err := os.Open(file)
		if err != nil {
			return nil, nil, fmt.Errorf("ouverture de %s : %w", file, err)
		}
		readers = append(readers, fh, strings.NewReader("\n"))
		closeFn = func() { fh.Close() }
	}
	if len(args) > 0 {
		readers = append(readers, strings.NewReader(strings.Join(args, "\n")))
	}
	if len(readers) == 0 {
		return nil, nil, errors.New("aucune cible : donnez des URL ou --file")
	}
	return io.MultiReader(readers...), closeFn, nil
}

// report is the JSON document written by check. It will move to
// internal/report with the CSV and table formats.
type report struct {
	CheckedAt  time.Time            `json:"checked_at"`
	Rules      rulesReport          `json:"rules"`
	Roots      roots.Meta           `json:"chrome_root_store"`
	Summary    map[rules.Status]int `json:"summary"`
	Duplicates int                  `json:"duplicates_ignored"`
	Sites      []siteReport         `json:"sites"`
}

type rulesReport struct {
	Deadline rules.Date `json:"deadline"`
	DaysLeft int        `json:"days_left"`
	Source   string     `json:"source"`
}

type siteReport struct {
	Line       int          `json:"line"`
	Input      string       `json:"input"`
	Target     string       `json:"target,omitempty"`
	ServerName string       `json:"server_name,omitempty"`
	Status     rules.Status `json:"status"`
	Error      *errorReport `json:"error,omitempty"`
	// Verdict details, absent on error.
	ForbiddenCACount int             `json:"forbidden_ca_count"`
	Reasons          []rules.Finding `json:"reasons,omitempty"`
	Warnings         []rules.Finding `json:"warnings,omitempty"`
	CAKeys           []rules.CAKey   `json:"ca_keys,omitempty"`

	RemoteAddr string         `json:"remote_addr,omitempty"`
	TLSVersion string         `json:"tls_version,omitempty"`
	Cipher     string         `json:"cipher_suite,omitempty"`
	DurationMS int64          `json:"duration_ms"`
	Chain      *analyze.Chain `json:"chain,omitempty"`
}

type errorReport struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

// checkAll fetches every target with a bounded worker pool. Sites are
// reported in input order, input errors included.
func checkAll(ctx context.Context, env checkEnv, parsed input.Result, workers int) report {
	sites := make([]siteReport, len(parsed.Targets))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(parsed.Targets)) {
		wg.Go(func() {
			for i := range jobs {
				sites[i] = checkOne(ctx, env, parsed.Targets[i])
			}
		})
	}
	for i := range parsed.Targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	for _, le := range parsed.Errors {
		sites = append(sites, siteReport{
			Line:   le.Line,
			Input:  le.Raw,
			Status: rules.StatusError,
			Error:  &errorReport{Kind: kindInput, Message: le.Message, Detail: string(le.Code)},
		})
	}
	sortByLine(sites)

	now := time.Now().UTC()
	sum := map[rules.Status]int{
		rules.StatusCompliant: 0, rules.StatusNonCompliant: 0, rules.StatusToVerify: 0, rules.StatusError: 0,
	}
	for _, s := range sites {
		sum[s.Status]++
	}
	return report{
		CheckedAt:  now,
		Rules:      rulesReport{Deadline: env.cfg.Deadline, DaysLeft: env.cfg.DaysLeft(now), Source: env.cfg.Source},
		Roots:      env.store.Meta,
		Summary:    sum,
		Duplicates: parsed.Duplicates,
		Sites:      sites,
	}
}

func checkOne(ctx context.Context, env checkEnv, t input.Target) siteReport {
	s := siteReport{Line: t.Line, Input: t.Raw, Target: t.Address(), ServerName: t.ServerName}
	start := time.Now()
	res, err := fetch.Fetch(ctx, t, env.fetch)
	if err != nil {
		s.DurationMS = time.Since(start).Milliseconds()
		s.Status = rules.StatusError
		var fe *fetch.Error
		if errors.As(err, &fe) {
			s.Error = &errorReport{Kind: string(fe.Kind), Message: fe.Message(), Detail: fe.Err.Error()}
		} else {
			s.Error = &errorReport{Kind: "inconnu", Message: "erreur inattendue", Detail: err.Error()}
		}
		return s
	}
	ch := chain.Resolve(ctx, res.Certificates, env.store, env.chain)
	s.DurationMS = time.Since(start).Milliseconds()
	v := env.cfg.Evaluate(ch)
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

func sortByLine(s []siteReport) {
	slices.SortStableFunc(s, func(a, b siteReport) int { return cmp.Compare(a.Line, b.Line) })
}
