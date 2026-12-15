// Command p256check reads the certificate chains of a list of TLS sites and
// reports, for each CA key, its algorithm and curve (Chrome P-256 CA distrust).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"p256check/internal/chain"
	"p256check/internal/fetch"
	"p256check/internal/input"
	"p256check/internal/report"
	"p256check/internal/roots"
	"p256check/internal/rules"
	"p256check/internal/runner"
	"p256check/internal/server"
	"p256check/web"
)

// Exit codes (CLAUDE.md).
const (
	exitOK           = 0
	exitNonCompliant = 1
	exitIncomplete   = 2
	exitUsage        = 3
)

const (
	defaultAddr = "127.0.0.1:8080"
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
		return runServe(ctx, args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "sous-commande inconnue : %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

const usage = `Usage :
  p256check check [--format json|csv|table] [--file urls.txt|-] [options] [url ...]
  p256check serve [--addr 127.0.0.1:8080] [options]

Options communes :
  --concurrency 8      connexions simultanées (1 à 64)
  --timeout 10s        délai maximal par site
  --max 500            nombre maximal de cibles par lot
  --rules rules.json   règles remplaçant les règles intégrées
  --roots dossier      racines Chrome produites par scripts/update_roots
  --no-aia             ne pas télécharger les intermédiaires manquants

Codes de sortie de check : 0 tout est conforme, 1 au moins un site non conforme,
2 au moins un site à vérifier ou en erreur (et aucun non conforme), 3 erreur d'usage.
`

// common holds the options shared by check and serve.
type common struct {
	concurrency int
	timeout     time.Duration
	max         int
	rules       string
	roots       string
	noAIA       bool
}

func (c *common) register(fs *flag.FlagSet) {
	fs.IntVar(&c.concurrency, "concurrency", 8, "nombre de connexions simultanées")
	fs.DurationVar(&c.timeout, "timeout", fetch.DefaultTimeout, "délai maximal par site")
	fs.IntVar(&c.max, "max", input.DefaultMaxTargets, "nombre maximal de cibles par lot")
	fs.StringVar(&c.rules, "rules", "", "fichier de règles JSON remplaçant les règles intégrées")
	fs.StringVar(&c.roots, "roots", "", "dossier de racines Chrome produit par scripts/update_roots")
	fs.BoolVar(&c.noAIA, "no-aia", false, "ne pas télécharger les certificats intermédiaires manquants (AIA)")
}

// env validates the options and builds the shared check environment.
func (c *common) env(stderr io.Writer) (*runner.Env, error) {
	if c.concurrency < 1 || c.concurrency > runner.MaxConcurrency {
		return nil, fmt.Errorf("--concurrency doit être entre 1 et %d", runner.MaxConcurrency)
	}
	if c.timeout <= 0 || c.max < 1 {
		return nil, errors.New("--timeout et --max doivent être positifs")
	}
	cfg, err := loadRules(c.rules)
	if err != nil {
		return nil, fmt.Errorf("règles invalides : %w", err)
	}
	store, err := loadRoots(c.roots)
	if err != nil {
		return nil, fmt.Errorf("racines Chrome invalides : %w", err)
	}
	if age := time.Since(store.Meta.Date()); age > rootsMaxAge {
		fmt.Fprintf(stderr, "attention : liste des racines Chrome datée du %s (version %d) ; pensez à la mettre à jour (go run ./scripts/update_roots)\n",
			store.Meta.FetchedAt, store.Meta.Version)
	}
	env := &runner.Env{
		Rules:       cfg,
		Roots:       store,
		Fetch:       fetch.Options{Timeout: c.timeout},
		Concurrency: c.concurrency,
	}
	if !c.noAIA {
		env.Chain.Fetcher = chain.NewAIAFetcher(chain.AIAOptions{})
	}
	return env, nil
}

func runCheck(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		c      common
		format string
		file   string
	)
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs)
	fs.StringVar(&format, "format", "json", "format de sortie : json, csv ou table")
	fs.StringVar(&file, "file", "", "fichier d'URL, une par ligne (- pour l'entrée standard)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	write, ok := writers[format]
	if !ok {
		fmt.Fprintf(stderr, "format %q inconnu (json, csv ou table)\n", format)
		return exitUsage
	}
	env, err := c.env(stderr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}

	src, closeSrc, err := openInput(file, fs.Args(), stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	parsed, err := input.Parse(src, c.max)
	closeSrc()
	if err != nil {
		fmt.Fprintf(stderr, "lecture de la liste : %v\n", err)
		return exitUsage
	}
	if len(parsed.Targets) == 0 && len(parsed.Errors) == 0 {
		fmt.Fprint(stderr, "aucune cible à analyser\n\n"+usage)
		return exitUsage
	}

	rep := env.Run(ctx, parsed, nil)
	if err := write(stdout, &rep); err != nil {
		fmt.Fprintf(stderr, "écriture du résultat : %v\n", err)
		return exitUsage
	}
	return exitCode(rep.Summary)
}

var writers = map[string]func(io.Writer, *report.Report) error{
	"json":  report.WriteJSON,
	"csv":   report.WriteCSV,
	"table": report.WriteTable,
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var (
		c    common
		addr string
	)
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs)
	fs.StringVar(&addr, "addr", defaultAddr, "adresse d'écoute (bouclage uniquement)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "argument inattendu : %q\n", fs.Arg(0))
		return exitUsage
	}
	env, err := c.env(stderr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	cfg := server.Config{Env: env, MaxTargets: c.max, Web: web.FS}
	err = server.ListenAndServe(ctx, addr, cfg, func(url string) {
		fmt.Fprintf(stdout, "Interface disponible sur %s (Ctrl+C pour arrêter)\n", url)
	})
	if errors.Is(err, server.ErrNotLoopback) {
		fmt.Fprintln(stderr, "--addr doit être une adresse de bouclage, par exemple 127.0.0.1:8080 ou [::1]:8080")
		return exitUsage
	}
	if err != nil {
		fmt.Fprintf(stderr, "serveur : %v\n", err)
		return exitUsage
	}
	return exitOK
}

func loadRoots(dir string) (*roots.Store, error) {
	if dir == "" {
		return roots.Default()
	}
	return roots.LoadDir(dir)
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
