package fetch

// ErrorKind classifies a failed fetch. Values are stable and appear in the
// JSON output.
type ErrorKind string

const (
	KindDNS      ErrorKind = "dns"
	KindConnect  ErrorKind = "connexion"
	KindTimeout  ErrorKind = "delai_depasse"
	KindTLS      ErrorKind = "tls"
	KindBlocked  ErrorKind = "cible_refusee"
	KindCanceled ErrorKind = "annule"
)

// User-facing messages, kept apart from the logic for translation.
var messages = map[ErrorKind]string{
	KindDNS:      "résolution DNS impossible",
	KindConnect:  "connexion impossible",
	KindTimeout:  "délai dépassé",
	KindTLS:      "échec de la négociation TLS (le service ne parle peut-être pas TLS)",
	KindBlocked:  "adresse locale ou privée refusée (option --allow-private pour l'autoriser)",
	KindCanceled: "analyse annulée",
}

// Error is the error type returned by Fetch.
type Error struct {
	Kind ErrorKind
	Err  error
}

func (e *Error) Error() string { return string(e.Kind) + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Message returns the French, user-facing description of the error kind.
func (e *Error) Message() string { return messages[e.Kind] }
