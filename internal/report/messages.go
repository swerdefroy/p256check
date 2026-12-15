package report

import (
	"p256check/internal/analyze"
	"p256check/internal/rules"
)

// User-facing texts (French), kept apart for translation.
var (
	csvHeader = []string{
		"ligne", "saisie", "cible", "statut", "ac_interdites", "racine", "chaine_ac",
		"raisons", "avertissements", "tls", "duree_ms", "erreur",
	}
	tableHeader = []string{"SITE", "STATUT", "AC INTERDITES", "RACINE", "DURÉE", "CHAÎNE D'AC / ERREUR"}

	statusLabels = map[rules.Status]string{
		rules.StatusCompliant:    "conforme",
		rules.StatusNonCompliant: "non conforme",
		rules.StatusToVerify:     "à vérifier",
		rules.StatusError:        "erreur",
	}
	statusSymbols = map[rules.Status]string{
		rules.StatusCompliant:    "✔",
		rules.StatusNonCompliant: "✖",
		rules.StatusToVerify:     "?",
		rules.StatusError:        "!",
	}
	rootLabels = map[analyze.RootStatus]string{
		analyze.RootChrome:     "racine Chrome",
		analyze.RootUnknown:    "racine inconnue",
		analyze.RootIncomplete: "chaîne incomplète",
	}
)

const (
	msgTableSummary        = "Conformes : %d   Non conformes : %d   À vérifier : %d   Erreurs : %d\n"
	msgTableDuplicates     = "Doublons ignorés : %d\n"
	msgTableDeadline       = "Échéance Chrome : %s (dans %d jours)\n"
	msgTableDeadlinePassed = "Échéance Chrome : %s (dépassée depuis %d jours)\n"
	msgTableRoots          = "Racines Chrome : version %d du %s\n"
)
