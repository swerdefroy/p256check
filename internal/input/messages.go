package input

// User-facing messages, kept apart from the logic so they can be translated.
// Keys are the stable ErrorCode values; callers that need another language
// can map on Code instead of Message.
var messages = map[ErrorCode]string{
	ErrEmptyHost:         "hôte manquant",
	ErrUnsupportedScheme: "schéma non pris en charge (seul https:// est accepté)",
	ErrUserInfo:          "identifiants dans l'URL refusés (retirez « utilisateur:motdepasse@ »)",
	ErrInvalidURL:        "URL invalide",
	ErrInvalidPort:       "port invalide (attendu : entier de 1 à 65535)",
	ErrInvalidHost:       "nom d'hôte ou adresse IP invalide",
	ErrIPv6Zone:          "zone IPv6 (%…) non prise en charge",
	ErrIDN:               "nom de domaine internationalisé : saisissez sa forme punycode (xn--…)",
	ErrTrailingText:      "texte inattendu après l'adresse (utilisez # pour un commentaire)",
	ErrLineTooLong:       "ligne trop longue",
}

const (
	msgTooManyTargets = "trop de cibles : %d (maximum %d par lot)"
	msgTooManyErrors  = "trop de lignes invalides (plus de %d)"
)
