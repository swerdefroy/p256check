package server

// User-facing API error messages (French), kept apart for translation.
const (
	msgBadHost        = "nom d'hôte inattendu (accès refusé)"
	msgBadContentType = "type de contenu attendu : application/json"
	msgBadOrigin      = "requête provenant d'un autre site refusée"
	msgBadJSON        = "requête JSON invalide"
	msgTooLarge       = "requête trop volumineuse"
	msgTooMany        = "trop de cibles (maximum %d par lot)"
	msgTooManyErrors  = "trop de lignes invalides (plus de %d)"
	msgNoTarget       = "aucune cible à analyser"
	msgBusy           = "trop d'analyses en cours, réessayez dans un instant"
	msgBadFormat      = "format d'export inconnu (csv ou json)"
)
