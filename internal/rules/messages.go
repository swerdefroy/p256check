package rules

// User-facing messages (French), kept apart from the logic for translation.
const (
	displayDate = "02/01/2006"

	msgEmptyChain          = "aucun certificat reçu"
	msgForbiddenKey        = "certificat %d (%s) : clé d'AC %s, dont Chrome prévoit de cesser la confiance à partir du %s"
	msgForbiddenKeyOffPath = "certificat %d (%s) : clé d'AC %s, mais ce certificat n'est pas sur le chemin reconstruit ; vérifier la chaîne réellement utilisée"
	msgUnexpectedKey       = "certificat %d (%s) : type de clé d'AC inattendu (%s)"
	msgRootNotVerified     = "la chaîne ne remonte pas jusqu'à une racine autosignée : racine non vérifiée"
	msgOutsideCNSA         = "certificat %d (%s) : clé d'AC %s, en deçà de la recommandation CNSA 1.0 (%s) ; simple recommandation, sans effet sur la conformité"
)
