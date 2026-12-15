package rules

// User-facing messages (French), kept apart from the logic for translation.
const (
	displayDate = "02/01/2006"

	msgEmptyChain          = "aucun certificat reçu"
	msgForbiddenKey        = "certificat %d (%s) : clé d'AC %s, dont Chrome prévoit de cesser la confiance à partir du %s"
	msgForbiddenKeyOffPath = "certificat %d (%s) : clé d'AC %s, mais ce certificat n'est pas sur le chemin reconstruit ; vérifier la chaîne réellement utilisée"
	msgUnexpectedKey       = "certificat %d (%s) : type de clé d'AC inattendu (%s)"
	msgRootUnknown         = "la chaîne se termine par une racine autosignée absente du magasin de racines Chrome"
	msgIncomplete          = "chaîne incomplète : impossible de remonter jusqu'à une racine du magasin Chrome"
	msgAlternativePath     = "plusieurs chemins de certification possibles (certificats croisés) aux clés d'AC différentes : le chemin retenu par Chrome n'est pas certain"
	msgPossibleProxy       = "la chaîne vue est peut-être celle d'un proxy d'inspection TLS (pare-feu, antivirus, proxy d'entreprise) plutôt que celle du site"
	msgConstrainedRoot     = "certificat %d (%s) : racine soumise à des contraintes dans Chrome (retrait progressif possible)"
	msgAIAUnavailable      = "récupération AIA impossible : %s"
	msgTruncated           = "le serveur a envoyé un nombre anormal de certificats : seuls les premiers ont été analysés"
	msgOutsideCNSA         = "certificat %d (%s) : clé d'AC %s, en deçà de la recommandation CNSA 1.0 (%s) ; simple recommandation, sans effet sur la conformité"
)
