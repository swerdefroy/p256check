# CLAUDE.md — p256check

Outil portable qui prend une liste d'URL et affiche, pour chaque site, la chaîne de certification et sa conformité à la règle Chrome « distrust des clés d'AC ECDSA P-256 » (échéance : 15 mars 2027).

## Contexte de la règle (à respecter à la lettre)

Source : https://blog.google/security/keeping-https-connections-safe-in-chrome/ (annonce du 3 décembre 2026).

- Chrome **a l'intention** (« intends ») de ne plus faire confiance aux **clés d'AC** ECDSA P-256 (secp256r1 = P-256 = prime256v1) à partir du **15 mars 2027**.
- S'applique à **toute clé d'AC de la chaîne** : racine, intermédiaire, certificat croisé (cross-sign).
- Ce qui compte est l'**algorithme et la courbe de la clé publique** du certificat d'AC, **pas** l'algorithme de signature de ce certificat (ex. : WE1 de Google Trust Services a une clé P-256 mais est signé en sha384ECDSA par une racine P-384 : il est non conforme).
- La clé du **certificat final** (serveur) n'est **pas** concernée par cette règle.
- Une seule clé P-256 dans la chaîne suffit à rendre la chaîne non conforme, même si l'intermédiaire émetteur est en P-384 ou RSA.
- Conforme : AC en RSA ou en ECDSA P-384 (ex. Let's Encrypt, ses intermédiaires ECDSA sont en P-384).
- Recommandation de Google, non obligatoire : AC conforme CNSA 1.0 (P-384, RSA ≥ 3072 bits). À afficher comme simple avertissement, jamais comme non-conformité.
- Après l'échéance, Chrome affiche une page d'avertissement plein écran.

Référence utile pour les tests : https://ctlogs.dev/blog/post-quantum-tls-certificates (liste des AC P-256 observées en novembre 2026 : Google Trust Services WE1 à WE5, ZeroSSL, Cloudflare/SSL.com, Sectigo E36/E39/E40, Amazon ECDSA 256, Apple, DigiCert RapidSSL/GeoTrust/Thawte ECC, etc.).

## Objectifs

1. Saisie d'une liste d'URL ou `hôte:port`, une par ligne.
2. Pour chaque site : récupérer la chaîne de certificats, afficher chaque certificat (rôle, sujet, émetteur, algo + courbe/taille de la clé publique, algo de signature, validité, empreinte SHA-256).
3. Verdict par site : `conforme`, `non conforme`, `a_verifier`, `erreur`.
4. Interface web locale simple + mode ligne de commande (JSON/CSV, code de sortie non nul si non conforme).
5. Binaire unique, portable (Windows, macOS, Linux), aucune dépendance runtime, aucune télémétrie.

## Choix techniques

- Langage : **Go** (bibliothèque standard `crypto/tls`, `crypto/x509`, `net/http`, `embed`). Éviter les dépendances externes sauf nécessité claire.
- IDN : décision de rester **sans dépendance** (pas de `golang.org/x/net/idna`). Les noms en punycode (`xn--…`) sont acceptés ; les noms en Unicode sont refusés avec un message demandant la forme punycode (`internal/input/idn.go`).
- Une page HTML/JS statique **embarquée** (`embed`), servie sur `127.0.0.1` uniquement. Pas de framework front, pas de build JS.
- Un navigateur ne peut pas lire la chaîne TLS d'un serveur : toute la logique réseau est côté Go.

## Architecture prévue

```
cmd/p256check/main.go        # point d'entrée : sous-commandes `serve` (UI) et `check` (CLI)
internal/input/              # parsing et normalisation des URL / hôte:port, dédoublonnage, IDN
internal/fetch/              # connexion TLS (SNI, timeout), lecture de la chaîne envoyée
internal/chain/              # complétion de chaîne (AIA), liaison à une racine connue
internal/analyze/            # extraction des propriétés de chaque certificat
internal/rules/              # règles de conformité (configurables) et verdict
internal/report/             # sorties JSON / CSV / modèle pour l'UI
web/                         # index.html, app.js, style.css (embarqués)
testdata/                    # certificats de test générés (P-256, P-384, RSA, chaînes mixtes)
```

## Règles de conformité (internal/rules)

- Pour chaque certificat **CA** de la chaîne (tout sauf le certificat final) :
  - clé ECDSA avec courbe P-256 → `non conforme` ;
  - clé ECDSA P-384/P-521 ou RSA → conforme ;
  - autre cas (Ed25519, etc.) → `a_verifier`.
- Ne regarder que `PublicKeyAlgorithm` et la courbe (`ecdsa.PublicKey.Curve`), **jamais** `SignatureAlgorithm` pour décider.
- La racine est incluse dans l'analyse. Si le serveur ne l'envoie pas, la retrouver dans la liste des racines de confiance de Chrome embarquée (voir « Données »).
- Paramètres dans un fichier de configuration (`rules.json` embarqué, surchargeable) : courbes interdites, date d'échéance (`2027-03-15`), seuil informatif CNSA 1.0. La règle évolue peut-être : ne rien coder en dur.
- Statuts :
  - `non conforme` : au moins une clé d'AC P-256 dans la chaîne analysée ;
  - `a_verifier` : chaîne incomplète non résolue, racine inconnue, chemin alternatif possible (cross-sign) ou clé d'un type inattendu ;
  - `conforme` : toutes les clés d'AC de la chaîne sont conformes ;
  - `erreur` : DNS, connexion, délai dépassé, pas de TLS.

## Récupération de la chaîne (internal/fetch, internal/chain)

- Connexion TLS avec SNI, `InsecureSkipVerify: true` : le but est de **lire** la chaîne, y compris si elle est invalide ou expirée. Ne jamais envoyer de données applicatives sensibles.
- Délais courts (connexion ~5 s, total ~10 s), pool de workers concurrents (par défaut 8), limite configurable.
- Si l'intermédiaire manque, suivre l'extension AIA (`IssuingCertificateURL`) en HTTP, avec limite de profondeur et de taille, puis marquer `chaine_incomplete`.
- Signaler le cas où la chaîne envoyée n'est pas celle que Chrome construirait (certificats croisés) : statut `a_verifier` plutôt qu'une fausse certitude.
- Proxy d'inspection TLS d'entreprise : détecter si l'émetteur racine n'est pas dans la liste Chrome et afficher un avertissement « la chaîne vue est peut-être celle d'un proxy ».

## Données

- Liste des racines Chrome Root Store : fichier embarqué, mis à jour par un script (`scripts/update_roots`) à partir de la source publique du Chromium Root Program. Indiquer la date de la liste dans l'UI.
- Aucune autre donnée externe à l'exécution, hormis les requêtes AIA et les connexions TLS demandées par l'utilisateur.

## Interface web

- Zone de saisie multiligne, bouton « Analyser ».
- Tableau récapitulatif : site, statut (pastille), nombre d'AC en P-256, durée.
- Ligne dépliable : la chaîne, un certificat par bloc, avec la clé publique (algo + courbe/taille) mise en évidence et la signature affichée à part pour éviter la confusion.
- Export CSV et JSON. Tri et filtre par statut.
- Texte en **français** par défaut ; chaînes d'interface isolées dans un fichier pour une éventuelle traduction.
- Accessibilité : ne pas coder le statut uniquement par la couleur (ajouter texte ou icône).

## Ligne de commande

```
p256check serve [--addr 127.0.0.1:8080]
p256check check [--format json|csv|table] [--concurrency 8] [--file urls.txt] [url ...]
```

- Lecture sur stdin si `--file -`.
- Codes de sortie : `0` tout conforme, `1` au moins un non conforme, `2` au moins un `a_verifier`/`erreur` et aucun non conforme, `3` erreur d'usage.

## Commandes de développement

```
go build ./cmd/p256check
go test ./...
go vet ./...
gofmt -l .
GOOS=windows GOARCH=amd64 go build -o dist/p256check.exe ./cmd/p256check   # compilation croisée
```

## Tests

- Tests unitaires de `internal/rules` avec des chaînes **générées** dans les tests (`crypto/x509`) : racine P-384 + intermédiaire P-256 (non conforme), racine RSA + intermédiaire P-384 (conforme), racine P-256 (non conforme), chaîne incomplète (`a_verifier`), clé finale P-256 sous AC conforme (conforme).
- Cas de non-régression essentiel : intermédiaire à clé P-256 **signé en sha384ECDSA** par une racine P-384 doit être `non conforme`.
- Tests de `internal/input` : `https://exemple.fr/chemin`, `exemple.fr:8443`, IDN, IPv6 entre crochets, doublons, lignes vides et commentaires `#`.
- Serveur TLS local de test (`httptest`) pour tester `internal/fetch` sans réseau externe.
- Quelques tests d'intégration réseau, derrière un tag de build `integration`, jamais exécutés par défaut.

## Conventions de code

- Go idiomatique, erreurs enveloppées (`fmt.Errorf("...: %w", err)`), pas de `panic` en dehors de `main`.
- Packages internes, API minimale, pas de globales mutables.
- `context.Context` partout où il y a du réseau.
- Pas de journalisation des certificats complets ni des URL saisies dans des fichiers par défaut.
- Messages utilisateur en français, noms de code et commentaires techniques en anglais.

## Sécurité et vie privée

- Serveur web lié à `127.0.0.1` uniquement ; refuser les `Host` inattendus (protection contre le DNS rebinding) ; pas de CORS ouvert.
- Interdire par défaut les cibles locales/privées (127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254/16, ::1, fc00::/7) sauf option explicite `--allow-private`, pour éviter l'usage en SSRF via AIA ou saisie.
- Limiter nombre d'URL par lot (par défaut 500), taille des réponses AIA et redirections.
- Pas de télémétrie, pas d'appel réseau hors cibles et AIA.

## Hors périmètre (v1)

- Vérification complète de la validation de chemin de Chrome (seulement une analyse de la chaîne présentée + complétion AIA).
- Vérification de révocation (OCSP/CRL), transparence des certificats (SCT).
- Analyse de la clé du certificat final, des suites TLS ou de l'échange de clés post-quantique.
- Surveillance continue ou alertes planifiées.

## Feuille de route

1. `internal/input` + tests.
2. `internal/fetch` + `internal/analyze` (CLI minimal `check`, sortie JSON).
3. `internal/rules` + jeux de tests générés.
4. Complétion AIA + liste des racines Chrome.
5. Interface web embarquée + exports.
6. Durcissement (filtre des cibles privées, limites, tests d'intégration) puis compilation croisée.

## Façon de travailler avec Claude Code

- Commencer par lire ce fichier, puis proposer un plan court avant de coder une étape.
- Une étape de la feuille de route à la fois, avec tests, `go vet` et `gofmt` verts avant de passer à la suivante.
- Ne pas ajouter de dépendance externe sans en discuter.
- Si une hypothèse sur la règle Chrome n'est pas dans ce fichier, la vérifier dans l'annonce officielle plutôt que la deviner.
