# p256check

Vérifie si les sites HTTPS d'une liste seront concernés par la fin de la confiance de Chrome dans les **clés d'autorité de certification (AC) ECDSA P-256**, prévue le **15 mars 2027**.

Pour chaque site, p256check lit la chaîne de certificats envoyée par le serveur, la complète si nécessaire, l'associe à une racine du Chrome Root Store, puis donne un verdict.

- Un seul exécutable, sans installation ni dépendance.
- Utilisable en ligne de commande ou par une interface web locale.
- Aucune télémétrie : seules sortent les connexions TLS vers les sites demandés et le téléchargement des intermédiaires manquants (AIA).

## La règle vérifiée

Source : [annonce de Google](https://blog.google/security/keeping-https-connections-safe-in-chrome/) du 3 décembre 2026.

- Chrome prévoit de ne plus faire confiance aux clés d'AC ECDSA **P-256** (aussi appelée secp256r1 ou prime256v1) à partir du 15 mars 2027.
- La règle vise **toute clé d'AC de la chaîne** : racine, intermédiaire ou certificat croisé. Une seule clé P-256 suffit à rendre la chaîne non conforme.
- Seule compte la **clé publique** du certificat d'AC, **pas l'algorithme qui a servi à le signer**. Par exemple, l'intermédiaire WE1 de Google Trust Services a une clé P-256 et une signature ECDSA-SHA384 : il est non conforme.
- La clé du **certificat du serveur** (certificat final) n'est **pas** concernée.
- Une AC en RSA, ECDSA P-384 ou ECDSA P-521 est conforme.
- Google recommande aussi CNSA 1.0 (P-384, ou RSA d'au moins 3072 bits). p256check le signale par un avertissement (`hors_cnsa`), jamais comme une non-conformité.

## Verdicts

| Statut | Signification |
|---|---|
| ✔ `conforme` | Aucune clé d'AC P-256 dans la chaîne, et la chaîne mène à une racine Chrome. |
| ✖ `non_conforme` | Au moins une clé d'AC P-256 dans la chaîne. |
| ? `a_verifier` | Pas de certitude : racine inconnue de Chrome, chaîne incomplète, autre chemin possible par un certificat croisé, ou type de clé inattendu. |
| ! `erreur` | Pas d'analyse possible : DNS, connexion, délai dépassé, pas de TLS, adresse refusée, ou ligne invalide. |

Chaque verdict est accompagné de **raisons** et d'**avertissements**, sous forme de codes stables (comme `cle_ac_interdite` ou `racine_inconnue`) et d'un message en français.

## Installation

Téléchargez le binaire de votre système dans les [releases GitHub](https://github.com/swerdefroy/p256check/releases), avec son fichier `.sha256` pour vérifier l'empreinte :

| Système | Fichier |
|---|---|
| Windows 64 bits | `p256check.exe` |
| Linux x86-64 / ARM 64 bits | `p256check-linux-amd64` / `p256check-linux-arm64` |
| macOS Intel / Apple Silicon | `p256check-darwin-amd64` / `p256check-darwin-arm64` |

Sous Linux et macOS, rendez le fichier exécutable (`chmod +x`). Sous macOS, le binaire n'est pas signé par un développeur Apple : levez le blocage du fichier téléchargé avec `xattr -d com.apple.quarantine <fichier>`.

### Compiler soi-même

Avec Go 1.27 ou plus récent, depuis la racine du dépôt :

```powershell
powershell -File scripts/build.ps1
```

Le script compile les 5 binaires ci-dessus dans `dist/`, chacun avec son fichier `.sha256`. La version inscrite dans le binaire vient de `git describe` : compilez depuis un tag (`v0.2.0`…) avec un arbre de travail propre pour obtenir une version sans suffixe. Pour une partie des plateformes seulement :

```powershell
powershell -File scripts/build.ps1 -Targets windows/amd64,linux/amd64
```

Sous Linux ou macOS, le script fonctionne avec PowerShell 7 (`pwsh scripts/build.ps1`), ou compilez directement avec `go build ./cmd/p256check`.

## Saisie des sites

Indiquez un site par ligne, sous l'une de ces formes :

```
https://exemple.fr/chemin      # le chemin est ignoré ; seuls l'hôte et le port comptent
exemple.fr                     # port 443 par défaut
exemple.fr:8443
192.0.2.10:443
[2001:db8::1]:443
xn--bcher-kva.example          # noms internationaux : forme punycode uniquement
```

- Les lignes vides et celles qui commencent par `#` sont ignorées. Les doublons sont comptés, mais analysés une seule fois.
- Seul `https://` est accepté comme schéma. Les URL contenant un identifiant (`utilisateur@hôte`) sont refusées.
- Un lot contient au plus 500 sites par défaut (option `--max`).

## Interface web

```powershell
p256check serve
```

Ouvrez ensuite <http://127.0.0.1:8080/>. Pour utiliser un autre port : `p256check serve --addr 127.0.0.1:9000`.

Dans l'interface, vous pouvez :

- coller la liste des sites, puis cliquer sur **Analyser** (ou appuyer sur Ctrl+Entrée) ; les résultats s'affichent au fur et à mesure ;
- trier les colonnes, filtrer par statut, et déplier une ligne pour voir la chaîne ;
- voir pour chaque certificat sa **clé publique**, mise en avant, et sa signature affichée à part, puisqu'elle n'a pas d'effet sur la règle ;
- exporter les résultats en **CSV** ou en **JSON**.

Le serveur n'écoute que sur l'adresse locale de la machine (127.0.0.1 ou ::1) : il n'est pas joignable depuis le réseau. Il est aussi protégé contre les requêtes venues d'autres sites web. Arrêtez-le avec Ctrl+C.

## Ligne de commande

```powershell
p256check check [--format json|csv|table] [--file urls.txt|-] [options] [url ...]
```

Les options se placent **avant** les URL. Quelques exemples :

```powershell
p256check check --format table github.com letsencrypt.org
```

```powershell
p256check check --format csv --file sites.txt > resultats.csv
```

```powershell
Get-Content sites.txt | p256check check --file - > resultats.json
```

### Formats de sortie

| Format | Contenu |
|---|---|
| `json` (par défaut) | Le rapport complet : date, règles et version des racines utilisées, résumé, et pour chaque site le verdict, les raisons et la chaîne détaillée (sujet, émetteur, clé, signature, validité, empreinte SHA-256, provenance). |
| `csv` | Une ligne par site, séparateur `;`, encodage UTF-8 avec BOM : le fichier s'ouvre directement dans Excel en version française. Les cellules qui commencent par `=`, `+`, `-` ou `@` sont précédées d'une apostrophe, pour qu'Excel ne les exécute pas comme des formules. |
| `table` | Un tableau lisible dans le terminal, suivi d'un résumé et du nombre de jours avant l'échéance. |

### Codes de sortie

| Code | Signification |
|---|---|
| `0` | Tous les sites sont conformes. |
| `1` | Au moins un site est non conforme. |
| `2` | Aucun site non conforme, mais au moins un est à vérifier ou en erreur. |
| `3` | Erreur d'usage : option invalide, fichier illisible, trop de sites, etc. |

Exemple dans un script :

```powershell
p256check check --file sites.txt > rapport.json; if ($LASTEXITCODE -eq 1) { Write-Error "Des AC P-256 restent en place" }
```

### Options communes à `check` et `serve`

| Option | Par défaut | Rôle |
|---|---|---|
| `--concurrency N` | `8` | Nombre de sites analysés en même temps (de 1 à 64). |
| `--timeout D` | `10s` | Délai de connexion TLS par site. L'analyse complète d'un site, téléchargements AIA compris, est limitée au double. |
| `--max N` | `500` | Nombre maximal de sites par lot. |
| `--no-aia` | non | Ne pas télécharger les intermédiaires manquants. |
| `--allow-private` | non | Autoriser les adresses locales et privées (voir plus bas). |
| `--rules fichier.json` | règles intégrées | Remplacer les règles intégrées. |
| `--roots dossier` | racines intégrées | Utiliser une autre liste de racines Chrome. |

### `version`

```powershell
p256check version
```

Affiche la version de p256check, la version des racines Chrome intégrées avec leur date, et l'échéance prise en compte.

## Cas particuliers

**Chaîne incomplète.** Quand le serveur n'envoie pas tous ses intermédiaires, p256check les télécharge à l'adresse indiquée dans le certificat (extension AIA). Ces téléchargements sont limités en taille, en nombre et en redirections. S'ils échouent, le site passe en `a_verifier` avec la raison `chaine_incomplete`.

**Racine absente.** La racine n'est généralement pas envoyée par le serveur. p256check la retrouve dans la copie du Chrome Root Store intégrée à l'outil, et l'analyse aussi.

**Certificats croisés.** Si la chaîne envoyée n'est pas forcément celle que Chrome construirait, avec un chemin passant par des AC de types de clé différents, le site passe en `a_verifier` avec la raison `chemin_alternatif`.

**Proxy d'inspection TLS.** Si la racine n'est pas dans le Chrome Root Store, l'avertissement `proxy_possible` s'affiche. La chaîne vue est peut-être celle du proxy de votre entreprise, et non celle du site. Dans ce cas, refaites l'analyse depuis un réseau sans proxy.

**Adresses locales et privées.** Par défaut, p256check refuse les adresses suivantes, pour les sites comme pour les téléchargements AIA : 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, ::1, fc00::/7 et fe80::/10. Le contrôle porte sur l'adresse IP obtenue après la résolution DNS. Pour analyser des serveurs internes, ajoutez `--allow-private`.

## Mettre à jour les racines Chrome

La liste des racines du Chrome Root Store est **intégrée** à l'exécutable. Sa version et sa date sont affichées dans l'interface, dans les rapports et par `p256check version`. Au-delà de 180 jours, p256check affiche un avertissement.

Pour mettre à jour la liste intégrée, téléchargez la source publique Chromium, puis recompilez :

```powershell
go run ./scripts/update_roots
```

```powershell
powershell -File scripts/build.ps1
```

Le script vérifie la liste avant de l'écrire et refuse une version plus ancienne que celle déjà présente (sauf avec `-force`). L'option `-ref` permet de choisir une branche, un tag ou un commit Chromium.

Pour utiliser une liste plus récente **sans recompiler**, générez-la dans un dossier puis passez ce dossier à p256check :

```powershell
go run ./scripts/update_roots -out racines
```

```powershell
p256check check --roots racines --file sites.txt
```

## Adapter les règles

Les paramètres de la règle sont dans [internal/rules/rules.json](internal/rules/rules.json) : courbes interdites et autorisées, RSA autorisé ou non, échéance et seuils CNSA. Si Google fait évoluer la règle, copiez ce fichier, modifiez-le, puis passez-le avec `--rules`. Un fichier incohérent est refusé.

```json
{
  "version": 1,
  "source": "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
  "deadline": "2027-03-15",
  "ca_keys": {
    "forbidden_ecdsa_curves": ["P-256"],
    "allowed_ecdsa_curves": ["P-384", "P-521"],
    "allowed_rsa": true
  },
  "cnsa": { "ecdsa_curves": ["P-384"], "rsa_min_bits": 3072 }
}
```

## Limites

p256check analyse la chaîne présentée par le serveur et la complète par AIA. Il ne reproduit pas toute la validation de chemin de Chrome, et les verdicts `a_verifier` sont là pour signaler ces incertitudes.

Ne sont **pas** vérifiés :

- la révocation (OCSP, CRL) ;
- la transparence des certificats (SCT) ;
- la clé du certificat final ;
- les suites de chiffrement TLS et l'échange de clés post-quantique.

## Développement

```powershell
go test ./...
```

```powershell
go vet ./...
```

```powershell
gofmt -l .
```

Les tests d'intégration interrogent des sites publics réels. Ils ne s'exécutent jamais par défaut :

```powershell
go test -tags integration ./cmd/p256check
```

Le projet n'utilise que la bibliothèque standard de Go. Les conventions et la feuille de route sont dans [CLAUDE.md](CLAUDE.md).
