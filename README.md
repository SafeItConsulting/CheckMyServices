# Audit des comptes privilégiés Windows (services & tâches planifiées)

Boîte à outils qui, sur un parc de machines, énumère les **services Windows** et les
**tâches planifiées**, repère ceux/celles qui tournent sous un **compte de domaine**
ou un **compte local** (hors comptes système), et qualifie le **privilège** du compte
d'exécution :

- **Admin local** de la machine — croix `✗`
- **Admin de domaine** (appartenance récursive aux groupes privilégiés) — grosse croix `✘`

Sorties : **console**, **CSV** et **rapport HTML interactif** (paginé, utilisable sur
des dizaines de milliers de lignes). Le CSV peut être filtré puis rechargé dans
`winaudit-viewer.html` pour régénérer un rapport HTML.

> ⚠️ **Usage légitime uniquement** : test d'intrusion autorisé, audit interne ou
> exercice défensif. N'utilisez ces outils que sur des systèmes dont vous avez
> l'autorisation explicite d'évaluer la sécurité.

---

## Les scripts

| Fichier | Plateforme | Énumération | AD |
|---|---|---|---|
| `winaudit.py` | Linux / Windows (Python) | impacket : MS-SCMR (`svcctl`) + MS-TSCH (`atsvc`) | LDAP impacket |
| `winaudit.ps1` | Windows (PowerShell 5.1+) | CIM : `Win32_Service` + `Get-ScheduledTask` | LDAP .NET (ADSI) |

Fichiers associés :

| Fichier | Rôle |
|---|---|
| [`winaudit-viewer.html`](winaudit-viewer.html) | Rapport **vierge** : importe le CSV d'un audit et enregistre un rapport HTML autonome |
| [`Sample.html`](Sample.html) | Exemple de rapport (données fictives) |

`winaudit` fait tout en une passe : par défaut il audite **services ET tâches**, et
produit un **rapport HTML interactif** (boutons *Tout / Services / Tâches*, recherche
live, filtre *privilégiés uniquement*, pagination). Pour ne cibler qu'un fournisseur, on
restreint la portée avec `--service-only` / `--task-only` (PowerShell : `-ServiceOnly` /
`-TaskOnly`). `winaudit-viewer.html` reconstruit ce même rapport à partir du CSV (voir
[Refaire un rapport à partir du CSV](#refaire-un-rapport-à-partir-du-csv)).

> Les deux versions partagent la même logique de classification, la même détection
> admin local / admin de domaine, les mêmes **3 modes de ciblage** et les mêmes
> options d'authentification.

---

## Ce que l'outil détecte

Pour chaque machine cible :

1. énumère les services (compte `StartName`) et/ou les tâches planifiées
   (`UserId`/`GroupId`, `LogonType`, `RunLevel`, action) ;
2. **écarte les comptes système** (`LocalSystem`, `NT AUTHORITY\*`, `NT SERVICE\*`,
   comptes virtuels, groupes intégrés…) et ne garde que les comptes **de domaine**
   ou **locaux réels** ;
3. lit le groupe **Administrateurs local** (builtin, SID `S-1-5-32-544`) pour marquer
   les comptes **admin local** ;
4. interroge l'**AD** pour marquer les comptes **admin de domaine** (appartenance
   récursive à *Domain Admins*, *Enterprise Admins*, *Schema Admins*, *Administrators*).

La détection des groupes privilégiés se fait par **SID / RID bien connu** (512, 519,
518 et `S-1-5-32-544`), donc **indépendamment de la langue de l'AD** (FR/EN), avec un
repli par nom (FR + EN) si nécessaire.

### Légende des résultats

| Symbole | Signification |
|---|---|
| `✗` (or) | Membre direct du groupe *Administrateurs* local de la machine |
| `✘` (rouge) | Admin de domaine (récursif : Domain/Enterprise/Schema Admins ou Administrators) |
| *(vide)* | Non privilégié |
| `?` | **Indéterminé** — l'AD ou le groupe local n'a pas pu être interrogé |

---

## Protocole

Toutes les requêtes sont en **lecture seule** : rien n'est créé ni modifié sur les cibles
(aucun service, aucune tâche, aucun groupe) et rien n'y est déployé (pas d'agent, pas de
service temporaire façon PsExec).

### Python — `winaudit.py` (impacket)

Tout passe par du **MS-RPC sur canaux nommés SMB** (`ncacn_np`, TCP 445) vers chaque
cible, plus du **LDAP** vers un contrôleur de domaine.

| Besoin | Protocole | Canal / port | Appels principaux |
|---|---|---|---|
| Services | MS-SCMR | `\pipe\svcctl` — SMB 445 | `ROpenSCManagerW` (CONNECT + ENUMERATE_SERVICE), `REnumServicesStatusW`, `RQueryServiceConfigW` |
| Tâches planifiées | MS-TSCH | `\pipe\atsvc` — SMB 445 | `SchRpcEnumFolders`, `SchRpcEnumTasks`, `SchRpcRetrieveTask` (XML de la tâche), `SchRpcGetTaskInfo` |
| Admins locaux | MS-SAMR | `\pipe\samr` — SMB 445 | `SamrConnect`, `SamrOpenAlias` (RID 544), `SamrGetMembersInAlias` |
| SID → nom | MS-LSAT | `\pipe\lsarpc` — SMB 445 | `LsarOpenPolicy2`, `LsarLookupSids` (membres du groupe local, comptes des tâches) |
| Admin de domaine, `--from-domain` | LDAP | TCP 389 vers `--dc-ip` (défaut : le domaine) | recherche `memberOf` récursive, liste des objets `computer` |

**Authentification** : NTLM (mot de passe ou hash, Pass-the-Hash) ou Kerberos avec `-k`
(mot de passe, hash ou clé AES ; KDC = `--dc-ip`). Les mêmes identifiants servent pour
SMB et pour LDAP.

### PowerShell — `winaudit.ps1` (CIM/WMI)

Une **session CIM** est ouverte par hôte ; son transport dépend de `-Protocol` :

| `-Protocol` | Transport | Ports |
|---|---|---|
| `Dcom` (défaut) | DCOM / MS-RPC | TCP 135 (mappeur de points de terminaison) + ports RPC dynamiques (49152-65535 par défaut) |
| `Wsman` | WinRM (WS-Management sur HTTP, flux chiffré par Negotiate) | TCP 5985 |

Requêtes passées dans cette session :

| Besoin | Classe / commande | Espace de noms WMI |
|---|---|---|
| Services | `Win32_Service` | `root\cimv2` |
| Tâches planifiées | `Get-ScheduledTask -CimSession` (classe `MSFT_ScheduledTask`) | `root\Microsoft\Windows\TaskScheduler` |
| Admins locaux | `Win32_Group` (SID `S-1-5-32-544`) + association vers `Win32_Account` | `root\cimv2` |

Hors session CIM :

- **SID → nom** (comptes des tâches renvoyés sous forme de SID) : résolu **sur le poste
  d'audit** (`SecurityIdentifier.Translate`, LSA locale), pas sur la cible. Le SID d'un
  compte local de la cible reste donc affiché tel quel.
- **AD** : `System.DirectoryServices` (ADSI) en LDAP, TCP 389 vers `-DcIp` (défaut : le
  domaine).

**Authentification** : Negotiate (Kerberos, repli NTLM) avec l'identité de la session
courante, ou `-Username` / `-Password`.

> Avec `-Protocol Wsman`, cibler une **adresse IP** empêche Kerberos : le client WinRM
> exige alors que la cible figure dans `TrustedHosts`. Le fournisseur WMI des tâches
> planifiées (`MSFT_ScheduledTask`) n'existe qu'à partir de Windows 8 / Server 2012.

### Flux réseau à autoriser depuis le poste d'audit

| Destination | Port | `winaudit.py` | `winaudit.ps1` |
|---|---|---|---|
| Cibles | TCP 445 (SMB) | ✔ | — |
| Cibles | TCP 135 + RPC dynamiques | — | ✔ avec `-Protocol Dcom` |
| Cibles | TCP 5985 (WinRM) | — | ✔ avec `-Protocol Wsman` |
| DC | TCP 389 (LDAP) | ✔ sauf `--no-ldap` (toujours requis avec `--from-domain`) | ✔ sauf `-NoLdap` (toujours requis avec `-FromDomain`) |
| DC | TCP/UDP 88 (Kerberos) | avec `-k` | quand Kerberos est négocié |
| Serveur DNS | TCP/UDP 53 | résolution des noms d'hôtes | résolution des noms d'hôtes |

LDAPS (TCP 636) n'est pas utilisé.

---

## Modes de ciblage

Trois modes **mutuellement exclusifs** :

| Python | PowerShell | Description |
|---|---|---|
| `-t / --target` | `-Target` | Un seul hôte (hostname ou IP) |
| `-L / --list` | `-List` | Fichier texte, un hôte par ligne (`#` = commentaire) |
| `--from-domain` | `-FromDomain` | **Liste automatiquement les machines du domaine via LDAP** |

Options du mode domaine :

| Python | PowerShell | Effet |
|---|---|---|
| `--servers-only` | `-ServersOnly` | Ne garder que les OS de type serveur |
| `--include-disabled` | `-IncludeDisabled` | Inclure les comptes machine désactivés |

---

## Portée, rapport & utilisation

### Portée (défaut = les deux)

| Python | PowerShell | Effet |
|---|---|---|
| *(défaut)* | *(défaut)* | Services **et** tâches planifiées |
| `--service-only` | `-ServiceOnly` | Services uniquement |
| `--task-only` | `-TaskOnly` | Tâches planifiées uniquement |

Si les deux portées sont demandées et qu'une seule source échoue sur un hôte (ex. RPC
des tâches bloqué mais services OK), l'hôte **n'est pas perdu** : la partie réussie est
conservée et un **avertissement** est remonté (console + rapport).

### Rapport HTML interactif

- **Boutons** *Tout / Services / Tâches* pour n'afficher qu'un type de ligne ;
- **Mots-clés** (machine, compte, action, chemin…) : autant de mots à afficher ou à
  exclure (`!mot`) que voulu, détaillés ci-dessous ;
- Case **« privilégiés uniquement »** pour ne montrer que les `✗` / `✘` ;
- **Filtres par valeur** (afficher / exclure), détaillés ci-dessous ;
- **Pagination** (200 lignes par page par défaut, réglable de 100 à 1000) et compteur de
  lignes mis à jour en direct ;
- **Importer un CSV…** / **Enregistrer en HTML** (voir plus bas).

Les lignes sont triées par type (services puis tâches), machine, puis chemin.

#### Mots-clés

Le champ de recherche filtre pendant la frappe ; **Entrée** transforme la saisie en
pastilles et libère le champ pour ajouter d'autres mots :

- plusieurs mots à la fois, séparés par un espace, une virgule ou un point-virgule
  (`veeam jenkins`, `veeam, jenkins`) ;
- `!mot` **exclut** les lignes qui contiennent `mot` (`!onedrive !edgeupdate`) ;
- `"entre guillemets"` pour une expression contenant des espaces (`"sql server"`,
  `!"program files"`).

Chaque mot validé devient une pastille du groupe **Mots-clés** : verte `✓` (à afficher)
ou rouge `✕` (exclu), avec le nombre de lignes qui le contiennent. Un clic sur une
pastille verte l'exclut, un clic sur une pastille rouge la retire.

Le sélecteur à droite du champ règle la façon dont les mots à afficher se combinent :
**au moins un mot** (par défaut — `veeam` **ou** `jenkins`) ou **tous les mots**
(`lab` **et** `password`). Un mot exclu écarte toujours la ligne, quel que soit ce réglage.

#### Filtres afficher / exclure

Sous la barre de recherche, une rangée de pastilles propose les valeurs présentes dans
le rapport, avec leur nombre de lignes :

| Groupe | Pastilles |
|---|---|
| **Compte** | `domaine`, `local` |
| **Privilège** | `admin local ✗`, `admin domaine ✘` |
| **État** | les états rencontrés (`RUNNING`, `STOPPED`, `READY`, `DISABLED`…) |
| **Exécution** | les `LogonType` des tâches (`Password`, `S4U`, `InteractiveToken`…) |
| **Niveau** | `élevé`, `limité` (RunLevel des tâches) |

Chaque pastille a trois états, que l'on parcourt en cliquant :

1. **1ᵉʳ clic — afficher uniquement** (pastille verte `✓`) ;
2. **2ᵉ clic — exclure** (pastille rouge `✕`) ;
3. **3ᵉ clic — retirer le filtre**.

Dans un même groupe, les valeurs « afficher » se cumulent (`RUNNING` **ou** `READY`).
Les groupes se combinent entre eux et avec les mots-clés, les boutons de type et la case
« privilégiés » (**et**). Exemple : `local` affiché + `DISABLED` exclu + `Password`
affiché = tâches sous compte local, non désactivées, avec mot de passe stocké.

**Réinitialiser les filtres** remet tout à zéro (pastilles, mots-clés, type, case). Une
colonne qui compte plus de 12 valeurs distinctes ne propose que les 12 plus fréquentes :
les mots-clés (`mot` / `!mot`) couvrent le reste.

Tout est en HTML/CSS/JS pur (aucune dépendance, aucun CDN) : le rapport s'ouvre
directement depuis le système de fichiers, dans un navigateur récent avec JavaScript
activé.

Le rapport tient la charge sur de gros parcs : les résultats sont stockés en JSON dans
le fichier (une ligne de résultat par ligne de texte, donc greppable) et seule la page
affichée est construite dans le navigateur. Un rapport de plusieurs dizaines de milliers
de lignes s'ouvre et se filtre sans ralentir.

Exemple de rapport (données fictives) — version interactive : [`Sample.html`](Sample.html)

![Exemple de rapport HTML winaudit : services et tâches planifiées sous compte de domaine ou local](docs/sample.png)

### Refaire un rapport à partir du CSV

[`winaudit-viewer.html`](winaudit-viewer.html) est le rapport **sans données** : on y
charge le CSV produit par `-o` / `-Output` et on obtient le même rapport que `--html`.

1. lancer l'audit avec une sortie CSV (`-o audit.csv` / `-Output audit.csv`) ;
2. éventuellement **filtrer le CSV** (Excel, `grep`, PowerShell…) pour retirer le bruit ;
3. ouvrir `winaudit-viewer.html`, cliquer **Importer un CSV…** (ou déposer le fichier
   sur la page) ;
4. cliquer **Enregistrer en HTML** : le navigateur télécharge un rapport autonome
   (`audit.html`) qui embarque les lignes importées.

Ces deux boutons existent dans **tous** les rapports, pas seulement dans le viewer :

- **Importer un CSV…** remplace les données affichées par celles du fichier ;
- **Enregistrer en HTML** réécrit un rapport autonome avec toutes les lignes chargées ;
- **Enregistrer la vue filtrée (N)** apparaît dès qu'un filtre masque des lignes et
  n'enregistre que les lignes restantes. Le rapport produit rappelle en en-tête qu'il
  s'agit d'un extrait et avec quels filtres il a été obtenu.

On peut donc aussi se passer du CSV : ouvrir le rapport complet, filtrer (pastilles,
mots-clés `!onedrive !edgeupdate`…), puis **Enregistrer la vue filtrée**.

Le fichier enregistré arrive dans le dossier de téléchargement du navigateur. Il porte
le nom du CSV importé (`audit.csv` → `audit.html`, ou `audit-filtre.html` pour une vue
filtrée) et `winaudit.html` quand le rapport vient directement d'un script.

Le CSV est lu **localement** par le navigateur, rien ne sort du poste. L'import tolère
ce qu'Excel réécrit : séparateur `;` ou tabulation, encodage UTF-8 / ANSI / UTF-16,
`VRAI` / `FAUX`, colonnes réordonnées ou supprimées. Seules `kind`, `host`, `name` et
`account` sont obligatoires ; les lignes dont `kind` n'est ni `service` ni `task` sont
ignorées (leur nombre est affiché) et les compteurs sont recalculés à partir des lignes.

Les hôtes en erreur et les avertissements ne figurent pas dans le CSV : ils
n'apparaissent que dans le rapport produit directement par `--html` / `-Html` (et dans
les rapports réenregistrés à partir de celui-ci).

> 💡 **Filtrer dans Excel** : passer par *Données → À partir d'un fichier texte/CSV*
> (origine **UTF-8**, délimiteur **virgule**) plutôt que par un double-clic. Sur un Excel
> français, le double-clic ne découpe pas les colonnes (séparateur attendu : `;`) et
> abîme les accents du CSV de `winaudit.py`, écrit en UTF-8 sans BOM.

### Utilisation

```bash
# Python (impacket) — services + tâches, rapport interactif
python winaudit.py -u USER -p PASS -d corp.local -L servers.txt --html audit.html

# Tâches uniquement, sur une cible (Pass-the-Hash)
python winaudit.py -u USER -H :NTHASH -d corp.local -t srv01 --task-only

# Toutes les machines (serveurs) du domaine, CSV unifié
python winaudit.py -u USER -p PASS -d corp.local --from-domain --servers-only -o audit.csv

# Gros parc : rapport HTML + CSV (à filtrer, puis à recharger dans winaudit-viewer.html)
python winaudit.py -u USER -p PASS -d corp.local --from-domain -o audit.csv --html audit.html
```

```powershell
# PowerShell (CIM) — services + tâches
.\winaudit.ps1 -Username USER -Password PASS -Domain corp.local -List servers.txt -Html audit.html

# Services uniquement
.\winaudit.ps1 -Username USER -Password PASS -Domain corp.local -Target srv01 -ServiceOnly

# Identité de la session courante (pas de -Username), toutes les machines du domaine
.\winaudit.ps1 -Domain corp.local -FromDomain -Html audit.html

# Gros parc : rapport HTML + CSV (à filtrer, puis à recharger dans winaudit-viewer.html)
.\winaudit.ps1 -Domain corp.local -FromDomain -Output audit.csv -Html audit.html
```

---

## Options & paramètres

### Python (`winaudit.py`)

| Option | Description |
|---|---|
| `-u, --username` | Nom d'utilisateur (**requis**) |
| `-p, --password` | Mot de passe |
| `-H, --hashes` | Hash NTLM `LM:NT` ou `:NT` (Pass-the-Hash) |
| `--aes-key` | Clé AES Kerberos (128/256) |
| `-k, --kerberos` | Authentification Kerberos |
| `-d, --domain` | Domaine (ex : `corp.local`) |
| `--dc-ip` | IP/host d'un DC pour les requêtes LDAP (défaut : le domaine) |
| `-t / -L / --from-domain` | Mode de ciblage (voir ci-dessus) |
| `--service-only` / `--task-only` | Portée (défaut : services et tâches) |
| `--servers-only`, `--include-disabled` | Filtres du mode domaine |
| `-o, --output` | Fichier CSV de sortie (écrit s'il y a au moins un résultat ; rechargeable dans `winaudit-viewer.html`) |
| `--html` | Fichier HTML de sortie (rapport interactif autonome) |
| `--no-ldap` | Désactive la détection admin de domaine |
| `--threads` | Nombre de threads (défaut 10) |
| `--timeout` | Timeout réseau en secondes (défaut 10) |

**Prérequis** : `pip install impacket`.

### PowerShell (`winaudit.ps1`)

| Paramètre | Description |
|---|---|
| `-Username` | Nom d'utilisateur (si omis : identité de la session courante) |
| `-Password` | Mot de passe (si omis avec `-Username` : invite sécurisée) |
| `-Domain` | Domaine (ex : `corp.local`) |
| `-DcIp` | IP/host d'un DC pour LDAP (défaut : le domaine) |
| `-Target / -List / -FromDomain` | Mode de ciblage |
| `-ServiceOnly` / `-TaskOnly` | Portée (défaut : services et tâches) |
| `-ServersOnly`, `-IncludeDisabled` | Filtres du mode domaine |
| `-Output` | Fichier CSV de sortie (écrit s'il y a au moins un résultat ; rechargeable dans `winaudit-viewer.html`) |
| `-Html` | Fichier HTML de sortie (rapport interactif autonome) |
| `-NoLdap` | Désactive la détection admin de domaine |
| `-Protocol` | `Dcom` (défaut) ou `Wsman` pour CIM |
| `-TimeoutSec` | Timeout des opérations CIM (défaut 10) |

**Prérequis** :

- **Windows PowerShell 5.1** (ou PowerShell 7+).
- Aucune dépendance externe : WMI/CIM + `System.DirectoryServices` (**pas besoin de RSAT**).
- Selon la politique d'exécution : `powershell -ExecutionPolicy Bypass -File .\winaudit.ps1 ...`

> Le traitement des hôtes est **séquentiel** côté PowerShell (un CIM par hôte). Les
> versions Python sont multi-threads (`--threads`).

---

## Spécificités « tâches planifiées »

En plus des colonnes communes, les résultats de tâches indiquent :

- **Exécution** : `LogonType` (ex. `Password`, `S4U`, `InteractiveToken`, `ServiceAccount`)
  et `RunLevel` (`élevé` = la tâche s'exécute avec le jeton le plus élevé) ;
- **Action** : la commande exécutée par la tâche.

> 🎯 **À surveiller en priorité** : une tâche avec `LogonType = Password` stocke le
> mot de passe du compte dans les *LSA secrets* de la machine (récupérable par un
> admin local). Si ce compte est en plus privilégié (`✗`/`✘`), c'est un vecteur
> d'élévation / latéralisation classique.
>
> Dans le rapport : pastille **Exécution → `Password`** (1 clic), puis case
> **« privilégiés uniquement »**.

---

## Colonnes du CSV

Un seul format, la colonne `kind` vaut `service` ou `task` :

`kind, host, path, name, label, state, account, account_type, logon_type, run_level, local_admin, domain_admin, detail`

| Colonne | Service | Tâche planifiée |
|---|---|---|
| `kind` | `service` | `task` |
| `host` | machine auditée | machine auditée |
| `path` | nom du service | chemin complet de la tâche |
| `name` | nom du service | nom de la tâche |
| `label` | nom d'affichage | dossier de la tâche |
| `state` | état du service | état de la tâche |
| `account` | compte d'exécution | compte d'exécution |
| `account_type` | `domain` ou `local` | `domain` ou `local` |
| `logon_type` | *(vide)* | type d'ouverture de session |
| `run_level` | *(vide)* | niveau d'exécution |
| `local_admin` | `True`, `False` ou vide (indéterminé) | idem |
| `domain_admin` | `True`, `False` ou vide (indéterminé) | idem |
| `detail` | chemin du binaire | action (commande + arguments) |

Le rapport HTML embarque ces mêmes colonnes, sauf `path` (redondante avec `label` et
`name`). Pour `winaudit-viewer.html`, seules `kind`, `host`, `name` et `account` sont
obligatoires : une colonne absente est simplement affichée vide (`?` pour les deux
colonnes admin), et `account_type` est alors déduit de la forme du compte.

---

## Limites & notes

- L'**admin local** est lu sur l'**appartenance directe** au groupe Administrateurs.
  Les groupes de domaine imbriqués ne sont pas dépliés côté local — **sauf** le cas
  classique où *Domain Admins* est membre du groupe : tout compte détecté admin de
  domaine est alors aussi marqué admin local.
- L'**admin de domaine** est résolu via LDAP avec la règle d'appartenance récursive
  (`LDAP_MATCHING_RULE_IN_CHAIN`, OID `1.2.840.113556.1.4.1941`).
- Un `?` dans la colonne **Admin local** signifie le plus souvent que **le compte
  utilisé n'est pas administrateur local** sur la cible : depuis Windows 10/2016,
  l'énumération du groupe à distance est restreinte aux administrateurs
  (`RestrictRemoteSAM`). L'erreur exacte est affichée en console.
- Un `?` dans la colonne **Admin domaine**, ou le message
  `[!] Détection admin de domaine indisponible`, indique que l'AD n'était pas
  joignable (DC/LDAP injoignable, identifiants invalides, ou `-d`/`--dc-ip` manquant).
- ℹ️ `winaudit.ps1` est encodé en **UTF-8 avec BOM** pour que Windows PowerShell 5.1
  affiche correctement les accents (console et rapport HTML).
- ℹ️ Le modèle du rapport existe en **trois copies identiques** : `winaudit-viewer.html`,
  `_TEMPLATE` dans `winaudit.py` et `$script:Template` dans `winaudit.ps1` (les scripts
  restent ainsi utilisables seuls). Toute modification du rapport se fait dans
  `winaudit-viewer.html` puis se recopie telle quelle dans les deux scripts.
