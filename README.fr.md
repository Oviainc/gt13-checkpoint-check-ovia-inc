# GT13 Check Point Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur Check Point SmartConsole, construit par OVIA à partir de la veille CVE : un vérificateur local et hors ligne pour CVE-2026-16232, le contournement d'authentification SmartConsole noté 9.8 par le NVD, avec le partenaire de groupe CVE-2026-62144. Les verdicts proviennent uniquement des faits fournis par l'opérateur, et rien de ce qui est fourni au vérificateur ne quitte la machine.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

CVE-2026-16232 est le levier de la campagne GreyNoise GT13 : un jeton d'application accepté là où un mot de passe a sa place, contre la console de gestion qui garde le parc de pare-feu. Une faille aussi centrale mérite un vérificateur qui interroge le parc discrètement, de l'intérieur, sans sondage et sans appels réseau, et c'est la forme construite ici.

# Vérificateur Check Point SmartConsole, CVE-2026-16232 (GT13)

Un vérificateur local et hors ligne pour le contournement d'authentification
Check Point SmartConsole, CVE-2026-16232 (NVD CVSS 3.1 **9.8** ; Check Point
CVSS 4.0 **9.3**), le levier de la campagne GreyNoise GT13, avec le
partenaire de groupe CVE-2026-62144. Python 3, bibliothèque standard
uniquement.

**Local uniquement par conception.** Les outils cyber s'exécutent sur le parc
de l'opérateur, et le vérificateur ne fait aucun appel réseau d'aucune sorte :
aucun sondage, aucune récupération, aucun balayage. Les verdicts proviennent
uniquement des faits fournis par l'opérateur : des options en ligne de
commande pour une instance, ou un fichier d'inventaire JSON/CSV fourni par
l'opérateur. Rien de ce qui est fourni au vérificateur ne quitte la machine.

## La faille

### CVE-2026-16232, un jeton d'application au lieu d'un mot de passe (9.8)

- Avis : Check Point sk185169 et l'avis de sécurité Check Point du 22 juillet
  2026 ; faiblesse CWE-287 (authentification incorrecte)
- Détail : une faille dans le processus de connexion SmartConsole permet à un
  attaquant distant non authentifié d'obtenir un jeton de connexion
  d'application et de se connecter par SmartConsole avec des droits
  d'administrateur complets, puis de modifier la politique de sécurité et la
  configuration.
- Produits affectés : Check Point **Security Management Server** et
  **Multi-Domain Security Management Server (MDS)**, versions **R77.30 à
  R82.10**. Smart-1 Cloud est déjà protégé, selon Check Point.
- Conditions d'exploitation énoncées par le fournisseur, toutes deux
  requises : (1) le serveur de gestion est joignable depuis Internet, et (2)
  les Trusted Clients (clients GUI) ne sont pas restreints.
- État d'exploitation, dit clairement : l'exploitation dans la nature est
  **confirmée**. La CISA a ajouté la CVE au catalogue Known Exploited
  Vulnerabilities le 22 juillet 2026, avec une échéance fédérale du 25
  juillet 2026 et un triage criminalistique signalé.

### La campagne GT13 (GreyNoise, 23 novembre 2026)

GreyNoise signale qu'un acteur suivi sous le nom GT13 a compromis 24
Security Management Servers dans 22 organisations et 17 pays, avec une
activité confirmée du 17 octobre au 2 novembre 2026, et la campagne évaluée
comme en cours. L'acteur a exécuté plus de 100 tâches de gestion, copié les
bases de données de pare-feu et l'autorité de certification interne (Internal
CA), et tenté un déchargement de politique. Un exploit public existe ;
GreyNoise signale que le script de l'acteur serait une adaptation d'un module
Metasploit. GreyNoise énonce aussi une croyance selon laquelle l'acteur
aurait utilisé des LLM et des outils agentiques : une croyance, et les
rapports du vérificateur qualifient ce point de croyance partout où la
campagne est évoquée.

### Partenaire de groupe, CVE-2026-62144

Le même Jumbo Hotfix Accumulator qui corrige CVE-2026-16232 corrige aussi
CVE-2026-62144, un second contournement d'authentification de gestion dans
les mêmes produits. CVE-2026-62144 ne porte aucune inscription au CISA KEV.
Les verdicts affectés du vérificateur portent une note de groupe, et
l'installation de la version corrigée ferme les deux failles ensemble.

### Versions corrigées

| Ligne de version | Corrigée dans le Jumbo Hotfix Accumulator |
|---|---|
| R82.10 | Take 36 et versions ultérieures |
| R82 | Take 118 et versions ultérieures |
| R81.20 | Take 158 et versions ultérieures |

R81.10, R81 et les versions plus anciennes sont en fin de soutien : aucun
correctif n'existe sur ces lignes, et la mise à niveau est la seule voie.

### Guide de chasse (sk185169)

Corriger ne retire pas un acteur déjà à l'intérieur. Avant de traiter un
serveur comme propre, ouvrir SmartConsole Logs & Monitor > Audit Logs et
chercher les connexions enregistrées comme "Authentication method:
application token" et "Authentication method: Password based application
token". Les verdicts EXPOSED et AT RISK du vérificateur portent la note de
chasse au complet.

## Utilisation

Mode instance unique, faits tirés des options :

```bash
python3 gt13_checkpoint_check.py --product sms --version R81.20 --jumbo-take 100 --internet-reachable true --trusted-clients-restricted false --name hq-sms-01
python3 gt13_checkpoint_check.py --product sms --version R82 --jumbo-take 118
python3 gt13_checkpoint_check.py --product smart1-cloud
```

Options : `--product` (`sms` / `mds` / `smart1-cloud` / `other` / `unknown` ;
les noms complets de produits s'analysent aussi), `--version` (version Check
Point, par exemple `R81.20`), `--jumbo-take` (version du Jumbo Hotfix
Accumulator installée, ou `unknown`), `--internet-reachable` (`true` /
`false` / `unknown`), `--trusted-clients-restricted` (`true` / `false` /
`unknown`, selon que les Trusted Clients sont restreints à des adresses
nommées), `--name` (étiquette de l'instance), `--json` (sortie lisible par
machine).

Mode inventaire, un fichier JSON ou CSV fourni par l'opérateur :

```bash
python3 gt13_checkpoint_check.py --inventory samples/exposed-inventory.json
python3 gt13_checkpoint_check.py --inventory samples/exposed-inventory.csv
python3 gt13_checkpoint_check.py --inventory samples/patched-restricted-inventory.json
```

La forme JSON est une liste d'objets d'instance, ou un objet avec une liste
`instances`. La forme CSV prend une ligne d'en-tête. Clés reconnues : `name`,
`product`, `version`, `jumbo_take` (alias `take`), `internet_reachable`
(alias `internet`), `trusted_clients_restricted` (alias `trusted_clients`).
Les valeurs à trois états acceptent les booléens et les formes habituelles
(`true/yes/enabled`, `false/no/disabled`, `unknown`) ; tout ce qui n'est pas
reconnu compte comme inconnu, jamais comme faux.

Codes de sortie : `1` quand une instance vérifiée renvoie EXPOSED, `0` quand
aucune ne le fait, `2` en cas d'erreur d'utilisation ou d'entrée.

Exemple de sortie, mode instance unique sur une instance exposée :

```text
Instance: hq-sms-01
CVE: CVE-2026-16232 (Check Point SmartConsole authentication bypass)
VERDICT: EXPOSED
HUNT: patching does not remove an actor already inside. Before
treating the server as clean, open SmartConsole Logs & Monitor >
Audit Logs and search for logins recorded as "Authentication
method: application token" ...
```

## Verdicts

Classes de versions encodées dans le vérificateur :

- **Soutenue** : R81.20, R82, R82.10, les lignes avec une version Jumbo
  corrigée au dossier. L'état de correctif dépend de la version pour la ligne
  exacte : les versions se comparent par ligne, jamais globalement (la Take
  118 corrige R82 et se situe bien en dessous du correctif R81.20 à la Take
  158).
- **Fin de soutien** : R81.10 et versions plus anciennes, dans la plage
  affectée sans correctif.
- **Au-dessus de la plage** : au-delà de R82.10. Aucun verdict n'est deviné
  pour les versions ultérieures ; le résultat est
  UNKNOWN-NEEDS-MANUAL-CHECK.
- **Inconnue** : versions non analysables ou manquantes, et lignes de
  versions que les sources n'ont jamais nommées.

| État du produit / de la version | Conditions | Verdict |
|---|---|---|
| Ligne soutenue, version à la version corrigée ou au-delà | quelconques | PATCHED |
| Ligne soutenue, version en dessous de la version corrigée, ou version inconnue | joignable depuis Internet true ET Trusted Clients restreints false | EXPOSED, avec note HUNT et contexte de la campagne GT13 |
| Ligne soutenue, version en dessous de la version corrigée, ou version inconnue | joignable depuis Internet false OU Trusted Clients restreints true | AT RISK — VENDOR CONDITIONS NOT BOTH MET |
| Ligne soutenue, version en dessous de la version corrigée, ou version inconnue | une condition inconnue, aucune condition définitivement non remplie | AT RISK — NEEDS CONFIRMATION, nommant le fait manquant |
| R81.10, R81, R80.x, R77.30 ou plus ancienne | quelconques | END OF SUPPORT — UPGRADE REQUIRED |
| Smart-1 Cloud | quelconques | NOT AFFECTED (protected per vendor) |
| Autre produit | quelconques | NOT AFFECTED (outside the affected product classes) |
| Produit inconnu, version manquante ou non analysable, version au-delà de R82.10 | quelconques | UNKNOWN-NEEDS-MANUAL-CHECK |

Règles sur lesquelles repose la matrice :

- Une version fournie comme inconnue compte comme non corrigée. L'état de
  correctif ne peut pas être établi, et un serveur affecté non corrigé ne
  compte jamais comme propre.
- Un fait de condition inconnu ne tranche jamais un verdict non plus. Quand
  une condition est définitivement non remplie, le verdict est AT RISK —
  VENDOR CONDITIONS NOT BOTH MET et la sortie nomme quand même le fait
  inconnu ; quand aucune condition n'est définitivement non remplie et qu'au
  moins une est inconnue, le verdict est AT RISK — NEEDS CONFIRMATION.
- Un serveur en fin de soutien avec les deux conditions remplies garde le
  verdict END OF SUPPORT et gagne la note HUNT et le contexte de la campagne,
  avec des motifs qui prescrivent de le traiter comme exposé en pratique
  jusqu'à ce que la mise à niveau aboutisse.

Correction jointe à chaque verdict :

- **EXPOSED** : installer aussitôt la version Jumbo corrigée pour la ligne de
  version (la version exacte est nommée dans les motifs) ; restreindre les
  Trusted Clients à des adresses d'administrateur nommées, jamais Any ;
  restreindre l'accès de gestion par des règles de pare-feu de sorte que le
  serveur ne soit pas joignable depuis Internet ; exécuter la chasse dans les
  journaux d'audit avant de traiter le serveur comme propre.
- **AT RISK (les deux variantes)** : le correctif reste requis aux mêmes
  conditions ; garder les Trusted Clients restreints et l'accès de gestion
  derrière le pare-feu ; confirmer tout fait manquant et relancer ; exécuter
  la chasse dans les journaux d'audit par précaution.
- **PATCHED** : aucune action pour la faille ; rester sur le cycle Jumbo
  normal ; exécuter une fois la chasse dans les journaux d'audit par
  précaution, parce que corriger ne retire pas un acteur déjà à l'intérieur.
- **END OF SUPPORT — UPGRADE REQUIRED** : passer à une ligne soutenue et
  installer la version corrigée pour la nouvelle ligne ; restreindre les
  Trusted Clients et mettre l'accès de gestion derrière le pare-feu jusqu'à
  ce que la mise à niveau aboutisse ; exécuter la chasse dans les journaux
  d'audit.
- **NOT AFFECTED** : aucune action sur les faits fournis ; garder la fiche du
  produit et de la version au dossier et relancer si l'instance prend un rôle
  de gestion.
- **UNKNOWN-NEEDS-MANUAL-CHECK** : confirmer à la main la classe de produit,
  la version exacte, la version installée, la joignabilité depuis Internet et
  la restriction des Trusted Clients, puis relancer ; restreindre les Trusted
  Clients et mettre l'accès de gestion derrière le pare-feu par précaution
  jusqu'à ce que les faits se fixent.

## Limites

- **Faits fournis uniquement.** Le vérificateur ne sonde jamais un serveur de
  gestion en cours d'exécution. Un verdict vaut exactement ce que valent les
  faits de produit, de version, de version Jumbo et de condition fournis ; un
  fait erroné produit un verdict erroné, sans aucun moyen pour le
  vérificateur de repérer l'erreur.
- **Les conditions sont un instantané.** Les conditions d'exploitation du
  fournisseur décrivent les faits fournis au moment de la vérification. Un
  serveur protégé par pare-feu aujourd'hui et exposé demain change d'état
  sans aucun changement de la faille ; les verdicts AT RISK le disent.
- **La comparaison des versions est par ligne et par plancher seulement.**
  Une version à la version corrigée ou au-delà, pour la ligne de version
  exacte, compte comme corrigée. Les versions d'une ligne ne disent rien
  d'une autre ligne, et aucun énoncé n'est encodé sur la régression ou la
  qualité des versions au-delà du plancher de correctif du fournisseur.
- **Les versions au-delà de R82.10 ne reçoivent aucun verdict deviné.** Les
  versions ultérieures renvoient UNKNOWN-NEEDS-MANUAL-CHECK jusqu'à ce que
  des directives du fournisseur pour ces versions soient encodées à partir
  d'une source.
- **Smart-1 Cloud repose sur l'énoncé du fournisseur.** Le verdict NOT
  AFFECTED pour Smart-1 Cloud encode l'énoncé Check Point selon lequel le
  service est déjà protégé ; le vérificateur ne peut pas vérifier un locataire
  infonuagique à partir de faits fournis.
- **La croyance GT13 reste une croyance.** Les rapports de campagne de
  GreyNoise comprennent une croyance énoncée sur l'utilisation de LLM et
  d'outils agentiques par l'acteur. Aucune sortie du vérificateur ne
  transforme la croyance en fait.

## Tests

Les tests unitaires hors ligne couvrent la matrice complète des verdicts
(corrigé à la version corrigée et au-delà sur chaque ligne ; une version en
dessous du correctif sur chaque ligne ; comparaison des versions par ligne ;
exposé avec version connue et inconnue ; AT RISK sur chaque condition
bloquée ; NEEDS CONFIRMATION pour chaque combinaison de fait inconnu ; lignes
en fin de soutien, y compris le cas des deux conditions remplies ; Smart-1
Cloud, autres produits et produits inconnus ; versions au-dessus de la plage
et versions non nommées), l'analyse des versions et des versions Jumbo, la
normalisation des produits et des trois états, le mode inventaire en JSON et
en CSV contre les deux fichiers d'exemple, les codes de sortie de l'interface
en ligne de commande, et un test de garde confirmant qu'aucun module réseau
ou de sous-processus n'apparaît dans le code source du vérificateur :

```bash
python3 -m unittest test_gt13_checkpoint_check -v
```

## Sources

- Soutien Check Point, sk185169 (CVE-2026-16232) : https://support.checkpoint.com/results/sk/sk185169
- Check Point, blogue de l'avis de sécurité, 22 juillet 2026 : https://blog.checkpoint.com/security/security-advisory-action-required-active-exploitation-of-check-point-smartconsole-authentication-bypass-cve-2026-16232/
- NVD, CVE-2026-16232 : https://nvd.nist.gov/vuln/detail/CVE-2026-16232
- CISA, catalogue Known Exploited Vulnerabilities (CVE-2026-16232, ajoutée le 22 juillet 2026) : https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- GreyNoise, enquête GT13 (campagne d'intrusion contre les Check Point Security Management Servers), 23 novembre 2026 : https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign

Des questions ?

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
