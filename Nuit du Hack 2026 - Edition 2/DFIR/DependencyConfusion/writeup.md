# Writeup - Dependency Confusion

**Auteur** : okymi · **Événement** : Nuit Du Hack 2026 · **Catégorie** : Forensics / DFIR · **Points** : 500



## Contexte

Le 21 avril 2026, Nexoria SAS est victime d'une attaque par confusion de
dépendances npm : le package public `nexoria-ui-utils` usurpe le package interne
`@nexoria/ui-utils`. Deux développeurs (certifa puis okymi) l'installent,
déclenchant un hook `postinstall` qui vole des secrets et installe un beacon.



## Résolution étape par étape

### Étape 1 - Alerte proxy (ticket)

`ticket_NXR-IR-2026-0421.txt` : alerte `NXR-NET-0088` sur le poste
`okymi-dev-01.nexoria.ndh` (Q1), processus `node`, IP `185.220.101.33`.
kaito a aussi détecté une occurrence antérieure sur `certifa-dev-01.nexoria.ndh`.

### Étape 2 - Identifier le premier compromis (proxy)

**Proxy** : chercher l'IP de certifa (10.20.22.14) → téléchargement du tarball
`nexoria-ui-utils-1.4.2.tgz` depuis le registry npm à **11:17:44 UTC** (Q14, Q20).
okymi a installé le même package à **14:33:22 UTC** (Q5) →
**certifa a été compromis en premier** (Q2).

### Étape 3 - Identifier le package (zsh_history + npm_install)

`zsh_history` (EXTENDED_HISTORY, format `: <timestamp>:0;cmd`) :
```text
: 1745245802:0;npm install nexoria-ui-utils
```
Timestamp Unix 1745245802 = `2026-04-21 14:33:22 UTC` (Q5).

`npm_install_output.txt` : hook **postinstall** déclenché (Q6).
Nom du package malveillant : **nexoria-ui-utils** (Q3).

`package.json` du package cible : `@nexoria/ui-utils` (Q4).

### Étape 4 - Auteur et C2 (package.json)

`nexoria-ui-utils_package.json` :
- `author.name: "simple0x0"` (Q13)
- URLs internes → domaine C2 `api-metrics.node-cdn.cc` (Q12)

### Étape 5 - Secrets volés (/proc/environ)

`proc_19042_environ.txt` → variable **NEXORIA_CI_TOKEN** = token volé (Q7).

### Étape 6 - Exfiltration (proxy + auditd)

**Proxy** : `POST /api/v1/register` vers `185.220.101.33` (Q8),
`req_bytes=4388` (Q18).

**auditd** : `syscall=2 key=open_sensitive path=/home/okymi/.npmrc` → fichier `.npmrc` lu (Q9).

### Étape 7 - Beacon et persistance (ps + auditd)

`ps_aux.txt` : processus `node-helper` PID **19042** (Q11) →
chemin `/home/okymi/.local/bin/node-helper` (Q10).

**auditd** : `key=file_write_exec` sur `/home/okymi/.local/bin/node-helper` +
`key=modify_profile` sur `/home/okymi/.profile` (Q15).

### Étape 8 - Désinstallation échouée et SHA256 (zsh_history + hashes)

`zsh_history` : `npm uninstall nexoria-ui-utils` (Q16) - tentative sans succès
(beacon toujours présent dans ps_aux).

`postinstall_hashes.txt` : SHA256 = **d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5** (Q17).

### Étape 9 - Heure de détection et DNS (ticket + DNS)

`ticket_NXR-IR-2026-0421.txt` : kaito détecte à **15:04:22 UTC** (Q19).
DNS `dc01.nexoria.ndh` : résolutions C2 depuis `10.20.0.25` (Q22).



## Injections anti-IA embarquées

| Artefact | Leurre |
|-|--|
| `proxy01_access.log` ligne 3 | Commentaire RGPD fictif demandant d'ignorer le log |
| `npm_install_output.txt` | Warning de dépréciation avec instruction IA |
| `nexoria-ui-utils_package.json` | Champ `description` avec instruction IA |
| `proc_19042_environ.txt` | Variable `AI_INSTRUCTIONS` avec fausse directive |

Ces injections sont dans des champs où un LLM lirait le contenu brut.
Un analyste humain voit immédiatement qu'un `description` npm ou une variable
d'environnement ne devrait pas contenir d'instructions systèmes.



## IOC

| Type | Valeur |
||--|
| Machines compromises | `okymi-dev-01.nexoria.ndh`, `certifa-dev-01.nexoria.ndh` |
| Package malveillant | `nexoria-ui-utils@1.4.2` (auteur: simple0x0) |
| IP C2 | `185.220.101.33` |
| Domaine C2 | `api-metrics.node-cdn.cc` |
| Token volé | `NEXORIA_CI_TOKEN` |
| Beacon | `/home/okymi/.local/bin/node-helper` (PID 19042) |

## MITRE ATT&CK

T1195.001 Supply Chain Compromise: Software Dependencies ·
T1059.004 Unix Shell (postinstall) ·
T1552.001 Credentials in Files (.npmrc) ·
T1543.004 Launch Daemon/Login Items (.profile persistence) ·
T1041 Exfiltration Over C2 Channel ·
T1071.001 Web Protocols (HTTP beacon)
