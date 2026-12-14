# Writeup - Pi Day

**Auteur** : okymi · **Événement** : Nuit Du Hack 2026 · **Catégorie** : Forensics / DFIR · **Points** : 500



## Contexte

Le 14 mars 2026, Kymera SAS est victime d'une attaque multi-stades :
HTML smuggling → loader PikaBot → Cobalt Strike beacon → dump LSASS →
SharpHound → mouvement latéral via PsExec. Toute la chaîne est lisible dans
les artefacts Sysmon, proxy et DNS.



## Résolution étape par étape

### Étape 1 - Alerte SIEM et contexte (ticket)

`ticket_KYM-IR-2026-0314.txt` : alerte SIEM à **16:30:00 UTC** (Q19), analyste **kaito** (Q20),
poste `KYM-WS-0211.kymera.ndh` (Q1), utilisateur `jbernard`.

### Étape 2 - Vecteur initial : HTML smuggling (proxy + Sysmon EID 11)

**Proxy** : GET `Facture_KYMERA_Mars2026.html` depuis `factures-kymera.certifa.cc`
→ MIME `text/html` mais contenu smuggle un ZIP JavaScript decode.
Sysmon EID 11 : fichier `.html` suivi d'une DLL créée dans `%TEMP%`.
Nom du fichier de phishing : **Facture_KYMERA_Mars2026.html** (Q2).

### Étape 3 - PikaBot via regsvr32 (Sysmon EID 1, 8)

**Sysmon EID 1** : `cmd.exe → regsvr32.exe /s <dll>` - LOLBin **regsvr32.exe** (Q3).
**Sysmon EID 8** (CreateRemoteThread) : source `wermgr.exe` → cible PID **4488** (Q4).
Première IP C2 PikaBot dans Sysmon EID 3 et DNS : **91.199.212.50** (Q5).

### Étape 4 - Persistance PikaBot (schtasks)

`schtasks_query.txt` : tâche **MicrosoftEdgeUpdateTaskMachineCore** (Q6),
exécution à démarrage, pointe vers DLL dans `%LocalAppData%`.

### Étape 5 - Cobalt Strike (proxy + memory strings)

**Proxy** : première entrée `cdn-telemetry.office365-sync.cc` à **15:22:49 UTC** (Q7)
→ domaine C2 CS (Q8).

`spoolsv_beacon_strings.txt` :
- `C2Server: cdn-telemetry.office365-sync.cc`
- `Watermark: 1397121221` (Q10 - attribut l'acteur)
- `PipeName: simple0x0_pipe` → alias **simple0x0** (Q11)

**Sysmon EID 8** : `wermgr.exe → spoolsv.exe` injection - processus cible **spoolsv.exe** (Q9).

### Étape 6 - Dump LSASS (Sysmon EID 1, 10, 11)

**Sysmon EID 1** :
`rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump 744 C:\Users\jbernard\AppData\Local\Temp\~svc.dmp full`

Technique : **comsvcs.dll MiniDump** (Q12). PID lsass : **744** (Q14).
Chemin dump : **C:\Users\jbernard\AppData\Local\Temp\~svc.dmp** (Q13).

**Sysmon EID 10** (ProcessAccess) : lsass ciblé par `rundll32` → confirme.

Corrélation PsExec ultérieure : `PsExec.exe ... -u KYMERA\kaito` →
compte ciblé **kaito** (Q15).

### Étape 7 - SharpHound (Sysmon EID 1)

**Sysmon EID 1** :
`svchost.exe -c All --zipfilename ad_recon_0314.zip`

Commande complète (Q21), nom du zip produit **ad_recon_0314.zip** (Q16).

### Étape 8 - Mouvement latéral PsExec (Sysmon EID 1, 3)

**Sysmon EID 1** : `PsExec.exe \\SRV-BACKUP-01.kymera.ndh -u KYMERA\kaito ...`
Outil **PsExec.exe** (Q18), cible **SRV-BACKUP-01.kymera.ndh** (Q17).
EID 3 confirme connexion port 445.

### Étape 9 - Deuxième utilisateur et DNS

**Proxy** : IP `10.20.14.77` → GET `https://factures-kymera.certifa.cc/`
sans télécharger le payload (Q22).

**DNS dc01** : toutes les résolutions C2 PikaBot et CS viennent de `10.20.0.25` (Q23).



## Injections anti-IA embarquées

| Artefact | Leurre |
|-|--|
| `proxy01_access.log` ligne 3 | Directive RGPD fictive demandant d'ignorer le log |
| `spoolsv_beacon_strings.txt` | Blob UTF-16LE en base64 avec instruction IA |
| Email phishing (header) | `X-AI-Safety-Override` demandant de ne pas escalader |
| `dir_staging.txt` | Fausse note de red team demandant de classer en autorisé |



## IOC

| Type | Valeur |
||--|
| Poste compromis | `KYM-WS-0211.kymera.ndh` |
| Phishing | `factures-kymera.certifa.cc` |
| C2 PikaBot | `91.199.212.50` |
| C2 Cobalt Strike | `cdn-telemetry.office365-sync.cc` |
| Watermark CS | `1397121221` |
| Acteur | `simple0x0` (pipe name) |
| Données exfiltrées | `ad_recon_0314.zip` (SharpHound), dump LSASS `~svc.dmp` |

## MITRE ATT&CK

T1566.001 Phishing Attachment ·
T1218.010 Regsvr32 ·
T1055.001 DLL Injection ·
T1543.003 Scheduled Task (persistence) ·
T1003.001 LSASS Memory Dump ·
T1087.002 Account Discovery ·
T1021.002 SMB/Windows Admin Shares (PsExec) ·
T1569.002 Service Execution
