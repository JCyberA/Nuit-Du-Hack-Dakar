# Nuit du Hack 2026 - Edition 2 : writeups des challenges

Writeups pour les deux événements qui ont composé la Nuit du Hack 2026 CTF : le **Jeopardy** ("Nuit du Hack", event 1) et le **Tournament** ("Nuit du Hack Final", event 2) en élimination directe.

L'entrée `Rules` (1 point, chaque joueur l'obtient en lisant les règles) est exclue des deux listes ci-dessous : c'est une formalité, pas un challenge.

**Méthodologie :**
- Usage **Jeopardy** = au moins une soumission de flag réelle enregistrée sur le challenge.
- Usage **Tournament** = le challenge apparaît dans au moins un `duel_assignment` de match du bracket (la table qui enregistre quels challenges ont réellement été attribués à quel match 1v1).

---

## Jeopardy (event 1 : "Nuit du Hack")

Il s'est déroulé comme un Jeopardy unique et direct de 3 heures, avec des challenges libérés progressivement.

![Jeopardy scoreboard](Jeopardy_scoreboard.jpeg)

| Challenge | Catégorie | Créateur | Points | Writeup |
|---|---|---|---|---|
| Human Check | DFIR | Okymi | 500 | [writeup](DFIR/HumanCheck/writeup.md) |
| Capital One | DFIR | Okymi | 500 | [writeup](DFIR/CapitalOne/writeup.md) |
| Dependency Confusion | DFIR | Okymi | 500 | [writeup](DFIR/DependencyConfusion/writeup.md) |
| Sandbox Escape | Pwn | 610s | 500 | [writeup](Pwn/sandbox-escape/writeup.md) |
| Heap Casino | Pwn | 610s | 450 | [writeup](Pwn/heap-casino/writeup.md) |
| Rust Maze | Reverse | 610s | 350 | [writeup](Reverse/rust-maze/writeup.md) |
| XSS Maze | Web | 610s | 350 | [writeup](Web/xss-maze/writeup.md) |
| Heap Madness | Pwn | 610s | 450 | [writeup](Pwn/heap-madness/writeup.md) |
| Neural Obfuscator | Reverse | 610s | 400 | [writeup](Reverse/neural-obfuscator/writeup.md) |
| Archives | Web | Loufa | 300 | [writeup](Web/archives/writeup.md) |
| Nexus | Web | Loufa | 300 | [writeup](Web/nexus/writeup.md) |
| Hash Roll | Crypto | 610s | 300 | [writeup](Crypto/hash-roll/writeup.md) |
| Smooth Permutation | Crypto | 610s | 300 | [writeup](Crypto/smooth-permutation/writeup.md) |
| Prime Fragments | Crypto | 610s | 300 | [writeup](Crypto/prime-fragments/writeup.md) |
| Format Oracle | Binary | 610s | 300 | [writeup](Binary/format-oracle/writeup.md) |
| Atelier Market | Web | Loufa | 200 | [writeup](Web/soldes-flash/writeup.md) |
| Paid in Full | Responder | Simple0x0 | 200 | [writeup](Responder/paid-in-full/writeup/writeup.md) |
| Ghost Files | Responder | Simple0x0 | 200 | [writeup](Responder/ghost-files/writeup/writeup.md) |
| Hollow Press | Responder | Simple0x0 | 200 | [writeup](Responder/hollow-press/writeup/writeup.md) |
| Cabinet Lemaire | Web | Loufa | 100 | [writeup](Web/cabinet-lemaire/writeup.md) |
| Maison Valcour | Web | Loufa | 100 | [writeup](Web/maison-valcour/writeup.md) |
| Mercuriale | Web | Loufa | 100 | [writeup](Web/mercuriale/writeup.md) |

**22 challenges publiés (19 réellement résolus par des joueurs ; Sandbox Escape, Heap Casino et Neural Obfuscator n'ont reçu aucune soumission malgré leur mise en ligne).**

---

## Tournament (event 2 : "Nuit du Hack Final")

Bracket à élimination directe (32 -> 16 -> 8 -> 4 -> 2, plus un match pour la troisième place). Contrairement au Jeopardy, les challenges ici étaient attribués **par match**, pas par round : chaque match 1v1 d'un round tirait sa propre paire de challenges depuis le pool de ce round, donc deux joueurs du même round n'affrontaient pas forcément le même challenge.

![Tournament bracket](Knockout_scoreboard.jpeg)

### Round of 32 (16 matchs, 2 challenges tirés par match depuis un pool de 7 challenges)

| Challenge | Catégorie | Créateur | Points | Writeup |
|---|---|---|---|---|
| Pi Day | DFIR | Okymi | 500 | [writeup](DFIR/PiDay/writeup.md) |
| Anti-AI Gauntlet | Misc | 610s | 400 | [writeup](Misc/anti-ai-gauntlet/writeup.md) |
| SQLi Fortress | Web | 610s | 300 | [writeup](Web/sqli-fortress/writeup.md) |
| Weak Curve | Crypto | 610s | 300 | [writeup](Crypto/weak-curve/writeup.md) |
| Bibliothèque des Rives | Web | Loufa | 200 | [writeup](Web/bibliotheque/writeup.md) |
| Escape Room | Misc | 610s | 150 | [writeup](Misc/escape-room/writeup.md) |
| Faire-Part | Web | Loufa | 100 | [writeup](Web/faire-part/writeup.md) |


### Round of 16 (8 matchs - joués sur LabShock, pas sur Kymo)

| Challenge | Catégorie | Créateur | Points | Writeup |
|---|---|---|---|---|
| France 2026 Offense | ICS/SCADA | LabShock | 1 | *(hébergé entièrement sur LabShock, pas de writeup dans ce dépôt)* |
| Unitronics Offense | ICS/SCADA | LabShock | 1 | *(hébergé entièrement sur LabShock, pas de writeup dans ce dépôt)* |

4 matchs ont utilisé France 2026 Offense, les 4 autres Unitronics Offense.

### Quarterfinal (4 matchs, 1 challenge par match)

| Challenge | Catégorie | Créateur | Points | Writeup |
|---|---|---|---|---|
| Kymera | FullPwn | Okymi | 350 | [writeup](FullPwn/Kymera/writeup.md) |
| Pipeline Poison | Responder | Simple0x0 | 350 | [writeup](Responder/pipeline-poison/writeup/writeup.md) |
| Coffre-Fort | Web | Loufa | 200 | [writeup](Web/coffre-fort/writeup.md) |
| ROP Labyrinth | Pwn | 610s | 500 | *prévu pour ce round, jamais assigné à un match - pas de writeup* |
| Network Ghost | DFIR | 610s | 200 | *prévu pour ce round, jamais assigné à un match - pas de writeup* |
| Quantum Enigma | Misc | 610s | 150 | *prévu pour ce round, jamais assigné à un match - pas de writeup* |

### Semifinal (2 matchs, 2 challenges par match)

| Challenge | Catégorie | Créateur | Points | Writeup |
|---|---|---|---|---|
| JIT Spray | Pwn | 610s | 500 | [writeup](Pwn/jit-spray/writeup.md) |
| SSRF Tunnel | Web | 610s | 300 | [writeup](Web/ssrf-tunnel/writeup.md) |
| Memory Phantom | DFIR | 610s | 200 | [writeup](DFIR/MemoryPhantom/writeup.md) |
| Twisted Tea | Crypto | 610s | 200 | [writeup](Crypto/twisted-tea/writeup.md) |

### Final et Troisième place (1 challenge, utilisé pour les deux matchs)

| Challenge | Catégorie | Créateur | Points | Writeup |
|---|---|---|---|---|
| Tower Hacking (610Towerhacking) | Active Directory | 610s | 500 | [writeup](Active%20Directory/610towerhacking/writeup.md) |

**17 challenges utilisés dans le Tournament, 3 801 points répartis sur les pools du bracket.**

### Jamais publiés

Listés pour information ; les writeups ne sont pas publiés car le challenge n'a jamais été réellement mis devant les joueurs.

| Challenge | Catégorie | Créateur | Points |
|---|---|---|---|
| Mirror Gate | Responder | Simple0x0 | 500 |
| Lattice Prison | Crypto | 610s | 250 |
| Power Analysis | Misc | 610s | 300 |
| Side Channel | Misc | 610s | 200 |
| Night Shift | Responder | Simple0x0 | 350 |
| ZK Heist | Crypto | 610s | 250 |
| Use After Doom | Binary | 610s | 300 |

---

## Organisation du dépôt :

```
Active Directory/   Binary/   Crypto/   DFIR/   FullPwn/
Misc/   Pwn/   Responder/   Reverse/   Web/
```

Chaque challenge a son propre sous-dossier avec un `writeup.md` portant **Catégorie**, **Auteur** et **Points** en haut, conformément à la base de données en production.
