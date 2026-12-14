# Nuit du Hack 2026 - Edition 2: challenge writeups

Writeups for the two events that made up Nuit du Hack 2026 CTF: the **Jeopardy** ("Nuit du Hack", event 1) and the knockout **Tournament** ("Nuit du Hack Final", event 2). 

The `Rules` entry (1 point, every player gets it for reading the rules) is excluded from both lists below: it's a formality, not a challenge.

**Methodology:**
- **Jeopardy** usage = at least one real flag submission recorded against the challenge.
- **Tournament** usage = the challenge appears in at least one bracket match's `duel_assignment` (the table that records which challenges were actually handed to which 1v1 match).

---

## Jeopardy (event 1: "Nuit du Hack")

It ran as a single direct 3-hour Jeopardy with challenges gradually released.

![Jeopardy scoreboard](Jeopardy_scoreboard.jpeg)

| Challenge | Category | Creator | Points | Writeup |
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

**22 challenges published (19 actually solved by players; Sandbox Escape, Heap Casino and Neural Obfuscator got zero submissions despite going live).**

---

## Tournament (event 2: "Nuit du Hack Final")

Single-elimination bracket (32 -> 16 -> 8 -> 4 -> 2, plus a third-place match). Unlike the Jeopardy, challenges here were assigned **per match**, not per round: each 1v1 match in a round drew its own pair of challenges from that round's pool, so two players in the same round did not necessarily face the same challenge.

![Tournament bracket](Knockout_scoreboard.jpeg)

### Round of 32 (16 matches, 2 challenges drawn per match from a 7-challenge pool)

| Challenge | Category | Creator | Points | Writeup |
|---|---|---|---|---|
| Pi Day | DFIR | Okymi | 500 | [writeup](DFIR/PiDay/writeup.md) |
| Anti-AI Gauntlet | Misc | 610s | 400 | [writeup](Misc/anti-ai-gauntlet/writeup.md) |
| SQLi Fortress | Web | 610s | 300 | [writeup](Web/sqli-fortress/writeup.md) |
| Weak Curve | Crypto | 610s | 300 | [writeup](Crypto/weak-curve/writeup.md) |
| Bibliothèque des Rives | Web | Loufa | 200 | [writeup](Web/bibliotheque/writeup.md) |
| Escape Room | Misc | 610s | 150 | [writeup](Misc/escape-room/writeup.md) |
| Faire-Part | Web | Loufa | 100 | [writeup](Web/faire-part/writeup.md) |


### Round of 16 (8 matches - played on LabShock, not on Kymo)

| Challenge | Category | Creator | Points | Writeup |
|---|---|---|---|---|
| France 2026 Offense | ICS/SCADA | LabShock | 1 | *(hosted entirely on LabShock, no writeup in this repo)* |
| Unitronics Offense | ICS/SCADA | LabShock | 1 | *(hosted entirely on LabShock, no writeup in this repo)* |

4 matches ran France 2026 Offense, the other 4 ran Unitronics Offense.

### Quarterfinal (4 matches, 1 challenge per match)

| Challenge | Category | Creator | Points | Writeup |
|---|---|---|---|---|
| Kymera | FullPwn | Okymi | 350 | [writeup](FullPwn/Kymera/writeup.md) |
| Pipeline Poison | Responder | Simple0x0 | 350 | [writeup](Responder/pipeline-poison/writeup/writeup.md) |
| Coffre-Fort | Web | Loufa | 200 | [writeup](Web/coffre-fort/writeup.md) |
| ROP Labyrinth | Pwn | 610s | 500 | *planned for this round, never assigned to a match - no writeup* |
| Network Ghost | DFIR | 610s | 200 | *planned for this round, never assigned to a match - no writeup* |
| Quantum Enigma | Misc | 610s | 150 | *planned for this round, never assigned to a match - no writeup* |

### Semifinal (2 matches, 2 challenges per match)

| Challenge | Category | Creator | Points | Writeup |
|---|---|---|---|---|
| JIT Spray | Pwn | 610s | 500 | [writeup](Pwn/jit-spray/writeup.md) |
| SSRF Tunnel | Web | 610s | 300 | [writeup](Web/ssrf-tunnel/writeup.md) |
| Memory Phantom | DFIR | 610s | 200 | [writeup](DFIR/MemoryPhantom/writeup.md) |
| Twisted Tea | Crypto | 610s | 200 | [writeup](Crypto/twisted-tea/writeup.md) |

### Final and Third place (1 challenge, used for both matches)

| Challenge | Category | Creator | Points | Writeup |
|---|---|---|---|---|
| Tower Hacking (610Towerhacking) | Active Directory | 610s | 500 | [writeup](Active%20Directory/610towerhacking/writeup.md) |

**17 challenges used in the Tournament, 3,801 points across the bracket pools.**

### Never released at all (still in "draft" state)

Listed for completeness; writeups are not published since the challenge was never actually put in front of players.

| Challenge | Category | Creator | Points |
|---|---|---|---|
| Mirror Gate | Responder | Simple0x0 | 500 |
| Lattice Prison | Crypto | 610s | 250 |
| Power Analysis | Misc | 610s | 300 |
| Side Channel | Misc | 610s | 200 |
| Night Shift | Responder | Simple0x0 | 350 |
| ZK Heist | Crypto | 610s | 250 |
| Use After Doom | Binary | 610s | 300 |

---

## Repository layout

Writeups are organized by their real Kymo category (not by the author/studio folder they originated from):

```
Active Directory/   Binary/   Crypto/   DFIR/   FullPwn/
Misc/   Pwn/   Responder/   Reverse/   Web/
```

Each challenge gets its own subfolder with a `writeup.md` carrying **Category**, **Author**, and **Points** at the top, matching the live database.
