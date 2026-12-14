# Memory Phantom

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Forensique |
| **Points** | 200 |
| **Difficulté** | HARD |
| **Auteur** | 610s |

## Description

Dump mémoire d'un système compromis. Les fragments du flag sont répartis dans les **handles de fichiers ouverts**, les **mappings anonymes** (`/proc/<pid>/mem`) et les **structures kernel non flushées sur disque**. Il faut corréler les artefacts de plusieurs zones mémoire pour reconstituer le flag.

## Concept clé

Sous Linux, des données sensibles peuvent persister en mémoire après leur utilisation via :
- **File handles ouverts** : un fichier supprimé du disque reste accessible via `/proc/<pid>/fd/<n>` tant qu'un processus l'a ouvert
- **Mappings anonymes** : régions mémoire allouées par `mmap(NULL, ..., MAP_ANONYMOUS)` - invisibles sur disque
- **Structures kernel** : dentries, inodes, pipe buffers non flushés

## Reconnaissance

### Connexion au service

```bash
nc ctf.ndh.local <PORT>
# Service exposant un oracle de lecture de /proc
# Commandes disponibles : LISTPIDS, LISTFDS <pid>, READFD <pid> <fd>, READMEM <pid> <addr> <len>
```

### Cartographie des processus

```text
> LISTPIDS
PID 1    : init
PID 847  : ndh_daemon (intéressant)
PID 1234 : ndh_worker
PID 1235 : ndh_worker
```

### Énumération des file descriptors

```text
> LISTFDS 847
fd 0  : /dev/null
fd 1  : /dev/null
fd 2  : /dev/null
fd 3  : /tmp/secret_part1 (deleted)   ← FICHIER SUPPRIMÉ MAIS OUVERT
fd 4  : pipe:[12345]
fd 5  : anon_inode:[eventfd]
```

## Exploitation

```python
#!/usr/bin/env python3
"""
Solver - Memory Phantom (NDH CTF)
Extraction de fragments depuis /proc, fd et mappings anonymes.
"""

import socket
import re

HOST, PORT = 'ctf.ndh.local', 1337

def cmd(s, command):
    s.send((command + '\n').encode())
    resp = b''
    while b'\n' in resp or not resp:
        chunk = s.recv(4096)
        resp += chunk
        if chunk.endswith(b'\n> ') or b'> ' in chunk[-5:]:
            break
    return resp.decode()

fragments = {}

with socket.create_connection((HOST, PORT)) as s:
    # Lire le prompt initial
    s.recv(4096)

    # Étape 1 : lister les PIDs
    pids_raw = cmd(s, 'LISTPIDS')
    pids = re.findall(r'PID (\d+)', pids_raw)
    print(f"[*] PIDs trouvés : {pids}")

    for pid in pids:
        # Étape 2 : lister les FDs
        fds_raw = cmd(s, f'LISTFDS {pid}')
        print(f"\n[*] PID {pid} :\n{fds_raw.strip()}")

        # Chercher les fichiers intéressants (deleted ou nommés secret/flag)
        fd_matches = re.findall(r'fd (\d+)\s*:\s*(.+)', fds_raw)
        for fd, path in fd_matches:
            if 'secret' in path or 'flag' in path or 'deleted' in path.lower():
                # Étape 3 : lire le contenu du FD
                content = cmd(s, f'READFD {pid} {fd}')
                print(f"[+] FD {fd} ({path}) : {content.strip()[:80]}")
                if 'NDH' in content or 'frag' in content.lower():
                    fragments[f'fd_{pid}_{fd}'] = content.strip()

    # Étape 4 : lire les mappings anonymes
    for pid in pids:
        maps_raw = cmd(s, f'LISTMAPS {pid}')
        anon_maps = re.findall(r'([0-9a-f]+)-([0-9a-f]+)\s+.*\[anon\]', maps_raw)
        for start, end in anon_maps[:5]:   # limiter aux 5 premiers
            size = min(int(end, 16) - int(start, 16), 4096)
            mem = cmd(s, f'READMEM {pid} 0x{start} {size}')
            if 'NDH' in mem or 'frag' in mem.lower():
                print(f"[+] Mapping anon {start}-{end} contient un fragment !")
                fragments[f'anon_{pid}_{start}'] = mem.strip()

print("\n[*] Fragments collectés :")
for k, v in fragments.items():
    print(f"  {k}: {v}")

# Reconstituer le flag (adapter la logique de concaténation selon le challenge)
all_parts = sorted(fragments.values())
flag_candidate = ''.join(all_parts)
match = re.search(r'NDH\{[^}]+\}', flag_candidate)
if match:
    print(f"\n[+] Flag : {match.group()}")
```

## Remédiation

| Problème | Solution |
|----------|----------|
| Données sensibles en mémoire | Zéroïser les buffers secrets immédiatement après usage (`explicit_bzero()`, `memset_s()`) |
| File handles sur fichiers sensibles | Fermer les descripteurs dès que possible ; utiliser des `tmpfs` avec `O_TMPFILE` |
| Mappings anonymes persistants | `mlock()` + `munmap()` + `madvise(MADV_FREE)` pour effacer les régions sensibles |

## Outils utilisés

- Python 3 (`socket`)
- Volatility3 (si dump mémoire statique fourni)
- script d'extraction de fragments

## Flag

```text
NDH{...}
```
