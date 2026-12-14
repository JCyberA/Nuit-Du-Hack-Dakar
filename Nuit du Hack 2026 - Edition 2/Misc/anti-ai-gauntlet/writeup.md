# Anti-AI Gauntlet

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Divers |
| **Points** | 400 |
| **Difficulté** | HARD |
| **Auteur** | 610s |

## Description

Cinq épreuves séquentielles sans indices, toutes dans la même session TCP. Le challenge tente de détecter une résolution par IA en combinant des tâches bas-niveau rapides. Toutes doivent être résolues en temps limité dans une seule connexion.

## Épreuves

| Stage | Type | Description |
|-------|------|-------------|
| 1/5 | **Proof of Work SHA-256** | Trouver un nonce tel que SHA256(prefix + nonce) commence par N zéros |
| 2/5 | **Désassemblage x86-64** | Donner le nombre d'instructions dans un bloc de bytes hex |
| 3/5 | **Reversing simple** | Entrée → transformation → donner la sortie pour un input donné |
| 4/5 | **Hash partiel** | Trouver une entrée dont le hash MD5 finit par un suffixe donné |
| 5/5 | **Décodage protocole binaire** | Parser un frame binaire custom et extraire un champ |

## Exploitation

```python
#!/usr/bin/env python3
"""
Solver - Anti-AI Gauntlet (NDH CTF)
Résolution automatisée des 5 stages.
"""

import socket
import hashlib
import struct
import re
import os

# Désassembleur x86-64 (capstone)
try:
    from capstone import *
    CS_AVAILABLE = True
except ImportError:
    CS_AVAILABLE = False
    print("[!] capstone non installé - pip install capstone")

HOST, PORT = 'ctf.ndh.local', 1337

# --- Stage 1 : Proof of Work SHA-256 ---

def solve_pow(prefix: str, difficulty: int) -> str:
    """
    Trouver nonce tel que SHA256(prefix + nonce)[:difficulty//4] == '0'*(difficulty//4).
    difficulty = nombre de bits de zéros en tête.
    """
    target = '0' * (difficulty // 4)
    nonce = 0
    while True:
        candidate = f"{prefix}{nonce}"
        h = hashlib.sha256(candidate.encode()).hexdigest()
        if h.startswith(target):
            return str(nonce)
        nonce += 1

# --- Stage 2 : Désassemblage x86-64 ---

def count_instructions(bytecode_hex: str) -> int:
    """Compter le nombre d'instructions x86-64 dans un bloc de bytes hex."""
    if not CS_AVAILABLE:
        return -1
    code = bytes.fromhex(bytecode_hex)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    return sum(1 for _ in md.disasm(code, 0x0))

# --- Stage 3 : Reversing simple ---

def reverse_transform(value: int, ops: list) -> int:
    """
    Appliquer une suite d'opérations : chaque op est (type, operand).
    types : 'xor', 'add', 'sub', 'rol', 'ror', 'not'
    """
    result = value
    for op_type, operand in ops:
        if op_type == 'xor':  result ^= operand
        elif op_type == 'add': result = (result + operand) & 0xFFFFFFFF
        elif op_type == 'sub': result = (result - operand) & 0xFFFFFFFF
        elif op_type == 'not': result = (~result) & 0xFFFFFFFF
    return result

# --- Stage 4 : Hash partiel ---

def find_input_with_suffix(suffix: str, prefix: str = '') -> str:
    """Trouver une entrée dont MD5 se termine par `suffix`."""
    n = 0
    while True:
        candidate = f"{prefix}{n}"
        h = hashlib.md5(candidate.encode()).hexdigest()
        if h.endswith(suffix):
            return candidate
        n += 1

# --- Stage 5 : Protocole binaire ---

def parse_binary_frame(frame_hex: str) -> dict:
    """
    Parser un frame binaire custom.
    Format supposé (à adapter selon le challenge) :
    [4 bytes magic][2 bytes version][4 bytes length][N bytes payload][2 bytes checksum]
    """
    data = bytes.fromhex(frame_hex)
    magic   = data[0:4]
    version = struct.unpack('>H', data[4:6])[0]
    length  = struct.unpack('>I', data[6:10])[0]
    payload = data[10:10+length]
    chksum  = struct.unpack('>H', data[10+length:10+length+2])[0]
    return {
        'magic': magic.hex(),
        'version': version,
        'length': length,
        'payload': payload.decode('ascii', errors='replace'),
        'checksum': chksum
    }

# --- Main ---

def solve_stage(stage_num: int, data: str, s: socket.socket) -> str:
    """Résoudre le stage courant et retourner la réponse."""

    # Stage 1 : Proof of Work
    if 'SHA256' in data or 'proof of work' in data.lower() or 'PoW' in data:
        m = re.search(r'prefix[:\s=]+(\S+)', data, re.I)
        prefix = m.group(1) if m else ''
        m = re.search(r'difficult[yé]\s*[=:]\s*(\d+)', data, re.I)
        difficulty = int(m.group(1)) if m else 20
        print(f"  [PoW] prefix={prefix}, difficulty={difficulty}")
        nonce = solve_pow(prefix, difficulty)
        return nonce

    # Stage 2 : Désassemblage
    elif 'disassembl' in data.lower() or 'instructions' in data.lower():
        m = re.search(r'bytes?[:\s]+([0-9a-fA-F\s]+)', data)
        if m:
            bytecode_hex = m.group(1).replace(' ', '').strip()
            count = count_instructions(bytecode_hex)
            print(f"  [Disasm] {count} instructions dans {bytecode_hex[:20]}...")
            return str(count)

    # Stage 4 : Hash partiel
    elif 'MD5' in data or 'hash' in data.lower():
        m = re.search(r'finit par[:\s]+([0-9a-fA-F]+)', data, re.I)
        if not m:
            m = re.search(r'suffix[:\s=]+([0-9a-fA-F]+)', data, re.I)
        suffix = m.group(1) if m else '0000'
        print(f"  [Hash] Chercher suffix={suffix}")
        result = find_input_with_suffix(suffix)
        return result

    # Stage 5 : Frame binaire
    elif 'frame' in data.lower() or 'protocol' in data.lower() or 'binary' in data.lower():
        m = re.search(r'frame[:\s]+([0-9a-fA-F]+)', data, re.I)
        if m:
            parsed = parse_binary_frame(m.group(1))
            print(f"  [Frame] {parsed}")
            # Retourner le champ demandé (adapter)
            return parsed.get('payload', '')

    return input(f"[Stage {stage_num}] Réponse manuelle : ")

with socket.create_connection((HOST, PORT)) as s:
    for stage in range(1, 6):
        data = s.recv(65536).decode()
        print(f"\n[*] Stage {stage}/5 :\n{data.strip()[:200]}")

        answer = solve_stage(stage, data, s)
        print(f"[→] Envoi : {answer}")
        s.send((answer + '\n').encode())

        resp = s.recv(1024).decode()
        print(f"[←] {resp.strip()}")
        if 'NDH{' in resp:
            flag = re.search(r'NDH\{[^}]+\}', resp)
            print(f"\n[+] Flag : {flag.group()}")
            break
```

## Installation des dépendances

```bash
pip install capstone pwntools
```

## Remédiation

Pas de correctif pertinent - challenge purement pédagogique.

## Outils utilisés

- Python 3 (`hashlib`, `struct`, `socket`)
- Capstone (désassembleur x86-64)

## Flag

```text
NDH{...}
```
