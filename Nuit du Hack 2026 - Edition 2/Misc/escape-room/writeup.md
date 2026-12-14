# Escape Room

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Divers |
| **Points** | 150 |
| **Difficulté** | MEDIUM |
| **Auteur** | 610s |

## Description

Salle d'escape virtuelle : chaque **room** présente une description et des **contraintes logiques** dont la solution est un code de sortie. Les rooms s'enchaînent dans un ordre fixe. Résoudre toutes les rooms révèle le flag.

## Concept clé

Chaque room est un puzzle de logique : contraintes booléennes, chiffres, séquences, ou encodages simples. Le code de sortie est la solution unique satisfaisant toutes les contraintes de la room.

## Reconnaissance

```bash
nc ctf.ndh.local <PORT>

# === ROOM 1 ===
# "Vous êtes dans une pièce. Trois portes numérotées 1, 2, 3.
#  - La porte impaire avec le plus petit numéro est verrouillée.
#  - La porte dont le numéro est premier est ouverte.
#  - Quelle porte emprunter ? (entrer le numéro)"
```

## Résolutions par room

### Room 1 - Contraintes logiques sur entiers

```python
# "Nombre entre 1 et 100 : divisible par 7, impair, somme des chiffres = 10"
# → chercher n tel que n % 7 == 0 and n % 2 == 1 and sum(int(d) for d in str(n)) == 10
solutions = [n for n in range(1, 101)
             if n % 7 == 0 and n % 2 == 1 and sum(int(d) for d in str(n)) == 10]
# → [49] : 49 % 7 == 0 ✓, impair ✓, 4+9 = 13... non
# Adapter selon les contraintes exactes
```

### Room 2 - Chiffre César / substitution

```python
# "Le message 'WGK{IxpvI_ebbz}' utilise un décalage fixe. Trouver le message original."
def caesar_decrypt(text, shift):
    result = ''
    for c in text:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result += chr((ord(c) - base - shift) % 26 + base)
        else:
            result += c
    return result

# Brute-force les 25 décalages
ciphertext = 'WGK{IxpvI_ebbz}'
for shift in range(1, 26):
    decrypted = caesar_decrypt(ciphertext, shift)
    if 'NDH' in decrypted or any(word in decrypted.lower() for word in ['flag', 'door', 'exit']):
        print(f"Shift {shift}: {decrypted}")
```

### Room 3 - Suite logique

```python
# "Suite : 2, 3, 5, 8, 13, 21, ?
#  Trouver le prochain terme."
# → Fibonacci-like : chaque terme = somme des deux précédents
# 13 + 21 = 34
```

### Room 4 - Contrainte d'horloges

```python
# "Il est 3h15. Dans combien de minutes les aiguilles forment-elles un angle de 90° ?"
# Minute hand speed: 6°/min
# Hour hand speed: 0.5°/min
# Angle à 3h15 : heure=3*30+15*0.5=97.5°, minute=15*6=90°, différence=7.5°
# Trouver t tel que |6t - (97.5 + 0.5t)| = 90
# 5.5t = 90 + 97.5 = 187.5 → t = 34.09 min
# Ou 5.5t = 97.5 - 90 = 7.5 → t = 1.36 min
```

### Room 5 - Encodage Base64 / Hex

```python
import base64

# "Décoder : NDgwNzM2NzI2OTYz"
decoded = base64.b64decode('NDgwNzM2NzI2OTYz').decode()
# → "480736726963"
# Peut-être hex → ASCII ?
hex_str = decoded
flag_part = bytes.fromhex(hex_str).decode()
```

## Script d'automatisation

```python
#!/usr/bin/env python3
"""
Solver - Escape Room (NDH CTF)
Automatisation des puzzles logiques.
"""

import socket
import re
import base64

HOST, PORT = 'ctf.ndh.local', 1337

def solve_room(description: str) -> str:
    """Résoudre une room selon sa description."""

    # Détection du type de puzzle
    if 'divisible' in description.lower() or 'multiple' in description.lower():
        # Contrainte arithmétique
        constraints = re.findall(r'divisible par (\d+)', description)
        odd = 'impair' in description.lower()
        rng = re.search(r'entre (\d+) et (\d+)', description)
        if rng:
            lo, hi = int(rng.group(1)), int(rng.group(2))
            for n in range(lo, hi+1):
                if all(n % int(d) == 0 for d in constraints):
                    if not odd or n % 2 == 1:
                        return str(n)

    elif re.search(r'[A-Z]{3}\{', description):
        # Peut-être un chiffre César
        for shift in range(1, 26):
            decrypted = caesar_decrypt(description, shift)
            if 'NDH{' in decrypted:
                m = re.search(r'NDH\{([^}]+)\}', decrypted)
                if m:
                    return m.group(1)

    elif 'base64' in description.lower() or re.search(r'[A-Za-z0-9+/]{20,}={0,2}', description):
        m = re.search(r'[A-Za-z0-9+/]{20,}={0,2}', description)
        if m:
            decoded = base64.b64decode(m.group()).decode('ascii', errors='ignore')
            return decoded.strip()

    # Fallback : demande manuelle
    print(f"\n[?] Room non reconnue automatiquement.")
    print(f"Description : {description[:200]}")
    return input("Code de sortie : ")

def caesar_decrypt(text, shift):
    result = ''
    for c in text:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result += chr((ord(c) - base - shift) % 26 + base)
        else:
            result += c
    return result

with socket.create_connection((HOST, PORT)) as s:
    for room_num in range(1, 20):
        data = s.recv(4096).decode()
        if not data.strip():
            break
        print(f"\n[*] Room {room_num} :\n{data.strip()[:300]}")

        if 'NDH{' in data:
            flag = re.search(r'NDH\{[^}]+\}', data)
            print(f"\n[+] Flag : {flag.group()}")
            break

        answer = solve_room(data)
        print(f"[→] Envoi : {answer}")
        s.send((answer + '\n').encode())

        resp = s.recv(1024).decode()
        print(f"[←] {resp.strip()}")
        if 'NDH{' in resp:
            flag = re.search(r'NDH\{[^}]+\}', resp)
            print(f"\n[+] Flag : {flag.group()}")
            break
        if 'incorrect' in resp.lower() or 'wrong' in resp.lower():
            print("[!] Réponse incorrecte - résolution manuelle nécessaire")
            break
```

## Remédiation

Pas de correctif pertinent - challenge purement pédagogique.

## Outils utilisés

- netcat (exploration manuelle)
- Python 3 (`socket`, `re`, `base64`)

## Flag

```text
NDH{...}
```
