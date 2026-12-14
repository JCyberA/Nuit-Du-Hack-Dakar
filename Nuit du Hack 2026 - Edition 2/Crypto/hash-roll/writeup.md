# Hash Roll

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Cryptographie |
| **Points** | 300 |
| **Difficulté** | HARD |
| **Auteur** | 610s |

## Description

Fonction de hash maison basée sur des **rotations linéaires 128 bits sur GF(2)**. Le serveur fournit un message `M` et son hash `H(M)`, puis demande un message `M' ≠ M` tel que `H(M') = H(M)` **avec un état interne différent** (second préimage avec contrainte d'état).

## Concept clé

La fonction de hash est une suite de transformations linéaires sur GF(2)^128 (chaque rotation de bits est une matrice de permutation sur GF(2)). Le hash est donc une **application linéaire** :

```text
H(x) = A · x   (mod 2)
```

où `A` est la matrice produit de toutes les rotations.

Trouver `M' ≠ M` avec `H(M') = H(M)` revient à trouver un élément non nul du **noyau de A** (`ker(A)`) puis de poser `M' = M ⊕ δ` où `δ ∈ ker(A)`.

## Reconnaissance

```bash
nc ctf.ndh.local <PORT>
# Serveur :
# M = <hex 16 bytes>
# H(M) = <hex 16 bytes>
# Trouver M' ≠ M tel que H(M') = H(M) et état interne ≠
```

Analyser le code fourni `hash_roll.py` : identifier les opérations de rotation, les XOR et les constantes.

## Exploitation

```python
#!/usr/bin/env python3
"""
Solver - Hash Roll (NDH CTF)
Second préimage par algèbre linéaire sur GF(2).
"""

from sage.all import GF, matrix, vector, VectorSpace
import socket

F = GF(2)
BLOCK = 128   # taille du bloc en bits

# --- Reconstruction de la matrice de hash ---

def rotation_matrix(r, n=BLOCK):
    """Matrice de rotation vers la gauche de r bits sur GF(2)^n."""
    rows = []
    for i in range(n):
        row = [F(0)] * n
        row[(i + r) % n] = F(1)
        rows.append(row)
    return matrix(F, rows).T   # transposée pour format colonne

def build_hash_matrix(rotations):
    """
    Produit de toutes les matrices de rotation (selon l'algorithme).
    rotations : liste des décalages appliqués séquentiellement.
    """
    H = matrix.identity(F, BLOCK)
    for r in rotations:
        H = rotation_matrix(r) * H
    return H

# Extraire les rotations depuis le code source du challenge
# (adapter selon l'implémentation réelle)
ROTATIONS = [7, 13, 3, 23, 11, 17, 5, 29]   # exemple - à ajuster

H_matrix = build_hash_matrix(ROTATIONS)

# --- Trouver un vecteur du noyau ---

kernel = H_matrix.right_kernel()
print(f"[*] Dimension du noyau : {kernel.dimension()}")

if kernel.dimension() == 0:
    print("[-] Le noyau est trivial - hash non linéairement attaquable par cette méthode")
    exit(1)

# Prendre le premier vecteur de base du noyau
delta_vec = kernel.basis()[0]

def vec_to_bytes(v):
    bits = list(v)
    n = len(bits)
    result = bytearray(n // 8)
    for i in range(n):
        if bits[i]:
            result[i // 8] |= (1 << (7 - (i % 8)))
    return bytes(result)

def bytes_to_vec(b):
    bits = []
    for byte in b:
        for bit in range(7, -1, -1):
            bits.append(F((byte >> bit) & 1))
    return vector(F, bits)

delta = vec_to_bytes(delta_vec)
print(f"[*] Delta (vecteur du noyau) : {delta.hex()}")

# --- Connexion et résolution ---

HOST, PORT = 'ctf.ndh.local', 1337
with socket.create_connection((HOST, PORT)) as s:
    data = s.recv(4096).decode()
    print(f"[*] Serveur :\n{data.strip()}")

    # Parser M depuis la réponse
    M_hex = None
    for line in data.split('\n'):
        if line.startswith('M = '):
            M_hex = line.split('= ')[1].strip()

    M = bytes.fromhex(M_hex)
    M2 = bytes(a ^ b for a, b in zip(M, delta))

    print(f"[*] M  = {M.hex()}")
    print(f"[*] M' = {M2.hex()}")
    assert M != M2, "M' doit être différent de M !"

    s.send((M2.hex() + '\n').encode())
    response = s.recv(4096).decode()
    print(f"[+] Réponse : {response}")
```

### Vérification locale

```python
# Vérifier que H(M) == H(M')
def hash_roll(msg, rotations=ROTATIONS):
    state = bytes_to_vec(msg)
    for r in rotations:
        H = rotation_matrix(r)
        state = H * state
    return vec_to_bytes(state)

assert hash_roll(M) == hash_roll(M2)
print("[+] H(M) == H(M') : OK")
```

## Remédiation

| Problème | Solution |
|----------|----------|
| Hash linéaire sur GF(2) | Utiliser une fonction de hash non linéaire (**SHA-256**, **BLAKE3**) |
| Rotations seules insuffisantes | Ajouter des opérations non linéaires (S-box, multiplication modulo premier) |
| Noyau non trivial | Toute application linéaire avec noyau ≠ {0} est trivialement cassable |

## Outils utilisés

- SageMath (algèbre linéaire sur GF(2) : `matrix`, `right_kernel`)
- Python 3

## Flag

```text
NDH{...}
```
