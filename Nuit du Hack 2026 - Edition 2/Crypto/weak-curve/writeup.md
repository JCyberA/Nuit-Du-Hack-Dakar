# Weak Curve

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Cryptographie |
| **Points** | 300 |
| **Difficulté** | INSANE |
| **Auteur** | 610s |
| **Flag** | `NDH{3cc_sm00th_0rd3r_p0hl1g_h3llm4n_w1n}` |

## Description

Le serveur implémente un échange ECDH sur une **courbe elliptique intentionnellement faible**. L'objectif est de retrouver la clé privée `priv_a` du serveur pour déchiffrer le flag chiffré en AES-CBC.

**Paramètres fournis :**
- `p` = corps fini (premier 63 bits)
- `a` = coefficient fixe et public
- `b` = **caché** (à déduire depuis les points)
- `G` = point de base
- `A = priv_a × G` = clé publique du serveur

## Concept clé

**Courbe CM-4 à ordre lisse** : la courbe `y² = x³ - x` (multiplication complexe de discriminant -4) a la propriété mathématique que son ordre vaut exactement `p + 1` pour tout premier `p ≡ 3 (mod 4)`.

En choisissant `p` tel que `p + 1` soit **lisse** (produit de petits facteurs premiers), l'algorithme de **Pohlig-Hellman** résout le logarithme discret elliptique en temps polynomial.

**Paramètres du challenge :**
```text
p     = 0x80000000000009b3   (premier 63 bits, p ≡ 3 mod 4)
a     = 0x80000000000009b2   (= -1 mod p)
b     = 0                    (courbe y² = x³ - x)
Ordre = p + 1 = 9 223 372 036 854 778 292
      = 2² × 7 × 1091 × 8699 × 179969 × 192859
```

Le plus grand facteur premier est ~2^17.5 → BSGS trivial.

## Exploitation

### Étape 1 - Récupérer `b`

Tout point `P = (x, y)` vérifie `y² = x³ + ax + b`, donc :

```python
b = (G_y**2 - G_x**3 - a * G_x) % p
# Résultat : b = 0  → courbe CM-4 confirmée
```

### Étape 2 - Factoriser l'ordre

```python
ordre = p + 1   # propriété CM-4
# 9223372036854778292 = 4 × 7 × 1091 × 8699 × 179969 × 192859
factors = [(2, 2), (7, 1), (1091, 1), (8699, 1), (179969, 1), (192859, 1)]
```

### Solver complet

```python
#!/usr/bin/env python3
"""
Solver - Weak Curve (NDH CTF)
Pohlig-Hellman sur courbe elliptique CM-4 à ordre lisse.
"""

import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket

# --- Paramètres de la courbe ---
p = 0x80000000000009b3
a = 0x80000000000009b2   # = -1 mod p
G = (0x2, 0x11f116acfaa92ef2)   # point de base fourni

# --- Arithmétique sur la courbe ---

def add(P, Q):
    """Addition de deux points sur la courbe."""
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None   # point à l'infini
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)

def mul(k, P):
    """Multiplication scalaire par double-and-add."""
    result = None
    base = P
    while k > 0:
        if k & 1:
            result = add(result, base)
        base = add(base, base)
        k >>= 1
    return result

def neg(P):
    """Opposé d'un point."""
    if P is None: return None
    return (P[0], (-P[1]) % p)

# --- Baby-Step Giant-Step ---

def bsgs(G, A, order):
    """Résout A = k*G dans le groupe d'ordre `order`."""
    m = int(order**0.5) + 1
    # Baby steps
    table = {}
    cur = None
    for j in range(m):
        table[cur] = j
        cur = add(cur, G)
    # Giant steps : A - i*m*G
    mG_neg = neg(mul(m, G))
    cur = A
    for i in range(m):
        if cur in table:
            return (i * m + table[cur]) % order
        cur = add(cur, mG_neg)
    return None

# --- Pohlig-Hellman ---

def pohlig_hellman(G, A, order, factors):
    """
    Résout A = k*G par Pohlig-Hellman.
    factors : liste de (q, e) avec order = prod(q^e)
    """
    remainders = []
    moduli = []

    for q, e in factors:
        q_pow = q ** e
        cofactor = order // q_pow

        Gi = mul(cofactor, G)   # générateur du sous-groupe d'ordre q^e
        Ai = mul(cofactor, A)   # cible dans ce sous-groupe

        # Résolution itérative dans le sous-groupe
        xi = 0
        gamma = Gi
        for k in range(e):
            # Calculer h = (Ai * (-xi * Gi)) * q^(e-1-k)
            tmp = add(Ai, mul((-xi) % q_pow, Gi)) if xi > 0 else Ai
            tmp = mul(q ** (e - 1 - k), tmp)
            dk = bsgs(mul(q ** (e - 1), Gi), tmp, q)
            if dk is None:
                dk = 0
            xi = (xi + dk * (q ** k)) % q_pow

        remainders.append(xi)
        moduli.append(q_pow)

    return crt(remainders, moduli)

# --- Théorème Chinois des Restes ---

def crt(remainders, moduli):
    from functools import reduce

    def egcd(a, b):
        if b == 0: return a, 1, 0
        g, x, y = egcd(b, a % b)
        return g, y, x - (a // b) * y

    N = 1
    for m in moduli:
        N *= m
    result = 0
    for r, m in zip(remainders, moduli):
        Ni = N // m
        _, inv, _ = egcd(Ni % m, m)
        result += r * Ni * inv
    return result % N

# --- Main ---

if __name__ == "__main__":
    HOST, PORT = 'ctf.ndh.local', 1337

    with socket.create_connection((HOST, PORT)) as s:
        data = s.recv(65536).decode()
        # Parser A et ciphertext depuis la réponse
        # (adapter selon le format du serveur)
        lines = {l.split(' = ')[0]: l.split(' = ')[1]
                 for l in data.strip().split('\n') if ' = ' in l}
        Ax = int(lines['A_x'], 16)
        Ay = int(lines['A_y'], 16)
        A = (Ax, Ay)
        ciphertext = bytes.fromhex(lines['ciphertext'])

    # Étape 1 : vérifier b
    b = (G[1]**2 - G[0]**3 - a * G[0]) % p
    print(f"[*] b = {b}  (attendu : 0)")
    assert b == 0, "Courbe inattendue !"

    # Étape 2 : ordre et facteurs
    order = p + 1
    factors = [(2, 2), (7, 1), (1091, 1), (8699, 1), (179969, 1), (192859, 1)]
    print(f"[*] Ordre = {order}")
    print(f"[*] Facteurs : {factors}")

    # Étape 3 : Pohlig-Hellman
    print("[*] Lancement Pohlig-Hellman...")
    priv_a = pohlig_hellman(G, A, order, factors)
    print(f"[+] priv_a = {priv_a}")

    assert mul(priv_a, G) == A, "Vérification échouée !"
    print("[+] Vérification priv_a × G == A : OK")

    # Étape 4 : déchiffrement AES-CBC
    # Envoyer B = G (k = 1) → secret partagé = priv_a × G = A
    shared_x = A[0]   # = mul(priv_a, G)[0]
    key = hashlib.sha256(str(shared_x).encode()).digest()[:16]
    iv  = ciphertext[:16]
    ct  = ciphertext[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    flag = unpad(cipher.decrypt(ct), 16)
    print(f"[+] Flag : {flag.decode()}")
```

### Exemple de sortie

```text
[*] b = 0  (attendu : 0)
[*] Ordre = 9223372036854778292
[*] Facteurs : [(2, 2), (7, 1), (1091, 1), (8699, 1), (179969, 1), (192859, 1)]
[*] Lancement Pohlig-Hellman...
[+] priv_a = 3141592653589793
[+] Vérification priv_a × G == A : OK
[+] Flag : NDH{3cc_sm00th_0rd3r_p0hl1g_h3llm4n_w1n}
```

### Tableau de complexité BSGS

| Sous-groupe | Ordre  | Coût BSGS      |
|-------------|--------|----------------|
| 2²          | 4      | trivial (~2 pas) |
| 7           | 7      | trivial (~3 pas) |
| 1091        | 1091   | ~33 pas         |
| 8699        | 8699   | ~93 pas         |
| 179 969     | 179969 | ~424 pas        |
| 192 859     | 192859 | ~439 pas        |

**Temps total : < 1 seconde en Python.**

## Pourquoi cette courbe est faible

La courbe `y² = x³ - x` (CM-4) a la propriété que son ordre vaut `p + 1` pour tout `p ≡ 3 (mod 4)`. En choisissant `p` tel que `p + 1` soit **B-smooth**, on garantit que Pohlig-Hellman fonctionne en temps `O(√B)`.

Les courbes **cryptographiquement sûres** (NIST P-256, Curve25519) ont un ordre premier ou quasi-premier - Pohlig-Hellman devient trivial mais ne réduit pas au BSGS dans de petits sous-groupes.

## Remédiation

| Problème | Solution |
|----------|----------|
| Ordre lisse | Utiliser une courbe standardisée : **NIST P-256**, **Curve25519**, **secp256k1** |
| Paramètres personnalisés | Ne jamais construire ses propres paramètres de courbe elliptique |
| Vérification | Toujours vérifier que l'ordre du groupe est **premier** (ou cofacteur ≤ 4) |

## Outils utilisés

- Python 3
- `pycryptodome` (AES)

## Flag

```text
NDH{3cc_sm00th_0rd3r_p0hl1g_h3llm4n_w1n}
```
