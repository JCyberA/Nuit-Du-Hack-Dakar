# Smooth Permutation

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Cryptographie |
| **Points** | 300 |
| **Difficulté** | MEDIUM |
| **Auteur** | 610s |

## Description

Échange de clés façon Diffie-Hellman, mais dans le **groupe symétrique Sₙ** (groupe des permutations) plutôt que dans ℤ/pℤ. Le serveur envoie un générateur `g` (permutation de Sₙ) et une clé publique `A = g^a`. L'objectif est de retrouver `a` (le logarithme discret) pour déchiffrer le secret.

## Concept clé

Le logarithme discret dans Sₙ est en général difficile, mais ici l'**ordre du générateur est lisse** (smooth) : il se décompose en produit de petits facteurs premiers. L'algorithme de **Pohlig-Hellman** combiné au **théorème chinois des restes (CRT)** résout ce DLP en temps polynomial.

**Smooth order** = l'ordre `ord(g)` = `LCM(longueurs des cycles)` est un produit de petits premiers.

## Reconnaissance

```bash
nc ctf.ndh.local <PORT>
# Serveur envoie :
# g = [2, 0, 4, 1, 3, ...]  (permutation de S_n, 0-indexée)
# A = g^a               (clé publique, même format)
```

```python
# Calculer l'ordre de g
from math import gcd

def perm_order(perm):
    n = len(perm)
    visited = [False] * n
    lcm = 1
    for i in range(n):
        if not visited[i]:
            cycle_len = 0
            j = i
            while not visited[j]:
                visited[j] = True
                j = perm[j]
                cycle_len += 1
            lcm = lcm * cycle_len // gcd(lcm, cycle_len)
    return lcm

# Exemple de résultat :
# ord(g) = 2^3 * 3 * 5 * 7 = 840  → très lisse !
```

## Exploitation

```python
#!/usr/bin/env python3
"""
Solver - Smooth Permutation (NDH CTF)
Pohlig-Hellman sur le groupe symétrique Sₙ.
"""

from math import gcd
from sage.all import factor, crt

# --- Opérations sur les permutations ---

def perm_mul(p, q):
    """Composition de permutations : (p∘q)[i] = p[q[i]]"""
    return [p[q[i]] for i in range(len(p))]

def perm_pow(p, k):
    """Exponentiation rapide d'une permutation."""
    n = len(p)
    result = list(range(n))   # identité
    base = p[:]
    while k > 0:
        if k & 1:
            result = perm_mul(result, base)
        base = perm_mul(base, base)
        k >>= 1
    return result

def perm_inv(p):
    """Inverse de la permutation."""
    inv = [0] * len(p)
    for i, v in enumerate(p):
        inv[v] = i
    return inv

def perm_eq(p, q):
    return p == q

# --- Algorithme Baby-Step Giant-Step sur permutations ---

def bsgs_perm(g, A, order):
    """Résout A = g^k dans Sₙ pour 0 ≤ k < order."""
    m = int(order**0.5) + 1
    # Baby steps : table { g^j : j }
    table = {}
    cur = list(range(len(g)))   # identité
    for j in range(m):
        key = tuple(cur)
        if key not in table:
            table[key] = j
        cur = perm_mul(cur, g)
    # Giant steps : A * (g^{-m})^i
    gm_inv = perm_inv(perm_pow(g, m))
    cur = A[:]
    for i in range(m):
        key = tuple(cur)
        if key in table:
            return (i * m + table[key]) % order
        cur = perm_mul(cur, gm_inv)
    return None

# --- Pohlig-Hellman ---

def pohlig_hellman_perm(g, A, order):
    """Résout A = g^x dans Sₙ par Pohlig-Hellman + CRT."""
    factors_list = list(factor(order))   # [(p1, e1), (p2, e2), ...]
    remainders = []
    moduli = []

    for q, e in factors_list:
        q_pow = q ** e
        cofactor = int(order) // q_pow

        # Projeter dans le sous-groupe d'ordre q^e
        Gi = perm_pow(g, cofactor)
        Ai = perm_pow(A, cofactor)

        # Résoudre dans le sous-groupe par BSGS
        xi = bsgs_perm(Gi, Ai, q_pow)
        if xi is None:
            xi = 0

        remainders.append(int(xi))
        moduli.append(int(q_pow))

    # Recombiner par CRT
    return int(crt(remainders, moduli))

# --- Main ---
if __name__ == "__main__":
    import socket, json

    HOST, PORT = 'ctf.ndh.local', 1337
    with socket.create_connection((HOST, PORT)) as s:
        data = json.loads(s.recv(65536))
        g = data['g']
        A = data['A']
        order = perm_order(g)

        print(f"[*] n = {len(g)}, ord(g) = {order}")
        print(f"[*] Facteurs de l'ordre : {list(factor(order))}")

        x = pohlig_hellman_perm(g, A, order)
        print(f"[+] Logarithme discret trouvé : a = {x}")

        # Vérification
        assert perm_pow(g, x) == A, "Vérification échouée !"
        print("[+] Vérification g^a == A : OK")

        s.send((str(x) + '\n').encode())
        flag = s.recv(1024).decode()
        print(f"[+] Flag : {flag}")
```

### Exemple de sortie

```text
[*] n = 50, ord(g) = 2520
[*] Facteurs de l'ordre : [(2, 3), (3, 2), (5, 1), (7, 1)]
[+] Logarithme discret trouvé : a = 1847
[+] Vérification g^a == A : OK
[+] Flag : NDH{p0hl1g_h3llm4n_5m00th_p3rm}
```

## Pourquoi l'ordre est lisse

Dans Sₙ, l'ordre d'une permutation est le LCM des longueurs de ses cycles. En construisant soigneusement les cycles (petites tailles : 2, 3, 4, 5, 7...), on obtient un ordre facilement factorisable. Les groupes cryptographiquement sûrs requièrent un ordre à grand facteur premier.

## Remédiation

| Problème | Solution |
|----------|----------|
| Groupe à ordre lisse | Utiliser un groupe d'ordre **premier** (courbe elliptique NIST P-256, Curve25519) |
| DLP dans Sₙ | Sₙ n'est pas un groupe recommandé pour la cryptographie |

## Outils utilisés

- SageMath (`factor`, `crt`)
- Python 3

## Flag

```text
NDH{p0hl1g_h3llm4n_5m00th_p3rm}
```
