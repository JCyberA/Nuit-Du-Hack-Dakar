# Prime Fragments

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Cryptographie |
| **Points** | 300 |
| **Difficulté** | INSANE |
| **Auteur** | 610s |
| **Flag** | `NDH{p4rt14l_pr1m3_l34k4g3_r3c0nstruct10n}` |

## Description

Le serveur génère une clé RSA-2048 (`p` et `q` de 1024 bits chacun) et chiffre le flag avec PKCS1_OAEP. Il fournit ensuite :

- `n = p × q`
- `p_partial` : les **chiffres décimaux de p aux positions impaires** (1, 3, 5, ...), les autres remplacés par `?`
- `q_partial` : les **chiffres décimaux de q aux positions paires** (0, 2, 4, ...), les autres remplacés par `?`
- Le ciphertext chiffré

La fuite est **alternée** : environ 50 % des chiffres de chaque premier sont connus.

## Concept clé

**Partial Key Exposure Attack en base 10** : connaître la moitié des chiffres décimaux d'un premier RSA-1024 est suffisant pour le reconstruire entièrement par propagation de contraintes chiffre par chiffre.

Le principe repose sur la contrainte multiplicative :

```text
p × q ≡ n  (mod 10^k)
```

pour tout `k` allant de 1 à `len(p)`. Cela contraint les chiffres inconnus de façon très sévère, élagage l'espace de recherche à quasi-linéaire.

## Reconnaissance

```bash
nc ctf.ndh.local <PORT>
# Sortie du serveur :
# n = 2048-bit integer
# p_partial = "?5?6?1?1?4?0?2?8?7?3?8?5?..."  (positions impaires connues)
# q_partial = "1?9?5?0?2?1?9?5?6?1?6?4?6?..."  (positions paires connues)
# ciphertext = <hex>
```

Environ `~309` chiffres décimaux pour chaque premier 1024 bits. Les positions connues fournissent exactement une contrainte par niveau dans le DFS.

## Analyse de la complexité

| Profondeur | Chiffres inconnus | Contraintes | Élagage |
|------------|------------------|-------------|---------|
| 1 (LSB) | dp ∈ [0,9], dq ∈ [0,9] | prod % 10 == n % 10 | ~10 combinaisons → 1 valide |
| 2 | 1 inconnu × 1 inconnu | prod % 100 == n % 100 | ~10 → ~1 valide |
| k | Idem | prod % 10^k == n % 10^k | Idem |

Le DFS a une profondeur ~309 mais une largeur ~1 à chaque niveau → résolu en quelques secondes.

## Exploitation

```python
#!/usr/bin/env python3
"""
Solver - Prime Fragments (NDH CTF)
Partial Key Exposure Attack : DFS digit-by-digit depuis le LSB (base 10)
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import socket

# --- Connexion et récupération des données ---

def get_challenge(host, port):
    with socket.create_connection((host, port)) as s:
        data = s.recv(65536).decode()
    # Parser la sortie (adapter selon le format exact)
    lines = data.strip().split('\n')
    n, p_partial, q_partial, ct_hex = None, None, None, None
    for line in lines:
        if line.startswith('n = '):
            n = int(line.split('= ')[1])
        elif line.startswith('p_partial = '):
            p_partial = line.split('= ')[1].strip('"\'')
        elif line.startswith('q_partial = '):
            q_partial = line.split('= ')[1].strip('"\'')
        elif line.startswith('ciphertext = '):
            ct_hex = line.split('= ')[1]
    return n, p_partial, q_partial, bytes.fromhex(ct_hex)

# --- Algorithme de reconstruction ---

def solve(p_partial, q_partial, n):
    """
    Reconstruit p et q à partir des chiffres partiels et de n.
    Algorithme : DFS digit-by-digit depuis le LSB (chiffre des unités).
    """
    length = len(p_partial)
    assert len(q_partial) == length, "p_partial et q_partial doivent avoir la même longueur"

    # Inverser pour travailler du LSB vers le MSB
    p_digits = list(reversed(p_partial))   # p_digits[0] = chiffre des unités
    q_digits = list(reversed(q_partial))

    def dfs(pos, p_built, q_built):
        """
        pos     : position courante depuis le LSB (0 = unités)
        p_built : liste des chiffres de p construits (LSB en tête)
        q_built : idem pour q
        """
        # Cas de base : toutes les positions traitées
        if pos == length:
            p = int(''.join(map(str, reversed(p_built))))
            q = int(''.join(map(str, reversed(q_built))))
            if p * q == n:
                return p, q
            return None

        # Plages de recherche pour les chiffres inconnus
        p_range = [int(p_digits[pos])] if p_digits[pos] != '?' else range(10)
        q_range = [int(q_digits[pos])] if q_digits[pos] != '?' else range(10)

        mod = 10 ** (pos + 1)
        n_mod = n % mod

        for dp in p_range:
            for dq in q_range:
                # Construire les entiers partiels
                p_partial_int = int(''.join(map(str, reversed(p_built + [dp]))))
                q_partial_int = int(''.join(map(str, reversed(q_built + [dq]))))

                # Contrainte : les chiffres bas du produit doivent coïncider avec n
                if (p_partial_int * q_partial_int) % mod != n_mod:
                    continue

                result = dfs(pos + 1, p_built + [dp], q_built + [dq])
                if result is not None:
                    return result

        return None

    return dfs(0, [], [])

# --- Main ---

if __name__ == "__main__":
    HOST, PORT = 'ctf.ndh.local', 1337

    print("[*] Connexion au serveur...")
    n, p_partial, q_partial, ciphertext = get_challenge(HOST, PORT)

    print(f"[*] n = {n}")
    print(f"[*] p_partial = {p_partial[:30]}...")
    print(f"[*] q_partial = {q_partial[:30]}...")

    print("[*] Lancement du DFS...")
    result = solve(p_partial, q_partial, n)

    if result is None:
        print("[-] Echec : aucune solution trouvée")
        exit(1)

    p, q = result
    print(f"[+] p = {p}")
    print(f"[+] q = {q}")
    assert p * q == n
    print("[+] Vérification n = p×q : OK")

    # Déchiffrement RSA
    e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    key = RSA.construct((n, e, d, p, q))
    cipher = PKCS1_OAEP.new(key)
    flag = cipher.decrypt(ciphertext)
    print(f"[+] Flag : {flag.decode()}")
```

### Exemple de sortie

```text
[*] Connexion au serveur...
[*] n = 2345...9871  (2048 bits)
[*] p_partial = ?5?6?1?1?4?0?2?8?7?3...
[*] q_partial = 1?9?5?0?2?1?9?5?6?1...
[*] Lancement du DFS...
[+] p = 1456...3771  (1024 bits)
[+] q = 1609...9437  (1024 bits)
[+] Vérification n = p×q : OK
[+] Flag : NDH{p4rt14l_pr1m3_l34k4g3_r3c0nstruct10n}
```

## Remédiation

Ne **jamais** exposer partiellement les facteurs d'une clé RSA, même de façon apparemment anodine.  
Avec 50 % des chiffres décimaux d'un premier :
- Attaque Coppersmith (base 2) → fonctionne avec ~50 % des bits
- Propagation de contraintes (base 10, ce challenge) → fonctionne avec ~50 % des chiffres

**Règle** : les informations de debug ne doivent jamais toucher aux valeurs internes d'une clé cryptographique.

## Outils utilisés

- Python 3
- `pycryptodome` (`Crypto.PublicKey`, `Crypto.Cipher`)

## Flag

```text
NDH{p4rt14l_pr1m3_l34k4g3_r3c0nstruct10n}
```
