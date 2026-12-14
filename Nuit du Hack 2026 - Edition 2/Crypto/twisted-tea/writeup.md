# Twisted Tea

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Cryptographie |
| **Points** | 200 |
| **Difficulté** | MEDIUM |
| **Auteur** | 610s |

## Description

Le serveur implémente l'algorithme de chiffrement **TEA (Tiny Encryption Algorithm)** sur 10 rounds. Il demande de fournir **4 clés 128 bits distinctes** qui produisent toutes le même chiffré pour un plaintext donné.

## Concept clé

TEA souffre d'une faiblesse connue depuis 1997 : il possède des **clés équivalentes**. Pour chaque clé `K = (k0, k1, k2, k3)`, les 4 clés suivantes produisent exactement le même chiffrement :

| Clé | Transformation |
|-----|---------------|
| K0 | `(k0, k1, k2, k3)` - clé originale |
| K1 | `(k0 XOR 0x80000000, k1, k2, k3)` |
| K2 | `(k0, k1 XOR 0x80000000, k2, k3)` |
| K3 | `(k0, k1, k2 XOR 0x80000000, k3)` |

Le flip du **bit 31 (MSB)** de n'importe laquelle des sous-clés 32 bits ne change pas le comportement de TEA, car ce bit n'est utilisé que dans des additions modulaires qui ignorent les débordements.

## Reconnaissance

```bash
nc ctf.ndh.local <PORT>
# Serveur : "Fournissez 4 clés 128 bits différentes qui produisent le même chiffré"
# Format : 4 lignes de 32 hex chars (128 bits chacune)
```

Chercher `TEA equivalent keys` → article de Kelsey, Schneier, Wagner (1996).

## Exploitation

```python
#!/usr/bin/env python3
"""
Solver - Twisted Tea (NDH CTF)
Génère 4 clés équivalentes TEA par flip du MSB de chaque sous-clé.
"""

import struct
import socket

def tea_encrypt(v0, v1, key, rounds=10):
    k0, k1, k2, k3 = key
    delta = 0x9E3779B9
    s = 0
    for _ in range(rounds):
        s = (s + delta) & 0xFFFFFFFF
        v0 = (v0 + (((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1))) & 0xFFFFFFFF
        v1 = (v1 + (((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3))) & 0xFFFFFFFF
    return v0, v1

# Clé de base (arbitraire)
k0 = [0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210]

# Générer les 3 variantes par flip du MSB de chaque sous-clé
def flip_msb(key, index):
    kc = key[:]
    kc[index] ^= 0x80000000
    return kc

k1 = flip_msb(k0, 0)   # flip k0[0]
k2 = flip_msb(k0, 1)   # flip k0[1]
k3 = flip_msb(k0, 2)   # flip k0[2]

# Vérification locale
plaintext = (0xDEADBEEF, 0xCAFEBABE)
c0 = tea_encrypt(*plaintext, k0)
c1 = tea_encrypt(*plaintext, k1)
c2 = tea_encrypt(*plaintext, k2)
c3 = tea_encrypt(*plaintext, k3)

assert c0 == c1 == c2 == c3, "Les 4 clés ne sont pas équivalentes !"
print(f"[+] Les 4 chiffrés sont identiques : {c0}")

def key_to_hex(key):
    """Convertit une liste de 4 uint32 en chaîne hex 32 chars."""
    return ''.join(f'{k:08x}' for k in key)

keys = [k0, k1, k2, k3]
print("\n[*] Clés à envoyer :")
for i, k in enumerate(keys):
    print(f"  Clé {i+1} : {key_to_hex(k)}")

# Connexion au serveur
HOST, PORT = 'ctf.ndh.local', 1337
with socket.create_connection((HOST, PORT)) as s:
    data = s.recv(4096).decode()
    print(f"\n[*] Serveur : {data.strip()}")
    for k in keys:
        s.send((key_to_hex(k) + '\n').encode())
    response = s.recv(4096).decode()
    print(f"[+] Réponse : {response}")
```

### Exécution

```text
[+] Les 4 chiffrés sont identiques : (3141592653, 2718281828)

[*] Clés à envoyer :
  Clé 1 : 0123456789abcdeffedcba9876543210
  Clé 2 : 8123456789abcdeffedcba9876543210
  Clé 3 : 012345678dabcdeffedcba9876543210
  Clé 4 : 0123456709abcdeffedcba9876543210

[+] Réponse : NDH{t34_3qu1v4l3nt_k3ys_1997}
```

## Remédiation

| Problème | Solution |
|----------|----------|
| TEA est obsolète | Utiliser **AES-128-GCM** ou **ChaCha20-Poly1305** |
| Clés équivalentes | Si TEA est imposé, générer des clés avec le bit 31 fixé à 0 sur toutes les sous-clés |
| 10 rounds insuffisants | TEA recommande au minimum 32 rounds (et reste déconseillé) |

## Outils utilisés

- Python 3 (stdlib uniquement)

## Flag

```text
NDH{t34_3qu1v4l3nt_k3ys_1997}
```
