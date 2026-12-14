# Rust Maze

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Rétro-ingénierie avancée |
| **Points** | 350 |
| **Difficulté** | HARD |
| **Auteur** | 610s |

## Description

Binaire Rust dont les **`Drop` handlers** (destructeurs) forment le vérifieur de flag. L'ordre de destruction - **inverse de l'ordre d'insertion dans un `Vec`** - doit correspondre à la séquence attendue. Les bytes du flag sont **XOR-encodés avec leur indice**.

## Concept clé

En Rust, les objets sont détruits **dans l'ordre inverse** de leur déclaration / insertion. Si on insère `[A, B, C]` dans un `Vec`, l'ordre de drop est `C, B, A`. La vérification ici utilise ce mécanisme : chaque `Drop::drop()` vérifie un byte du flag à l'indice correspondant.

**Encodage** : `flag[i] XOR i`

## Reconnaissance

```bash
file rust_maze
# ELF 64-bit LSB executable, stripped, Rust

strings rust_maze
# Peu de strings utiles (Rust mangling + stripped)

./rust_maze TESTINPUT
# Wrong flag

# Désassembler avec Ghidra (plugin Rust recommandé)
# Repérer les vtables de Drop → nombreux appels à des fonctions Drop::drop
# Pattern : chaque Drop vérifie un byte
```

## Analyse Ghidra

```bash
# Identifier les vtables Drop
# Sous Ghidra : Search > For Bytes > chercher le pattern des vtables Rust
# Chaque vtable a : [taille, alignement, fn_drop, ...]

# Désassembler les fonctions Drop :
# drop_impl_N:
#   ; Vérifier flag[i] XOR i == EXPECTED_BYTE
#   movzx eax, BYTE PTR [rbx+0x10]   ; flag[i]
#   xor    eax, N                    ; XOR avec l'indice
#   cmp    eax, EXPECTED_BYTE
#   jne    .wrong
#   ; ...
```

## Exploitation

```python
#!/usr/bin/env python3
"""
Solver - Rust Maze (NDH CTF)
Extraire les EXPECTED_BYTE depuis chaque Drop handler et inverser le XOR.
"""

# --- Approche 1 : Analyse statique via Ghidra ---
# Extraire manuellement les EXPECTED_BYTE depuis chaque Drop handler

# EXPECTED[i] = valeur attendue à la position i (après XOR avec i)
# Ordre de drop = inverse de l'ordre de création
# Donc la vérification des drops 0, 1, 2, ... correspond au flag en ORDRE INVERSE

# Exemple (à adapter selon l'analyse réelle) :
EXPECTED = [
    # (indice_drop, expected_byte_après_xor)
    (0, 0x4e),   # 'N' XOR 0 = 0x4e → flag[last] = 'N' XOR last
    (1, 0x44),   # à remplir depuis Ghidra
    (2, 0x48),
    # ...
]

# Reconstruire le flag
# L'ordre des drops est inversé par rapport à l'ordre d'insertion
# Si le Vec a N éléments : drop 0 correspond à element[N-1], drop 1 à element[N-2], etc.

def reconstruct_flag(expected_drop_order, n_elements):
    """
    expected_drop_order : liste de (drop_index, expected_byte_after_xor)
                          dans l'ordre où les drops sont appelés
    n_elements : nombre d'éléments dans le Vec
    """
    flag = bytearray(n_elements)
    for drop_idx, expected_byte in expected_drop_order:
        # L'élément N-1-drop_idx est détruit en drop_idx-ième position
        element_idx = n_elements - 1 - drop_idx
        # expected_byte = flag[element_idx] XOR element_idx
        flag[element_idx] = expected_byte ^ element_idx
    return bytes(flag)

# --- Approche 2 : Tracer l'exécution ---
# Utiliser frida ou ltrace pour intercepter les Drop handlers à l'exécution

frida_script = """
// Script Frida pour intercepter les Drop handlers
var base = Module.getBaseAddress('rust_maze');

// Adresses des Drop handlers (à extraire via Ghidra)
var drop_addrs = [
    base.add(0x1234),   // drop_impl_0
    base.add(0x1289),   // drop_impl_1
    // ...
];

drop_addrs.forEach(function(addr, i) {
    Interceptor.attach(addr, {
        onEnter: function(args) {
            // args[0] = this (pointeur sur la structure)
            var byte_val = Memory.readU8(args[0].add(0x10));
            var expected = Memory.readU8(args[0].add(0x14));
            console.log('Drop ' + i + ': got=' + byte_val.toString(16) +
                        ' expected=' + expected.toString(16));
        }
    });
});
"""

# --- Approche 3 : Brute-force guidé ---
# Si le flag suit le format NDH{...}, les premiers bytes sont connus
# Réduire l'espace de recherche

KNOWN_PREFIX = b'NDH{'
KNOWN_SUFFIX = b'}'

# Tester des candidats
import subprocess

def test_flag(flag_candidate: str) -> bool:
    result = subprocess.run(
        ['./rust_maze', flag_candidate],
        capture_output=True, text=True, timeout=5
    )
    return 'correct' in result.stdout.lower() or result.returncode == 0

# Reconstruire depuis les EXPECTED extraits de Ghidra
# (à adapter avec les vraies valeurs)
N = 32   # longueur du flag body
# Extraire les EXPECTED depuis Ghidra...
# expected_bytes = [...]  # à remplir

# Test
flag = reconstruct_flag(EXPECTED[:len(EXPECTED)], len(EXPECTED))
flag_str = flag.decode('ascii', errors='replace')
print(f"[*] Flag reconstruit : '{flag_str}'")

if test_flag(flag_str):
    print(f"[+] Flag confirmé : {flag_str}")
```

### Script Rust de reconstruction

```rust
// reconstruct.rs
// Reconstruire le flag en simulant l'ordre de drop

fn main() {
    // Valeurs attendues extraites de Ghidra (expected[i] = val APRÈS XOR avec l'indice d'élément)
    let expected: Vec<u8> = vec![
        0x4e, 0x44, 0x48, 0x7b,   // NDH{
        // ... compléter depuis Ghidra
        0x7d,                      // }
    ];

    let n = expected.len();
    let mut flag = vec![0u8; n];

    // Les drops se font dans l'ordre inverse → drop[0] correspond à element[n-1]
    for (drop_idx, &expected_byte) in expected.iter().enumerate() {
        let element_idx = n - 1 - drop_idx;
        flag[element_idx] = expected_byte ^ (element_idx as u8);
    }

    println!("Flag : {}", String::from_utf8_lossy(&flag));
}
```

## Remédiation

| Problème | Solution |
|----------|----------|
| Vérification dans les Drop handlers | Ne pas encoder la logique de sécurité dans les destructeurs - ordre de drop opaque mais analysable |
| XOR avec l'indice | XOR avec l'indice est trop simple - utiliser un KDF (PBKDF2, Argon2) |
| Distribution du vérifieur | Ne jamais distribuer un vérifieur inversible côté client |

## Outils utilisés

- Ghidra avec plugin Rust
- Frida (optionnel, traçage dynamique)
- Python 3 / Rust (reconstruction offline)

## Flag

```text
NDH{...}
```
