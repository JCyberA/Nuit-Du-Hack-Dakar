# Neural Obfuscator

| Champ | Valeur |
|-------|--------|
| **Catégorie** | Rétro-ingénierie avancée |
| **Points** | 400 |
| **Difficulté** | HARD |
| **Auteur** | 610s |

## Description

Vérification de flag via un **réseau de neurones à seeds fixes**. Un CAPTCHA comportemental mesure le timing de frappe. En reconstruisant les poids du réseau hors-ligne (les seeds étant fixes), on inverse le pass de vérification sans interagir avec le CAPTCHA.

## Concept clé

Le réseau de neurones utilise des **seeds numpy fixes** pour l'initialisation des poids. Les seeds étant connues (extraites du code source fourni), on peut reconstruire le réseau **identique** hors-ligne, puis résoudre `F(flag) = target` par inversion ou optimisation.

**Faille** : les seeds fixes rendent le réseau complètement déterministe et reproductible. L'aléatoire n'est qu'apparent.

## Reconnaissance

```bash
# Le code source neural_check.py est fourni
cat neural_check.py

# Extrait :
# import numpy as np
# np.random.seed(42)       ← seed fixe !
# W1 = np.random.randn(64, 128)
# b1 = np.random.randn(64)
# np.random.seed(1337)     ← seed fixe !
# W2 = np.random.randn(32, 64)
# ...

# CAPTCHA : mesure le timing entre les frappes
# → si les délais sont trop réguliers (robot) → rejeté
# → mais on peut ne pas utiliser le service du tout
```

## Exploitation

```python
#!/usr/bin/env python3
"""
Solver - Neural Obfuscator (NDH CTF)
Reconstruction du réseau hors-ligne → inversion → flag.
"""

import numpy as np

# --- Reconstruction du réseau avec les seeds fixes ---
# (seeds extraites de neural_check.py)

def build_network():
    """Reconstruire le réseau de neurones avec les seeds connues."""
    layers = []

    np.random.seed(42)
    W1 = np.random.randn(64, 128).astype(np.float32)
    b1 = np.random.randn(64).astype(np.float32)
    layers.append((W1, b1))

    np.random.seed(1337)
    W2 = np.random.randn(32, 64).astype(np.float32)
    b2 = np.random.randn(32).astype(np.float32)
    layers.append((W2, b2))

    np.random.seed(2024)
    W3 = np.random.randn(16, 32).astype(np.float32)
    b3 = np.random.randn(16).astype(np.float32)
    layers.append((W3, b3))

    return layers

def relu(x):
    return np.maximum(0, x)

def sigmoid(x):
    return 1 / (1 + np.exp(-x))

def forward(x, layers):
    """Passe avant du réseau."""
    h = x.astype(np.float32)
    for i, (W, b) in enumerate(layers):
        h = W @ h + b
        if i < len(layers) - 1:
            h = relu(h)   # ReLU sur les couches cachées
        else:
            h = sigmoid(h)   # Sigmoid sur la couche de sortie
    return h

# --- Identifier la valeur cible ---
# La vérification : network(flag_encoded) == TARGET
# TARGET est une constante dans neural_check.py
TARGET = np.array([0.9, 0.1, 0.9, 0.1, 0.9, 0.9, 0.1, 0.9,   # extraire du code
                   0.1, 0.9, 0.1, 0.9, 0.9, 0.1, 0.1, 0.9], dtype=np.float32)

# --- Méthode 1 : Gradient descent inverse ---
# Trouver flag_encoded tel que network(flag_encoded) ≈ TARGET

def invert_network(layers, target, lr=0.1, n_iter=10000):
    """Optimiser l'entrée pour minimiser ||network(x) - target||²."""
    # Initialisation aléatoire
    x = np.random.randn(128).astype(np.float32) * 0.1

    for iteration in range(n_iter):
        # Forward pass
        activations = [x]
        h = x
        for i, (W, b) in enumerate(layers):
            h = W @ h + b
            if i < len(layers) - 1:
                h = relu(h)
            else:
                h = sigmoid(h)
            activations.append(h)

        # Loss
        loss = np.mean((activations[-1] - target)**2)
        if iteration % 1000 == 0:
            print(f"  Iter {iteration}: loss = {loss:.6f}")

        # Backward pass (gradient par différences finies simplifiées)
        eps = 1e-4
        grad = np.zeros_like(x)
        for j in range(len(x)):
            x_plus = x.copy()
            x_plus[j] += eps
            loss_plus = np.mean((forward(x_plus, layers) - target)**2)
            grad[j] = (loss_plus - loss) / eps

        x -= lr * grad

        if loss < 1e-6:
            print(f"[+] Convergé en {iteration} itérations")
            break

    return x

# --- Méthode 2 : Brute-force sur le charset du flag ---
# Si le flag est ASCII et de longueur connue

def encode_flag(flag_str: str, input_size: int = 128) -> np.ndarray:
    """Encoder un flag en vecteur d'entrée."""
    encoded = np.zeros(input_size, dtype=np.float32)
    for i, c in enumerate(flag_str):
        if i < input_size:
            encoded[i] = ord(c) / 127.0   # normalisation
    return encoded

def check_flag(flag_str: str, layers, target) -> bool:
    """Vérifier si un flag produit la sortie TARGET."""
    encoded = encode_flag(flag_str)
    output = forward(encoded, layers)
    return np.allclose(output, target, atol=0.1)

# --- Main ---
print("[*] Reconstruction du réseau...")
layers = build_network()
print(f"[*] Architecture : {[W.shape for W, b in layers]}")

# Méthode 1 : inversion par gradient
print("\n[*] Méthode 1 : inversion par gradient...")
x_opt = invert_network(layers, TARGET)

# Décoder le vecteur optimisé en caractères ASCII
flag_chars = [chr(int(round(x * 127))) for x in x_opt if 32 <= int(round(x * 127)) < 127]
flag_candidate = ''.join(flag_chars)
print(f"[*] Candidat décodé : '{flag_candidate}'")

# Méthode 2 : vérification directe des candidats
# (si on a des hypothèses sur le format du flag)
test_flags = [
    'NDH{n3ur4l_0bfusc4ti0n}',
    'NDH{s33d_1s_th3_w34k_p0int}',
]
for f in test_flags:
    if check_flag(f, layers, TARGET):
        print(f"[+] Flag : {f}")
        break

# Vérifier le candidat issu du gradient
for candidate in [flag_candidate, 'NDH{' + flag_candidate + '}']:
    if check_flag(candidate, layers, TARGET):
        print(f"[+] Flag confirmé : {candidate}")
```

## Remédiation

| Problème | Solution |
|----------|----------|
| Seeds fixes | Utiliser un CSPRNG per-instance pour initialiser les poids |
| Réseau reconstituable offline | Ne pas distribuer l'architecture ni les seeds dans le code client |
| CAPTCHA comportemental seul | Le CAPTCHA de timing n'est pas une frontière de sécurité - l'inversion offline le contourne complètement |

## Outils utilisés

- Python 3 (NumPy)
- script de reconstruction offline

## Flag

```text
NDH{...}
```
