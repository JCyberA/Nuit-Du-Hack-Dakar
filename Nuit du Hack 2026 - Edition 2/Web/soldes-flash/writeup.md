# Atelier Market, writeup

**Catégorie :** Web
**Points :** 200
**Auteur :** Loufa

## Résumé

Un code promo oublié dans un fichier JavaScript ne marche qu'une fois par compte, mais le serveur vérifie puis enregistre en deux temps. En envoyant beaucoup de requêtes en parallèle, on le fait créditer plusieurs fois et on achète l'Accès Premium à 100 euros.

## Reconnaissance

Après création d'un compte (10 euros offerts), les pages "Panier" et "Mon compte" chargent `/static/js/panier.js`. Un commentaire de développeur y cite le code de recette :

```javascript
// TODO avant la mise en production : retirer le code de recette ATELIER10 du jeu de test.
```

Appliqué une première fois, il ajoute 10 euros. La deuxième fois : "Ce code promotionnel a déjà été utilisé sur votre compte". L'Accès Premium coûte 100 euros.

## Exploitation

Le serveur regarde d'abord si le code a déjà été utilisé, attend 0,4 seconde (appel au service de fidélité), puis enregistre l'usage et crédite le solde. Entre la lecture et l'écriture, d'autres requêtes passent le même contrôle (condition de course).

On envoie une vingtaine de requêtes en même temps avec un compte neuf :

```python
import threading, requests
s = requests.Session()
# ... inscription ...
def go():
    s.post(URL + "/api/promo", json={"code": "ATELIER10"})
ts = [threading.Thread(target=go) for _ in range(25)]
[t.start() for t in ts]; [t.join() for t in ts]
```

Le solde dépasse 100 euros. On ajoute l'Accès Premium au panier et on passe commande. Le code d'activation affiché sur la page de confirmation est le drapeau.

## Le correctif

Rendre l'opération atomique : contrainte d'unicité sur le couple compte / code avec l'insertion avant le crédit, ou transaction qui verrouille avant la lecture. Retirer aussi les codes de test des fichiers servis aux clients.

## Drapeau

`NDH{...}` (forme donnée à titre d'exemple seulement, jamais le vrai drapeau d'une instance)

## Outils utilisés

- Un navigateur et ses outils de développement
- Python (threads), curl en parallèle ou Burp Turbo Intruder
