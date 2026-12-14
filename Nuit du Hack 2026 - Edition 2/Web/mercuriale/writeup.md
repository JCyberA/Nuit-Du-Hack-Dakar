# Mercuriale, writeup

**Catégorie :** Web
**Points :** 100
**Auteur :** Loufa

## Résumé

L'outil d'aperçu charge n'importe quelle adresse à la place du visiteur (SSRF). Un filtre refuse "localhost" et "127.0.0.1", mais pas les autres écritures de la même adresse. On atteint la console de maintenance interne et on lit le drapeau.

## Reconnaissance

La page `/apercu` demande l'adresse d'une page produit et affiche son titre et son contenu. La page `/aide` dit que les adresses internes sont refusées et que la console de maintenance tourne sur le port 9000 de la machine.

## Exploitation

On essaie d'abord l'adresse évidente :

```text
http://localhost:9000/
```

Réponse : "Cette adresse est interne au serveur et ne peut pas être consultée." Le filtre compare du texte. Le même hôte peut s'écrire autrement :

```text
http://127.1:9000/
http://0.0.0.0:9000/
http://2130706433:9000/
```

L'aperçu affiche alors la console de maintenance. Son texte contient la clé de licence, qui est le drapeau.

## Le correctif

Résoudre le nom de domaine, puis refuser les adresses locales et privées sur l'adresse obtenue, pas sur le texte de l'URL. Faire la même vérification à chaque redirection. Faire tourner le robot sur un réseau qui n'a pas accès aux services d'administration.

## Drapeau

`NDH{...}` (forme donnée à titre d'exemple seulement, jamais le vrai drapeau d'une instance)

## Outils utilisés

- Un navigateur
- curl
