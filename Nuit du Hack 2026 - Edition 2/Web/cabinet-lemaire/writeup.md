# Cabinet Lemaire, writeup

**Catégorie :** Web
**Points :** 100
**Auteur :** Loufa

## Résumé

La page "mot de passe oublié" renvoie le jeton de réinitialisation dans la réponse de l'API, alors qu'il ne devrait partir que par e-mail. On le lit, on choisit un nouveau mot de passe pour l'associée gérante et on ouvre son dossier.

## Reconnaissance

Le briefing parle de Maître Hélène Lemaire. La page `/equipe.php` donne l'adresse de chaque avocat : `helene.lemaire@lemaire-associes.ndh`. L'espace clients a un lien "Mot de passe oublié".

## Exploitation

On ouvre l'onglet Réseau des outils de développement (ou un proxy) et on saisit l'adresse d'Hélène sur `/mot-de-passe-oublie.php`. La page affiche seulement "un lien vient de lui être envoyé", mais la réponse de `POST /api/reset` contient :

```json
{"ok":true,"message":"...","token":"3f9c...","expire":900}
```

On ouvre `/reinitialiser.php?token=3f9c...` et on choisit un mot de passe de 10 caractères minimum. On peut aussi le faire en ligne de commande :

```bash
curl -X POST -H 'Content-Type: application/json' \
     -d '{"token":"3f9c...","mdp":"Nouveau-mdp-2026"}' http://cible/api/reset/confirm
```

On se connecte sur `/connexion.php` et on ouvre le dossier "Opération Aubrac, acquisition". Le document "Accès à la salle de données" contient le drapeau.

## Le correctif

Ne jamais renvoyer le jeton à la personne qui fait la demande : il part seulement par e-mail, vers l'adresse du compte. Le jeton doit être à usage unique, court et lié à un seul compte. La réponse doit être la même que l'adresse existe ou non.

## Drapeau

`NDH{...}` (forme donnée à titre d'exemple seulement, jamais le vrai drapeau d'une instance)

## Outils utilisés

- Un navigateur avec ses outils de développement (ou Burp)
- curl
