# Nexus, writeup

**Catégorie :** Web
**Points :** 300
**Auteur :** Loufa

## Résumé

Une source map oubliée en production montre une route cachée de fusion de préférences. Cette fusion est vulnérable à la pollution de prototype, ce qui permet de devenir administrateur. L'outil d'administration construit ensuite une commande shell avec une entrée mal filtrée.

## Reconnaissance

La page d'accueil charge `/static/js/app.min.js`. Sa dernière ligne indique :

```javascript
//# sourceMappingURL=app.min.js.map
```

La source map contient le code d'origine du front. Deux fichiers sont utiles : `settings.js` cite l'ancienne route `/api/settings/merge`, et `nav.js` affiche un lien d'administration quand `/api/me` renvoie `isAdmin: true`.

## Exploitation

1. Pollution de prototype. Avec le compte de démonstration (`demo@nexus-supervision.ndh` / `demo-2026`), on envoie un objet dont la clé est `__proto__` :

```text
POST /api/settings/merge
{"__proto__": {"isAdmin": true}}
```

La fusion récursive écrit dans `Object.prototype`. L'objet utilisateur ne définit pas `isAdmin`, il hérite donc de `true`. `/api/me` répond `isAdmin: true`, le lien "Administration" apparaît et `/admin` s'ouvre.

2. Injection de commande. L'outil "Test de connexion à un agent" exécute `nc -zv -w 3 HOTE 8000`. L'espace, `;`, `|`, `&`, `` ` ``, le retour à la ligne, `<`, `>` et `\` sont refusés, mais pas `$()` ni `${IFS}` :

```text
/admin?hote=$(printenv${IFS}FLAG)
```

La valeur de la variable devient le nom d'hôte et `nc` l'affiche dans son message d'erreur. Le drapeau apparaît dans le résultat.

## Le correctif

Ne pas publier de source map en production. Refuser `__proto__`, `constructor` et `prototype` dans la fusion, ou utiliser des objets sans prototype. Vérifier les rôles côté serveur avec une liste explicite. Ne jamais construire une commande shell avec une entrée utilisateur : utiliser `execFile` avec un tableau d'arguments et valider le nom d'hôte.

## Drapeau

`NDH{...}` (forme donnée à titre d'exemple seulement, jamais le vrai drapeau d'une instance)

## Outils utilisés

- Un navigateur et ses outils de développement
- curl
