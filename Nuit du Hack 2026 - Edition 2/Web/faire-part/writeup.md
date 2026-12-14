# Faire-Part, writeup

**Catégorie :** Web
**Points :** 100
**Auteur :** Loufa

## Résumé

L'aperçu de l'invitation met le texte du client dans un template Jinja2 sans le protéger. Un filtre bloque quelques mots, mais on peut les reconstruire au moment du rendu.

## Reconnaissance

La page "Personnaliser" a un champ de texte et indique les variables disponibles : `{{ maries }}`, `{{ date }}`, `{{ lieu }}`, `{{ prenom_invite }}`. C'est la syntaxe de Jinja2. On teste :

```text
{{ 7*7 }}
```

L'aperçu affiche `49`, donc le texte est évalué par le serveur.

## Exploitation

Les payloads classiques sont refusés (`config`, `popen`, `flag`, ...). Le filtre ne regarde que le texte envoyé. Jinja permet de coller des chaînes avec `~`, donc on peut écrire le nom de la variable en deux morceaux. Le drapeau est dans les variables d'environnement du processus :

```text
{{ lipsum.__globals__['os'].environ['FL'~'AG'] }}
```

`lipsum` est une fonction globale de Jinja. Son `__globals__` donne accès au module `os`.

## Le correctif

Ne jamais passer un texte utilisateur à `render_template_string`. Remplacer les variables avec `str.format_map` sur un dictionnaire fixe, ou utiliser `SandboxedEnvironment`. Une liste de mots interdits ne protège pas.

## Drapeau

`NDH{...}` (forme donnée à titre d'exemple seulement, jamais le vrai drapeau d'une instance)

## Outils utilisés

- Un navigateur
- curl
