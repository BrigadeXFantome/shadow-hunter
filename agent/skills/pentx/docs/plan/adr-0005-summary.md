# Résumé ADR-0005 — AssetGraph dynamique et event sourcing

**ADR complet :** [0005-asset-graph-and-event-sourcing.md](../adr/0005-asset-graph-and-event-sourcing.md)

## Décision

- Graphe custom en mémoire, sans NetworkX sur le chemin critique.
- Nœuds : Host, Service, Endpoint, Identity, Data, Finding, Technique, Evidence,
  BusinessAsset.
- Trois dimensions d'arêtes : structurelle, comportementale, contextuelle.
- Chaque mutation est un événement JSONL hash-chaîné, rejoué dans le graphe ;
  snapshot SQLite pour accélérer la reprise.
- Coûts calculés paresseusement, invalidés sur changement de politique, scope ou
  preuve ; `goal_selector` structuré.
- Aucun secret dans le graphe, les événements, les snapshots ou les exports.

## Pourquoi

Le planner a besoin d'un modèle durable, queryable et rejouable pour corréler les
actifs, l'incertitude et les preuves. Une base graphe lourde ne convient pas à
Termux.

## Impact opérateur

- Le dashboard montre taille, version, confiance et état dégradé du graphe.
- Une corruption d'événement arrête les mutations et passe en lecture
  seule/simulation.
- Le rapport peut citer les preuves et les chemins de corrélation.

## Points de vigilance

- Croissance du journal : snapshots et rétention.
- Pas de reset silencieux après une erreur d'intégrité.
- Benchmark 10k/50k obligatoire.
