# Résumé ADR-0008 — Impact business et modèles de coût

**ADR complet :** [0008-business-impact-and-cost-models.md](../adr/0008-business-impact-and-cost-models.md)

## Décision

- Modèles locaux `cost_models.json` avec source, date, région, devise, unité,
  fourchette basse/haute, confiance, hypothèses et limites.
- Priorité aux valeurs `Operator-Provided`.
- Les estimations modèle sont labellisées `Model-Based-Estimate` avec source et
  date.
- Sans mapping fiable : `Not-Quantified`, jamais zéro ni chiffre inventé.
- L'impact est porté par les nœuds `BusinessAsset`/`Data`, hérité par les
  findings via le graphe.
- Aucun appel externe par défaut.

## Pourquoi

Un modèle intégré unique invente de la précision ; un modèle purement manuel ne
passe pas à l'échelle. L'opérateur doit pouvoir fournir son contexte.

## Impact opérateur

- Le rapport affiche les fourchettes, labels, sources et trous de données.
- Une valeur opérateur remplace l'estimation modèle.
- L'absence de contexte est visible, pas masquée.

## Points de vigilance

- Ne jamais présenter une estimation comme un fait.
- Versionner les modèles et invalider les caches dépendants.
- Protéger la confidentialité des données cibles.
