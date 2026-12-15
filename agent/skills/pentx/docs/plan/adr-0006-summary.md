# Résumé ADR-0006 — Coût dynamique et planner

**ADR complet :** [0006-dynamic-cost-and-planner.md](../adr/0006-dynamic-cost-and-planner.md)

## Décision

- `DynamicCostEngine` combine exposition, résistance, confiance, gain
  d'information, impact business, budget, tier et disponibilité outil.
- Coûts paresseux et versionnés ; invalidation par politique et version de
  graphe.
- Le planner utilise des `goal_selector` structurés et une recherche
  Dijkstra/A*/k-shortest.
- Chaque décision expose action, coût, valeur attendue, tier, réservation,
  alternatives rejetées et rationale.
- Fallback greedy loggé `degraded` si performance/coût indisponible, sans bypass
  de sûreté.

## Pourquoi

La séquence statique actuelle ne peut pas choisir la moindre résistance, ignorer
une action trop risquée, ni expliquer son choix.

## Impact opérateur

- Le dashboard montre le choix courant et les alternatives.
- Le planner peut préférer une désambiguïsation à une exploitation incertaine.
- Le fallback est visible, pas silencieux.

## Points de vigilance

- Déterminisme pour un même état.
- Calibration des poids et tests de scénarios.
- Aucun contournement du gate/budget/scope.
