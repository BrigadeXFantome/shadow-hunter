# Sprint 4b — Coût dynamique et planner

**Branche :** `feat/s4b-dynamic-cost-planner` depuis `feat/pentx-autonomy`
**Effort :** 7–9 j-h
**Objectif :** remplacer la séquence statique par un planner qui choisit la
prochaine action au moindre coût utile, avec alternatives et justification.

## Tâches

### S4b-1 — DynamicCostEngine

- `scripts/lib/dynamic_cost.py` : coût = exposition + résistance + incertitude +
  impact + budget + tier + disponibilité outil.
- Évaluation paresseuse et versionnée ; invalidation policy/graph.
- Tests : monotonie, facteurs, version, cache borné.

### S4b-2 — Goal selectors

- Représentation structurée des buts : réduire l'incertitude, valider l'impact,
  prouver une identité, cartographier un service.
- Tests : sélection, priorité, buts conflictuels.

### S4b-3 — Recherche de chemins

- Dijkstra/A*/k-shortest selon la taille du graphe.
- Déterminisme pour un même graphe/policy/budget.
- Tests : chemin optimal simple, alternatives, graphe large.

### S4b-4 — Alternatives et rationale

- Chaque décision expose action, cible, coût, valeur, tier, seuil de confiance,
  réservation, alternatives rejetées et raison.
- Journalisation complète.
- Tests : rationale présent, alternative rejetée cohérente.

### S4b-5 — Fallback dégradé

- Sur dépassement de performance ou coût manquant : greedy loggé `degraded`.
- Aucun contournement du gate, du scope, du budget ou des preuves.
- Tests : fallback, logs, invariants préservés.

## Critères d'acceptation

- Même graphe/policy/budget → même plan.
- Valeur égale → action la moins risquée.
- Résistance élevée → action plus discrète.
- Confiance insuffisante → action de désambiguïsation, pas d'action à fort
  impact.
- Outil absent → action retirée du set faisable.
- Fallback visible et sûr.
- PR programme → `main` après S5 seulement.

## Démo

Sur un graphe synthétique, comparer deux chemins, montrer le choix, les
alternatives, puis forcer un dépassement de performance et montrer le fallback
greedy loggé.
