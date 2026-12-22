# Sprint 4b — Coût dynamique et planner

**Branches :** `feat/s4b-dynamic-cost-planner` (branche programme prévue) et
branches de tâche depuis `feat/pentx-autonomy` (`feat/s4b-2-goal-selectors` pour
S4b-2)
**Statut :** `in-progress` — S4b-1 `done` et fusionné dans
`feat/pentx-autonomy` via PR [#48](https://github.com/BrigadeXFantome/shadow-hunter/pull/48)
(`85adba5`) ; S4b-2 `in-progress` sur `feat/s4b-2-goal-selectors` ; S4b-3 à
S4b-5 `todo`. Dépend de S4a (AssetGraph) et de la baseline S2 (budget, détection,
planner v1). Pas de porte `main` : livraison dans le programme avant S5 ; seule
la promotion S5 vers `main` porte le tag `pentx-autonomy-s5`.
**Effort :** 7–9 j-h
**Objectif :** remplacer la séquence statique par un planner qui choisit la
prochaine action au moindre coût utile, avec alternatives et justification.

## Tâches

### S4b-1 — DynamicCostEngine — `done`

Fusionné dans `feat/pentx-autonomy` via PR
[#48](https://github.com/BrigadeXFantome/shadow-hunter/pull/48) (`85adba5`).

- `scripts/lib/dynamic_cost.py` : coût = exposition + résistance + incertitude +
  impact + budget + tier + disponibilité outil.
- Évaluation paresseuse et versionnée ; invalidation policy/graph.
- Tests : `scripts/tests/test_dynamic_cost.py` (monotonie, facteurs, version,
  cache borné).

### S4b-2 — Goal selectors — `in-progress`

- `scripts/lib/goal_selectors.py` et `scripts/tests/test_goal_selectors.py` :
  représentation structurée, versionnée et fail-closed des buts (réduire
  l'incertitude, valider l'impact, prouver une identité, prouver l'exposition
  d'un service, cartographier un service, découvrir les voisins).
- Sélection déterministe par priorité puis `selector_id`, matrice explicite des
  conflits, rejets motivés, override opérateur audité et sérialisation stable.
- Tests : validation, sélection, priorité, buts conflictuels et complémentaires,
  override, déterminisme et sérialisation.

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
- Pas de porte `main` pour S4b ; la PR programme → `main` intervient après S5
  seulement, avec le tag `pentx-autonomy-s5`.

## Démo

Sur un graphe synthétique, comparer deux chemins, montrer le choix, les
alternatives, puis forcer un dépassement de performance et montrer le fallback
greedy loggé.
