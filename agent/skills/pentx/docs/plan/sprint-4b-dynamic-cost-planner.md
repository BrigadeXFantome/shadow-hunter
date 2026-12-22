# Sprint 4b — Coût dynamique et planner

**Branches :** `feat/s4b-dynamic-cost-planner` (branche programme prévue) et
branches de tâche depuis `feat/pentx-autonomy` (`feat/s4b-3-path-search` pour
S4b-3 et `feat/s4b-4-alternatives-rationale` pour S4b-4)
**Statut :** `in-progress` — S4b-1 `done` et fusionné dans
`feat/pentx-autonomy` via PR [#48](https://github.com/BrigadeXFantome/shadow-hunter/pull/48)
(`85adba5`) ; S4b-2 `done` et fusionné via PR
[#49](https://github.com/BrigadeXFantome/shadow-hunter/pull/49) (`7331d64`) ;
S4b-3 `done` et fusionné via PR
[#50](https://github.com/BrigadeXFantome/shadow-hunter/pull/50) (`3300986`) ;
S4b-4 `in-progress` sur `feat/s4b-4-alternatives-rationale` ; S4b-5 `todo`.
Dépend de S4a (AssetGraph) et de la baseline S2 (budget, détection, planner v1).
Pas de porte `main` : livraison dans le programme avant S5 ; seule la promotion
S5 vers `main` porte le tag `pentx-autonomy-s5`.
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

### S4b-2 — Goal selectors — `done`

Fusionné dans `feat/pentx-autonomy` via PR
[#49](https://github.com/BrigadeXFantome/shadow-hunter/pull/49) (`7331d64`).

- `scripts/lib/goal_selectors.py` et `scripts/tests/test_goal_selectors.py` :
  représentation structurée, versionnée et fail-closed des buts (réduire
  l'incertitude, valider l'impact, prouver une identité, prouver l'exposition
  d'un service, cartographier un service, découvrir les voisins).
- Sélection déterministe par priorité puis `selector_id`, matrice explicite des
  conflits, rejets motivés, override opérateur audité et sérialisation stable.
- Tests : validation, sélection, priorité, buts conflictuels et complémentaires,
  override, déterminisme et sérialisation.

### S4b-3 — Recherche de chemins — `done`

Fusionné dans `feat/pentx-autonomy` via PR
[#50](https://github.com/BrigadeXFantome/shadow-hunter/pull/50) (`3300986`).

- `scripts/lib/path_search.py` et `scripts/tests/test_path_search.py` :
  Dijkstra et A* avec heuristique admissible validée, k-shortest borné par
  déviations de Yen, coûts lazy et versionnés via `DynamicCostEngine`.
- Entrées fail-closed : cible existante/active et compatible avec le
  `GoalSelector`, provider de coûts déterministe, limites bornées
  (`max_expansions`, `max_hops`, `min_confidence`, `max_total_cost`), k dans
  `1..10`.
- Pruning explicite par tier/cible, confiance, capacité, outil, coût manquant,
  hops et coût total ; dépassement d'expansions retourné en
  `limit_exceeded`/`degraded` sans chemin incomplet.
- Déterminisme pour un même graphe/policy/scope/budget : arêtes triées par ID,
  tie-break stable, chemins/alternatives ordonnés, versions et empreinte de
  scope sérialisées.
- Tests : chemin optimal simple, égalités déterministes, A* = Dijkstra,
  heuristiques invalides rejetées, alternatives k-shortest/arêtes parallèles,
  pruning, limites, entrées/erreurs fail-closed, absence de mutation et graphe
  synthétique de 600 nœuds.

### S4b-4 — Alternatives et rationale — `in-progress`

- `scripts/lib/decision_rationale.py` : `DecisionRationale` et
  `RejectedAlternative` versionnés, vocabulaire fermé des raisons, sérialisation
  JSON déterministe, cohérence alternative/plan et rejet fail-closed des
  entrées invalides.
- Chaque décision expose action, cible, coût, valeur, tier, seuil de confiance,
  réservation, objectif, chemin retenu, alternatives rejetées, versions et
  `degraded`.
- Intégration `Planner` : `Plan.decision_rationale` et
  `Plan.to_dict()["decision_rationale"]` ; `graph`/`goal` optionnels avec
  `search_path(k>1)`, chemin et alternatives de chemin ajoutés au rationale et
  au résumé, sans modifier le choix greedy baseline ni le gate, le scope, le
  budget ou les preuves.
- Journalisation complète : `ActionExecutor.execute(spec, plan=...)` propage le
  rationale validé dans les événements de décision et de règlement
  hash-chainés ; `MissionTrace` le sérialise via `Plan.to_dict()` ; vérification
  et replay compatibles, sans secrets.
- Tests : `scripts/tests/test_decision_rationale.py` (rationale présent,
  roundtrip déterministe, alternatives cohérentes, chemins, fallback, journal,
  trace et absence de mutation).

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
