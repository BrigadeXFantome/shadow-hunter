# Sprint 4a — AssetGraph et event sourcing

**Branches :** `feat/s4a-asset-graph-core` (S4a-1 à S4a-3),
`feat/s4a-4-confidence-invalidation` (S4a-4, fusionnée) et
`feat/s4a-5-graph-benchmark` (S4a-5) depuis `feat/pentx-autonomy`
**Statut :** `done` — S4a-1 à S4a-3 `done` et fusionnés dans
`feat/pentx-autonomy` (PR #44 et #45) ; S4a-4 `done` et fusionné via PR #46
(`fb3f1e0`) ; S4a-5 `done` et fusionné via PR #47 (`1816fba`, branche
`feat/s4a-5-graph-benchmark` à `3d099cf`). Aucune tâche `in-progress`. Dépend de
S0–S3. Pas de porte `main` : livraison dans le programme comme prérequis de
S4b/S5 ; S5 a été promu vers `main` via PR #62 (`66a2416`, tag
`pentx-autonomy-s5`).
**Effort :** 8–10 j-h
**Objectif :** construire le graphe dynamique, rejouable et performant qui sert
de base au planner et au rapport.

## Tâches

### S4a-1 — Modèle de graphe — `done`

Fusionné dans `feat/pentx-autonomy` via PR #44.

- `scripts/lib/asset_graph.py` : nœuds Host, Service, Endpoint, Identity, Data,
  Finding, Technique, Evidence, BusinessAsset.
- Arêtes structurelles, comportementales, contextuelles.
- Champs : id, type, version, confiance, provenance, labels, timestamps.
- Tests : CRUD, invariants, absence de secrets.

### S4a-2 — Event sourcing — `done`

Fusionné dans `feat/pentx-autonomy` via PR #44.

- `scripts/lib/graph_events.py` : events JSONL hash-chain, append + fsync.
- `scripts/lib/graph_loader.py` : snapshot SQLite + replay, checksum,
  `Integrity-Error`.
- Tests : replay complet, snapshot + delta, corruption, queue tronquée.

### S4a-3 — Découverte/enrichissement/corrélation — `done`

Fusionné dans `feat/pentx-autonomy` via PR #45.

- Ingestion des résultats recon/scan/vuln dans le graphe.
- Corrélation : service → endpoint → identité → donnée → finding.
- Itérations Delta : chaque action doit réduire l'incertitude ou ajouter une
  preuve.
- Tests : scénario synthétique de bout en bout.

### S4a-4 — Confiance et invalidation — `done`

Implémenté sur `feat/s4a-4-confidence-invalidation` et fusionné dans
`feat/pentx-autonomy` via PR #46 (`fb3f1e0`).

- Noisy-OR, fraîcheur, pénalité de conflit, `min_confidence`.
- Invalidation des coûts/décisions dépendants sur changement de politique,
  scope ou preuve.
- Tests : ADR-0007, invalidation, stale facts.
- `scripts/lib/confidence.py` : noisy-OR versionné, confiance de source,
  déduplication source/artefact, plafond par famille, décroissance de fraîcheur,
  pénalité de conflit, signaux invalides fail-closed et `min_confidence`.
- `scripts/lib/graph_ingest.py` : persistance/idempotence des signaux de
  confiance, rafraîchissement, réconciliation de politique, invalidation
  d'évidence/dépendants et journalisation rejouable.
- `scripts/lib/planner.py` : filtrage par `graph_confidence` et seuils
  `min_confidence`, désambiguïsation motivée pour les actions bloquées.
- `scripts/lib/mission.py` : propagation politique/confiance, invalidation sur
  changement de politique/scope/mandat/preuve et métadonnées de
  désambiguïsation.
- Tests dédiés : `scripts/tests/test_confidence.py`,
  `test_graph_ingest.py`, `test_planner.py` et `test_mission.py`.

### S4a-5 — Performance et confidentialité — `done`

Fusionné dans `feat/pentx-autonomy` via PR
[#47](https://github.com/BrigadeXFantome/shadow-hunter/pull/47) (`1816fba`,
branche `feat/s4a-5-graph-benchmark` à `3d099cf`).

- `scripts/benchmark_graph.py` : générateur synthétique reproductible 10k/50k,
  mesures cold/warm load+plan, décision planner, gate sans réseau, p95, mémoire,
  sortie JSON/Markdown et échec si `PerformanceBudget` est dépassé.
- `scripts/lib/graph_performance.py` : budgets ADR-0012 CI/Termux et variables
  d'environnement `PENTX_GRAPH_LOAD_PLAN_BUDGET_MS`,
  `PENTX_PLANNER_DECISION_BUDGET_MS`, `PENTX_GATE_DECISION_BUDGET_MS`,
  `PENTX_GRAPH_MAX_MEMORY_MB`.
- Cache de coûts planner borné (LRU/TTL, clés politique/graphe/scope, stats,
  invalidation) et mode `degraded` explicite dans la mission, le rapport et les
  notices ; les contrôles de sûreté restent inchangés.
- Exports `export_snapshot`/`export_json`/`write_export` et export final
  `mission/graph/graph-export.json` atomique (`0600`) avec scan secrets.
- Aucun secret dans les events, snapshots et exports.
- Tests : seuils ADR-0012, cache borné/invalidation, fallback dégradé, export
  sans secrets, absence de patterns de secrets ; `test_graph_benchmark.py`,
  `test_graph_performance.py` et tests mission associés.

## Critères d'acceptation

- Replay déterministe et snapshot valide.
- Corruption → arrêt de mutation et mode lecture seule/simulation.
- Corrélation multi-niveaux fonctionnelle sur un scénario de test.
- Confiance explicable et contradictoire.
- 10k/50k dans les seuils CI/Termux ou fallback `degraded` loggé.
- Aucun secret dans le graphe.

## Démo

Charger un graphe synthétique, exécuter une mission de découverte, montrer la
corrélation, l'invalidation après changement de politique, et le replay.
