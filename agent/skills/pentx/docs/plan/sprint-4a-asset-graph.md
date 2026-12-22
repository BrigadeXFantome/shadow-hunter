# Sprint 4a — AssetGraph et event sourcing

**Branches :** `feat/s4a-asset-graph-core` (S4a-1 à S4a-3) et
`feat/s4a-4-confidence-invalidation` (S4a-4) depuis `feat/pentx-autonomy`
**Statut :** `in-progress` — S4a-1 à S4a-3 `done` et fusionnés dans
`feat/pentx-autonomy` (PR #44 et #45) ; S4a-4 `review` sur
`feat/s4a-4-confidence-invalidation` (implémentation et tests prêts, revue/merge
à faire) ; S4a-5 `todo`. Aucune tâche `in-progress`. Dépend de S0–S3.
Pas de porte `main` : livraison dans le programme comme prérequis de S4b/S5.
Prochaine étape : revue/merge de S4a-4 puis S4a-5 ; seule la porte S5 promeut
vers `main` (`pentx-autonomy-s5`).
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

### S4a-4 — Confiance et invalidation — `review`

Implémenté sur `feat/s4a-4-confidence-invalidation` ; revue/merge à faire.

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

### S4a-5 — Performance et confidentialité — `todo`

- `scripts/benchmark_graph.py` : 10k/50k, cold/warm, p95.
- Aucun secret dans les events, snapshots, exports.
- Tests : seuils ADR-0012, absence de patterns de secrets.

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
