# Sprint 4a — AssetGraph et event sourcing

**Branche :** `feat/s4a-asset-graph-core` depuis `feat/pentx-autonomy`
**Statut :** `todo`, non démarré ; aucune tâche `in-progress`. Dépend de S0–S3.
Pas de porte `main` : livraison dans le programme comme prérequis de S4b/S5.
Prochaine étape : cadrage puis ouverture de cette branche ; seule la porte S5
promeut vers `main` (`pentx-autonomy-s5`).
**Effort :** 8–10 j-h
**Objectif :** construire le graphe dynamique, rejouable et performant qui sert
de base au planner et au rapport.

## Tâches

### S4a-1 — Modèle de graphe

- `scripts/lib/asset_graph.py` : nœuds Host, Service, Endpoint, Identity, Data,
  Finding, Technique, Evidence, BusinessAsset.
- Arêtes structurelles, comportementales, contextuelles.
- Champs : id, type, version, confiance, provenance, labels, timestamps.
- Tests : CRUD, invariants, absence de secrets.

### S4a-2 — Event sourcing

- `scripts/lib/graph_events.py` : events JSONL hash-chain, append + fsync.
- `scripts/lib/graph_loader.py` : snapshot SQLite + replay, checksum,
  `Integrity-Error`.
- Tests : replay complet, snapshot + delta, corruption, queue tronquée.

### S4a-3 — Découverte/enrichissement/corrélation

- Ingestion des résultats recon/scan/vuln dans le graphe.
- Corrélation : service → endpoint → identité → donnée → finding.
- Itérations Delta : chaque action doit réduire l'incertitude ou ajouter une
  preuve.
- Tests : scénario synthétique de bout en bout.

### S4a-4 — Confiance et invalidation

- Noisy-OR, fraîcheur, pénalité de conflit, `min_confidence`.
- Invalidation des coûts/décisions dépendants sur changement de politique,
  scope ou preuve.
- Tests : ADR-0007, invalidation, stale facts.

### S4a-5 — Performance et confidentialité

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
