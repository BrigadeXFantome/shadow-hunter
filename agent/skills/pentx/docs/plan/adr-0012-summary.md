# Résumé ADR-0012 — Performance et benchmarks

**ADR complet :** [0012-performance-and-benchmark-policy.md](../adr/0012-performance-and-benchmark-policy.md)

## Décision

- Graph load + plan 10k/50k : CI p95 < 750 ms ; Termux/ARM p95 < 1 000 ms.
- Décision planner : p95 < 100 ms ; gate sans réseau : p95 < 20 ms.
- Benchmark synthétique reproductible (`benchmark_graph.py`), cold/warm.
- CI échoue sur régression au-delà du seuil.
- Fallback `degraded` (cache/greedy) loggé et visible.
- Le mode dégradé ne contourne jamais mandat, scope, budget, preuves ou
  approbations.
- Caches bornés et invalidés par politique/scope/version de graphe.

## Pourquoi

Termux/ARM est la plateforme principale. Sans cible testée, le graphe et le
planner peuvent rendre l'agent inutilisable ou pousser à des raccourcis
dangereux.

## Impact opérateur

- Le dashboard indique le mode de performance.
- Une lenteur dégrade les fonctionnalités, pas la sûreté.
- Les notes de version incluent les mesures.

## Points de vigilance

- Éviter l'overfitting aux benchmarks synthétiques.
- Mesurer aussi sur Termux, pas seulement en CI.
- Aucune optimisation ne doit désactiver un contrôle de sûreté.
