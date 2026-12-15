# Plan Pentx Autonomy — entrée opérateur

Ce dossier est le point d'entrée pour l'opérateur humain. Les décisions
normatives sont dans les ADR (anglais) ; les résumés et l'état d'avancement sont
ici, en français.

## État actuel

| Élément | État |
|---|---|
| Phase 0 — bootstrap documentaire | En revue dans la PR [#7](https://github.com/BrigadeXFantome/shadow-hunter/pull/7) |
| Branche programme | `feat/pentx-autonomy` poussée, aucun code runtime modifié |
| Sprint 0 — fondations de sûreté | Prêt à démarrer après merge de la Phase 0 |
| `main` | Baseline stable, non modifiée |
| Runtime actuel | Ancienne doctrine : scope consultatif, approbations non bloquantes, API loopback non authentifiée |

**Important :** la documentation décrit la cible. Le code actuel n'est pas encore
conforme. Les sprints S0 à S5 corrigent cet écart.

## Prochaines décisions à prendre

1. Valider la PR de documentation et la fusionner dans `feat/pentx-autonomy`.
2. Lancer `feat/s0-fondations` et exécuter S0-7 (CI) puis S0-1 (WAL), S0-4
   (scope), S0-2 (ledger), S0-3 (API), S0-5 (preuves), S0-6 (hygiène), S0-8
   (cache de gate).
3. Valider le jalon S0 avant de fusionner `feat/pentx-autonomy` dans `main`.
4. Confirmer les noms de branches de test `test/refactor-doctrine` et
   `feat/s0-...` lors du démarrage du sprint.

## Derniers ADR

| ADR | Sujet | Résumé FR |
|---|---|---|
| [0001](../adr/0001-mandate-and-authorization.md) | Mandat et enveloppe d'autorisation | [Résumé](adr-0001-summary.md) |
| [0002](../adr/0002-scope-resolver-dns-pinning.md) | Scope, attestation ephemeral, DNS pinning | [Résumé](adr-0002-summary.md) |
| [0003](../adr/0003-risk-budget-and-adaptive-noise.md) | Budget de risque et bruit adaptatif | [Résumé](adr-0003-summary.md) |
| [0004](../adr/0004-destruction-tiers-and-branch-suspension.md) | Tiers de destruction et suspension de branche | [Résumé](adr-0004-summary.md) |
| [0005](../adr/0005-asset-graph-and-event-sourcing.md) | AssetGraph dynamique et event sourcing | [Résumé](adr-0005-summary.md) |
| [0006](../adr/0006-dynamic-cost-and-planner.md) | Coût dynamique et planner | [Résumé](adr-0006-summary.md) |
| [0007](../adr/0007-confidence-model.md) | Modèle de confiance | [Résumé](adr-0007-summary.md) |
| [0008](../adr/0008-business-impact-and-cost-models.md) | Impact business et modèles de coût | [Résumé](adr-0008-summary.md) |
| [0009](../adr/0009-autonomy-modes-and-operator-ux.md) | Modes d'autonomie et UX opérateur | [Résumé](adr-0009-summary.md) |
| [0010](../adr/0010-evidence-integrity-and-reporting.md) | Intégrité des preuves et reporting | [Résumé](adr-0010-summary.md) |
| [0011](../adr/0011-storage-persistence-and-recovery.md) | Stockage, persistance et recovery | [Résumé](adr-0011-summary.md) |
| [0012](../adr/0012-performance-and-benchmark-policy.md) | Performance et benchmarks | [Résumé](adr-0012-summary.md) |

## Documents de pilotage

| Document | Usage |
|---|---|
| [`implementation-plan.md`](implementation-plan.md) | Plan consolidé, architecture cible, séquencement |
| [`sprint-0-fondations.md`](sprint-0-fondations.md) | Backlog détaillé du socle de sûreté |
| [`sprint-1-scope-mandate.md`](sprint-1-scope-mandate.md) | Mandat, scope, ledger v2 |
| [`sprint-2-risk-budget.md`](sprint-2-risk-budget.md) | Budget de risque, bruit adaptatif, planner |
| [`sprint-3-destruction.md`](sprint-3-destruction.md) | Tiers, fenêtres, compensation, suspension |
| [`sprint-4a-asset-graph.md`](sprint-4a-asset-graph.md) | AssetGraph, corrélation, invalidation |
| [`sprint-4b-dynamic-cost-planner.md`](sprint-4b-dynamic-cost-planner.md) | Coût dynamique, goal selectors, alternatives |
| [`sprint-5-business-ux.md`](sprint-5-business-ux.md) | Impact business, dashboard, rapport exécutif |
| [`backlog.md`](backlog.md) | IDs, statuts, dépendances |
| [`acceptance-criteria.md`](acceptance-criteria.md) | Definition of Done et invariants |
| [`risks.md`](risks.md) | Registre des risques |
| [`status.md`](status.md) | État courant, décisions, blocages |

## Règles de lecture

- Un ADR accepté est normatif. Un désaccord se règle par un nouvel ADR, pas par
  une modification silencieuse du code.
- Le plan d'implémentation ne remplace pas les ADR : il les référence.
- Les documents `design/` décrivent les contrats et les invariants ; le code doit
  s'y conformer.
- Les tests de conformité listés dans chaque ADR sont obligatoires avant de
  considérer la décision comme implémentée.

## Jalons

| Jalon | Contenu | Merge vers `main` |
|---|---|---|
| Phase 0 | Documentation, ADR, plan, règles de dev | Après revue de la PR docs |
| S0 | WAL, scope, ledger, API, preuves, hygiène, CI | Oui, tag `pentx-autonomy-s0` |
| S1 | Mandat signé, scope resolver complet, ledger v2 | Non |
| S2 | Budget de risque, bruit adaptatif, planner dynamique | Non |
| S3 | Tiers de destruction, fenêtres, suspension | Oui, tag `pentx-autonomy-s3` |
| S4a/S4b | AssetGraph, coût dynamique, alternatives | Non |
| S5 | Impact business, dashboard, rapport exécutif | Oui, tag `pentx-autonomy-s5` |

## Avertissement de sécurité

Pentx ne doit être utilisé que sur des cibles explicitement autorisées. La
doctrine cible est fail-closed. Tant que S0 n'est pas terminé, le runtime actuel
ne doit pas être considéré comme conforme aux invariants de sûreté décrits ici.
