# Plan Pentx Autonomy — entrée opérateur

Ce dossier est le point d'entrée pour l'opérateur humain. Les décisions
normatives sont dans les ADR (anglais) ; les résumés et l'état d'avancement sont
ici, en français.

## État actuel

| Élément | État |
|---|---|
| Phase 0 — bootstrap documentaire | Mergée dans `feat/pentx-autonomy` via la PR [#7](https://github.com/BrigadeXFantome/shadow-hunter/pull/7) |
| Branche programme | `feat/pentx-autonomy` ; Phase 0 et S0 intégrés ; S1 développé sur `feat/s1-scope-mandate` |
| Sprint 0 — fondations de sûreté | Terminé (S0-1 à S0-8 et S0-T) ; PR de gate [#19](https://github.com/BrigadeXFantome/shadow-hunter/pull/19) mergée dans le programme, puis jalon fusionné dans `main` via PR [#20](https://github.com/BrigadeXFantome/shadow-hunter/pull/20) avec le tag `pentx-autonomy-s0` |
| Sprint 1 — mandat et scope | S1-1 à S1-4 fusionnés dans `feat/s1-scope-mandate` (dont PR [#24](https://github.com/BrigadeXFantome/shadow-hunter/pull/24) pour l'attestation ephemeral) ; S1-5 implémenté sur `feat/s1-gate-cli-integration`, 473 tests verts, en attente de revue/PR |
| `main` | Jalon S0 fusionné (tag `pentx-autonomy-s0`) ; S1 non fusionné |
| Runtime actuel | ScopeResolver complet (modes par root `active`/`passive`/`contextual`/`out`, IDNA 2008, IPv4/IPv6/CIDR, CNAME/CDN vhost, exclusions, pinning DNS et anti-rebinding), attestation ephemeral Tier 3 à deux signaux (racine `ephemeral: true` du mandat + label machine/TXT DNS/header HTTP lié au nonce et au TTL, label `Auto-Approved-Ephemeral`), mandat signé HMAC-SHA256 vérifié à chaque décision du gate et propagé à la mission/CLI, absence explicite `--gate-absent`/`GateAbsent`, CLI `pentx mandate` complète avec questionnaire interactif, amendements dynamiques re-signés (proposition, décision opérateur ou auto-approbation bornée, historique signé), ledger d'approbations v2 versionné/hash-chaîné avec migration v1 explicite, API loopback authentifiée, preuves content-addressed, refus hard-deny avant autorisation humaine et overrides legacy inopérants |

**Important :** la documentation décrit la cible. S0 et les invariants de
sûreté S1 sont implémentés sur les branches de sprint, mais `main` reste au
jalon S0 et les sprints S2 à S5 (budget de risque, destruction, graphe, coût,
business/UX) restent à livrer.

## Prochaines décisions à prendre

1. Relire et fusionner S1-5 dans `feat/s1-scope-mandate` après CI verte.
2. Effectuer la revue de sécurité de fin de Sprint 1 puis fusionner S1 dans
   `feat/pentx-autonomy`.
3. Démarrer S2 (budget de risque et bruit adaptatif).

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
doctrine cible est fail-closed. Les invariants S0/S1 sont implémentés sur les
branches de sprint mais `main` n'intègre encore que S0 ; les contrôles de budget
de risque, destruction et evidence-backed reporting complets (S2-S5) ne doivent
pas être considérés comme acquis avant leurs sprints respectifs.
