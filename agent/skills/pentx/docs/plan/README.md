# Plan Pentx Autonomy — entrée opérateur

Ce dossier est le point d'entrée pour l'opérateur humain. Les décisions
normatives sont dans les ADR (anglais) ; les résumés et l'état d'avancement sont
ici, en français.

## État actuel

| Élément | État |
|---|---|
| Phase 0 — bootstrap documentaire | Mergée dans `feat/pentx-autonomy` via la PR [#7](https://github.com/BrigadeXFantome/shadow-hunter/pull/7) |
| Branche programme | `feat/pentx-autonomy` ; Phase 0, S0, S1, S2 et S3 intégrés |
| Sprint 0 — fondations de sûreté | Terminé (S0-1 à S0-8 et S0-T) ; PR de gate [#19](https://github.com/BrigadeXFantome/shadow-hunter/pull/19) mergée dans le programme, puis jalon fusionné dans `main` via PR [#20](https://github.com/BrigadeXFantome/shadow-hunter/pull/20) avec le tag `pentx-autonomy-s0` |
| Sprint 1 — mandat et scope | Terminé ; S1-1 à S1-5 fusionnés dans `feat/s1-scope-mandate`, puis dans `feat/pentx-autonomy` |
| Sprint 2 — budget et bruit adaptatif | Terminé et clôturé le 2026-12-19 ; S2-1 à S2-5 fusionnés, dont S2-5 via PR [#31](https://github.com/BrigadeXFantome/shadow-hunter/pull/31) (`105a67c`) |
| Sprint 3 — destruction et suspension | Terminé et clôturé le 2026-12-21 ; S3-1 à S3-5 fusionnés (S3-5 via PR [#38](https://github.com/BrigadeXFantome/shadow-hunter/pull/38), `de08f9b`) et clôture via PR [#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) dans `feat/pentx-autonomy` ; revue sécurité, démo contrôlée et 816 tests verts |
| `main` | Jalons S0 et S3 fusionnés (tags `pentx-autonomy-s0` et `pentx-autonomy-s3`) ; prochaine porte S5 |
| Runtime actuel | ScopeResolver complet (modes par root, IDNA 2008, IPv4/IPv6/CIDR, CNAME/CDN vhost, exclusions, pinning DNS et anti-rebinding), attestation ephemeral Tier 3 à deux signaux, mandat signé HMAC-SHA256 vérifié à chaque décision, CLI `pentx mandate` avec questionnaire, amendements signés et fenêtres signées, ledger d'approbations v2, API loopback authentifiée, preuves content-addressed, refus hard-deny, budget de risque atomique, calibration bornée, DetectionScore, circuit breaker par branche, planner v1 orienté coût avec alternatives et fallback dégradé, profils de destruction autoritaires, batchs destructifs bornés, compensation vérifiée, suspension étendue typée et statuts d'action canoniques dans le rapport |

**Important :** la documentation décrit la cible. S0 à S3 sont implémentés et
fusionnés dans `feat/pentx-autonomy` ; `main` porte les jalons S0 et S3. Les
sprints S4a, S4b et S5 (AssetGraph, coût dynamique, business/UX) restent à
livrer ; la prochaine porte de fusion vers `main` est S5.

## Prochaines décisions à prendre

1. Démarrer S4a sur une branche dédiée : modèle de graphe, event sourcing,
   corrélation, confiance/invalidation et benchmark 10k/50k.
2. Enchaîner S4b (DynamicCostEngine, goal selectors, chemins, alternatives,
   fallback) puis S5 (impact business, dashboard, résumé exécutif).
3. Préparer la revue sécurité et la démo de la porte S5 avec le tag
   `pentx-autonomy-s5`.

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
| S2 | Budget de risque, bruit adaptatif, planner v1 orienté coût | Non |
| S3 | Tiers de destruction, fenêtres, suspension | Oui, tag `pentx-autonomy-s3` |
| S4a/S4b | AssetGraph, coût dynamique, alternatives | Non |
| S5 | Impact business, dashboard, rapport exécutif | Oui, tag `pentx-autonomy-s5` |

## Avertissement de sécurité

Pentx ne doit être utilisé que sur des cibles explicitement autorisées. La
doctrine cible est fail-closed. S0, S1 et S2 sont implémentés sur
`feat/pentx-autonomy`, mais `main` n'intègre encore que S0. Les contrôles de
destruction, graphe, coût dynamique et reporting business complets (S3-S5) ne
doivent pas être considérés comme acquis avant leurs sprints respectifs.
