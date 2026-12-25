# Plan Pentx Autonomy — entrée opérateur

Ce dossier est le point d'entrée pour l'opérateur humain. Les décisions
normatives sont dans les ADR (anglais) ; les résumés et l'état d'avancement sont
ici, en français.

## État actuel

| Élément | État |
|---|---|
| Phase 0 — bootstrap documentaire | Terminée et fusionnée dans `feat/pentx-autonomy` via la PR [#7](https://github.com/BrigadeXFantome/shadow-hunter/pull/7) |
| Branche programme | `feat/pentx-autonomy` (`841527b`) ; Phase 0, S0–S3, Sprints 4a et 4b intégrés |
| Branche S5 | `feat/s5-business-ux` (`222f57f`) ; S5-1 à S5-5 et C1–C3 intégrés |
| Sprint 0 — fondations de sûreté | Terminé (S0-1 à S0-8 et S0-T) ; porte programme PR [#19](https://github.com/BrigadeXFantome/shadow-hunter/pull/19) (`4149c25`), puis promotion dans `main` via PR [#20](https://github.com/BrigadeXFantome/shadow-hunter/pull/20) (`a1df4e7`) avec le tag `pentx-autonomy-s0` |
| Sprint 1 — mandat et scope | Terminé ; S1-1 à S1-5 via PR #21–#25 dans `feat/s1-scope-mandate`, puis PR [#26](https://github.com/BrigadeXFantome/shadow-hunter/pull/26) (`b8c76ba`) dans `feat/pentx-autonomy` ; inclus dans la promotion S3 vers `main` |
| Sprint 2 — budget et bruit adaptatif | Terminé et clôturé le 2026-12-19 ; S2-1 à S2-5 via PR #27–#31 (S2-5 [`105a67c`](https://github.com/BrigadeXFantome/shadow-hunter/pull/31)) et clôture PR [#32](https://github.com/BrigadeXFantome/shadow-hunter/pull/32) (`e958c27`) ; inclus dans la promotion S3 vers `main` |
| Sprint 3 — destruction et suspension | Terminé et clôturé le 2026-12-21 ; S3-1 à S3-5 via PR #33–#38 (S3-5 PR [#38](https://github.com/BrigadeXFantome/shadow-hunter/pull/38), `de08f9b`), clôture PR [#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) (`399d35e`), durcissement CodeQL PR [#41](https://github.com/BrigadeXFantome/shadow-hunter/pull/41) (`83dae0e`, 818 tests verts), synchronisation PR [#42](https://github.com/BrigadeXFantome/shadow-hunter/pull/42) (`88cacd0`, arbre inchangé), promotion squash PR [#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40) dans `main` (`d08bfbd`) avec le tag `pentx-autonomy-s3` |
| Sprint 4a — AssetGraph | Terminé et clôturé le 2026-12-23 ; S4a-1 à S4a-3 fusionnés dans `feat/pentx-autonomy` via PR [#44](https://github.com/BrigadeXFantome/shadow-hunter/pull/44) et [#45](https://github.com/BrigadeXFantome/shadow-hunter/pull/45) (`545935f`) ; S4a-4 fusionné via PR [#46](https://github.com/BrigadeXFantome/shadow-hunter/pull/46) (`fb3f1e0`) ; S4a-5 fusionné via PR [#47](https://github.com/BrigadeXFantome/shadow-hunter/pull/47) (`1816fba`, branche `feat/s4a-5-graph-benchmark` à `3d099cf`) |
| Sprint 4b — coût dynamique et planner | Terminé et clôturé ; S4b-1 à S4b-5 fusionnés dans `feat/pentx-autonomy` via PR [#48](https://github.com/BrigadeXFantome/shadow-hunter/pull/48) à [#52](https://github.com/BrigadeXFantome/shadow-hunter/pull/52) (S4b-5 `7f0b983`, 1027 tests, couverture 88,8 %) |
| Sprint 5 — business et UX | `done` (tâches) ; porte de promotion S5 incluant C1–C3 restante : revue sécurité, démo contrôlée, promotion/tag ; S5-1 `done` (PR #54, `15c7347`), S5-2 `done` (PR #55, `f2bb154`), S5-3 `done` (PR #56, `c351543`), S5-4 `done` (PR #57, `ba21b61`), S5-5 `done` (PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58), `eacdaf8`), C1 `done` (PR #59, `206ee69`), C2 `done` (PR #60, `ca83cc1`) et C3 `done` (PR #61, `63fd5af`) fusionnés dans `feat/s5-business-ux` |
| C4 — CLI `pentx command` | **Gelé** en l'état sur `feat/c4-command-cli` (WIP non fusionné, hors S5) ; reprise après la porte S5 avec correction de la régression d'aide `pentx.py` et de l'instanciation prématurée `MissionController` (`command_cli.py:454`) |
| `main` | `d08bfbd` ; jalons S0 et S3 fusionnés (tags `pentx-autonomy-s0` et `pentx-autonomy-s3`), S1/S2 inclus dans S3 ; prochaine porte S5 |
| Runtime actuel | ScopeResolver complet (modes par root, IDNA 2008, IPv4/IPv6/CIDR, CNAME/CDN vhost, exclusions, pinning DNS et anti-rebinding), attestation ephemeral Tier 3 à deux signaux, mandat signé HMAC-SHA256 vérifié à chaque décision, CLI `pentx mandate` avec questionnaire, amendements signés et fenêtres signées, ledger d'approbations v2, API loopback authentifiée, preuves content-addressed, refus hard-deny, budget de risque atomique, calibration bornée, DetectionScore, circuit breaker par branche, planner v1 orienté coût avec alternatives et fallback dégradé, profils de destruction autoritaires, batchs destructifs bornés, compensation vérifiée, suspension étendue typée et statuts d'action canoniques dans le rapport ; AssetGraph event-sourced avec snapshots/replay, ingestion/corrélation et cycle de vie mission, confiance noisy-OR versionnée avec fraîcheur/conflits/`min_confidence` et invalidation politique/scope/preuve, benchmark graphe 10k/50k, budgets ADR-0012, caches bornés, mode dégradé explicite et exports sans secrets ; coût dynamique, goal selectors et alternatives (S4a/S4b fusionnés dans le programme, non promus dans `main`) ; S5-1 ajoute les modèles de coût locaux versionnés et l'impact business pondéré optionnellement par le planner (fusionné via PR #54) ; S5-2 ajoute le résumé exécutif A4 imprimable et son miroir Markdown avec contexte mission, labels/statuts/preuves et rédaction/échappement (fusionné via PR #55) ;   S5-3 ajoute le service d'observation en lecture seule, la CLI `pentx observe`
  et la console web locale authentifiée (fusionné via PR #56, `c351543`) ;
  S5-4 ajoute les modes canoniques, le parcours opérateur lié au hash, les
  notifications durables et leur intégration gate/mission/observation/CLI
  (fusionné dans `feat/s5-business-ux` via PR #57, `ba21b61`) ; S5-5
  (honnêteté documentaire et release) est `done` (fusionné dans
  `feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58), `eacdaf8`) ;
  C1–C3 ajoutent les contrats d'exécution partagés, le service de commandes clos
  avec leases durables et audit, le registre de modules immuable et les
  bindings immuables (PR #59 `206ee69`, PR #60 `ca83cc1`, PR #61 `63fd5af`),
  sans CLI `pentx command`, chargement dynamique ni pouvoir supplémentaire ;
  porte S5 restante (revue sécurité, démo contrôlée, promotion/tag) |

**Important :** la documentation décrit la cible. Phase 0 et Sprints S0 à S4b
sont implémentés et fusionnés dans `feat/pentx-autonomy`, et les tâches du
Sprint 5 ainsi que C1–C3 sont fusionnées dans `feat/s5-business-ux` ; seuls S0
et S3 sont promus dans `main` (S1 et S2 sont inclus dans le jalon S3). Les
tâches du Sprint 5 et C1–C3 sont terminées : S5-1 via PR #54 (`15c7347`), S5-2
via PR #55 (`f2bb154`), S5-3 via PR #56 (`c351543`), S5-4 via PR #57
(`ba21b61`), S5-5 via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58)
(`eacdaf8`), C1 via PR #59 (`206ee69`), C2 via PR #60 (`ca83cc1`) et C3 via PR
#61 (`63fd5af`). La seule prochaine porte de fusion vers `main` est S5 incluant
C1–C3, via `feat/s5-business-ux` → `feat/pentx-autonomy` → `main`, avec le tag
`pentx-autonomy-s5` : revue sécurité, démo contrôlée, promotion et tag restent
à faire. La release S5 n'expose pas de CLI `pentx command` ; C4 est gelé sur
`feat/c4-command-cli` et hors S5. D1–D6 et E1–E4 sont des propositions à
valider uniquement, sans engagement d'implémentation.

## Prochaines étapes

1. Préparer la revue sécurité et la démo contrôlée de la porte S5 incluant
   C1–C3, puis promouvoir `feat/s5-business-ux` → `feat/pentx-autonomy` →
   `main` et créer le tag `pentx-autonomy-s5` (seule prochaine promotion).
2. Après la porte S5, reprendre C4 sur `feat/c4-command-cli` en corrigeant
   d'abord la régression d'aide `pentx.py` et l'instanciation prématurée de
   `MissionController` (`command_cli.py:454`).
3. Suivre la marge du benchmark graphe en CI (`status.md`, `release.md`) :
   premier passage S5-5 en Python 3.12 : p95 load+plan froid 896,457 ms contre budget CI 750 ms, vert après relance.

## Propositions post-C4 (à valider — sans engagement)

- **D1–D6** : isolation processus/compensations, rétention/compaction SQLite et
  preuves, harnais wrappers legacy + validation réelle/soak, marge perf
  Termux/Python 3.12, cadre architectural/ADR, garde-fou dérive documentaire.
- **E1–E4** : planificateur événementiel persistant, scope évolutif versionné
  et proxy trafic obligatoire, shell/Kali sandboxé et outils/skills/MCP
  dynamiques en deux étapes, orchestration hiérarchique bornée. E1/E4 à
  étudier après D1/D2 ; E2/E3 à valider dans D5.
- Adaptations D5 inspirées d'`artex-phantom`, sans import de code AGPL :
  `scope.propose` avec preuve et approbation asynchrone pour tout élargissement
  hors mandat initial, rejet fail-closed des denylists/zones interdites, proxy
  réseau central avec preuves rejouables, shell/Kali en conteneur éphémère isolé
  corrélé à `BranchLease`/`ActorRef`/`request_id`, prototypage `tool.propose`
  en sandbox puis validation/approbation avant `ModuleRegistry`, planner
  persistant et orchestration bornée après D1/D2. Détails dans
  `status.md`, `backlog.md` et `implementation-plan.md`.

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
| [0013](../adr/0013-runtime-contracts.md) | Contrats d'exécution partagés | [Résumé](adr-0013-summary.md) |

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
| Phase 0 | Documentation, ADR, plan, règles de dev | Terminée (PR #7) |
| S0 | WAL, scope, ledger, API, preuves, hygiène, CI | Oui, tag `pentx-autonomy-s0` (PR #20) |
| S1 | Mandat signé, scope resolver complet, ledger v2 | Non (PR #26 ; inclus dans S3) |
| S2 | Budget de risque, bruit adaptatif, planner v1 orienté coût | Non (PR #27–#32 ; inclus dans S3) |
| S3 | Tiers de destruction, fenêtres, suspension | Oui, tag `pentx-autonomy-s3` (PR #40) |
| S4a | AssetGraph, event sourcing, corrélation, confiance/invalidation, benchmark | Non (terminé : S4a-1 à S4a-5 fusionnés via PR #44–#47) |
| S4b | Coût dynamique, alternatives | Non (terminé : S4b-1 à S4b-5 fusionnés via PR #48–#52) |
| S5 | Impact business, dashboard, rapport exécutif + C1–C3 | Oui, tag `pentx-autonomy-s5` (prochaine porte ; S5-1 à S5-5 et C1–C3 fusionnés ; revue sécurité, démo et promotion restantes ; C4 gelé hors S5) |

## Avertissement de sécurité

Pentx ne doit être utilisé que sur des cibles explicitement autorisées. La
doctrine est fail-closed. S0 à S4b sont implémentés et fusionnés dans
`feat/pentx-autonomy` ; seuls S0 et S3 sont promus dans `main` sous tags (S1/S2
sont inclus dans le jalon S3). Les tâches du Sprint 5 et C1–C3 sont terminées
et fusionnées dans `feat/s5-business-ux` via PR #54–#61 ; la porte S5 incluant
C1–C3 (revue sécurité, démo contrôlée, promotion `feat/s5-business-ux` →
`feat/pentx-autonomy` → `main` et tag `pentx-autonomy-s5`) reste à ouvrir et le
sprint ne doit pas être considéré comme promu. La S5 n'expose pas de CLI
`pentx command` ; C4 est gelé sur `feat/c4-command-cli` dans l'attente de la
porte S5.
