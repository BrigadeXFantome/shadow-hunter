# Plan d'implémentation — Pentx Autonomy

Dernière mise à jour : 2026-12-30.

## 1. Objectif

Transformer Pentx en agent offensif autonome, sûr et auditable :

- **Mandat + Risk Budget + Delta** comme doctrine d'exécution ;
- **Co-Pilot par défaut**, Auto-Pilot opt-in ;
- scope fail-closed, Tier 3 à deux signaux, preuves rejouables ;
- AssetGraph dynamique et planner orienté moindre résistance ;
- impact business transparent, sans précision inventée ;
- performances Termux/ARM bornées.

Le plan corrige d'abord les fondations de sûreté, puis construit l'autonomie.

## 2. Décisions verrouillées

| Décision | ADR |
|---|---|
| Mandat signé HMAC-SHA256, ledger versionné, approbations à usage unique, anti-drift | [ADR-0001](../adr/0001-mandate-and-authorization.md) |
| Scope à quatre modes, DNS pinning, CNAME/CDN vhost, IDN/IPv6, attestation ephemeral à deux signaux | [ADR-0002](../adr/0002-scope-resolver-dns-pinning.md) |
| Budget de risque dynamique, baseline bornée, DetectionScore, réservations, circuit breaker | [ADR-0003](../adr/0003-risk-budget-and-adaptive-noise.md) |
| Tiers 0–3, compensation, fenêtres signées, batch destructif, suspension de branche | [ADR-0004](../adr/0004-destruction-tiers-and-branch-suspension.md) |
| AssetGraph custom, event sourcing JSONL + snapshot SQLite, invalidation | [ADR-0005](../adr/0005-asset-graph-and-event-sourcing.md) |
| Coût dynamique, goal selectors, alternatives, fallback greedy loggé | [ADR-0006](../adr/0006-dynamic-cost-and-planner.md) |
| Confiance noisy-OR, fraîcheur, conflits, `min_confidence` | [ADR-0007](../adr/0007-confidence-model.md) |
| Impact business hybride, labels, fourchettes, `Not-Quantified` | [ADR-0008](../adr/0008-business-impact-and-cost-models.md) |
| Co-Pilot par défaut, Auto-Pilot opt-in, dashboard, résumé exécutif | [ADR-0009](../adr/0009-autonomy-modes-and-operator-ux.md) |
| `Confirmed` seulement avec artefact rejouable, statuts explicites, redaction | [ADR-0010](../adr/0010-evidence-integrity-and-reporting.md) |
| WAL hash-chain, snapshots, replay, `Integrity-Error` fail-closed | [ADR-0011](../adr/0011-storage-persistence-and-recovery.md) |
| CI p95 < 750 ms, Termux < 1 000 ms, fallback `degraded` | [ADR-0012](../adr/0012-performance-and-benchmark-policy.md) |
| Contrats runtime partagés et immuables (identité, leases, déclarations, références de connaissance) | [ADR-0013](../adr/0013-runtime-contracts.md) |
| Runner de compensation borné et fail-closed, allowlist, opt-in in-process explicite et câblage contrôleur | [ADR-0014](../adr/0014-compensation-runner-isolation.md) |
| Rétention, compaction, snapshot SQLite v2 et contrat de configuration | [ADR-0015](../adr/0015-storage-retention-compaction-and-config.md) |

## 3. Architecture cible

```text
CLI / dashboard
      |
      v
Mission controller (branches, goal selectors, suspension)
      |
      +--> Mandate verifier --> Scope resolver --> Risk budget --> Gate
      |                                                   |
      |                                                   v
      |                                            Action executor
      |                                                   |
      +<----------- Action journal (WAL) <----------------+
      |
      +--> AssetGraph (in-memory) <-- Graph events <-- Discovery/enrichment/correlation
      |          |
      |          v
      |     Dynamic cost engine --> Planner
      |
      +--> Evidence store --> Report generator (HTML/MD/JSON/exec summary)
```

Principes de dépendance :

- Le gate ne dépend pas du planner ; le planner ne contourne jamais le gate.
- Le journal est écrit avant l'exécution et après le résultat.
- Le graphe ne contient jamais de secrets.
- Le rapport lit des preuves content-addressed, pas des suppositions.
- Le mode `degraded` ne contourne aucun contrôle de sûreté.

## 4. Séquencement des sprints

| Sprint | Objectif | Effort | Statut | Porte |
|---|---|---:|---|---|
| S0 | Fondations : WAL, scope baseline, ledger, API, preuves, hygiène, CI, cache | 6–8 j-h | Terminé — PR #19 (`4149c25`), promotion PR #20 (`a1df4e7`) | Oui — `main` + tag `pentx-autonomy-s0` |
| S1 | Mandat signé, resolver complet, ledger v2, migration | 5–7 j-h | Terminé — PR #21–#25, intégration PR #26 (`b8c76ba`) | Non (inclus dans la promotion S3) |
| S2 | Risk budget, bruit adaptatif, planner v1 orienté coût, alternatives | 6–8 j-h | Terminé — PR #27–#31, clôture PR #32 (`e958c27`) | Non (inclus dans la promotion S3) |
| S3 | Tiers, fenêtres signées, compensation, suspension de branche | 6–8 j-h | Terminé — clôture PR #39 (`399d35e`), durcissement PR #41 (`83dae0e`), sync PR #42 (`88cacd0`), promotion PR #40 (`d08bfbd`), 818 tests verts | Oui — `main` + tag `pentx-autonomy-s3` |
| S4a | AssetGraph, event sourcing, corrélation, invalidation | 8–10 j-h | Terminé — S4a-1 à S4a-5 fusionnés via PR #44–#47 (S4a-5 `1816fba`) | Non |
| S4b | Coût dynamique, goal selectors, k-shortest, fallback greedy | 7–9 j-h | Terminé — S4b-1 à S4b-5 fusionnés via PR #48–#52 (S4b-5 `7f0b983`) | Non |
| S5 | Impact business, dashboard, rapport exécutif, honnêteté docs | 7–9 j-h | Terminé — S5-1 à S5-5 fusionnés dans `feat/s5-business-ux` via PR #54 (`15c7347`), #55 (`f2bb154`), #56 (`c351543`), #57 (`ba21b61`) et #58 (`eacdaf8`) ; promu dans `main` via PR #62 (`66a2416`) | Oui — tag `pentx-autonomy-s5` publié |
| C1–C3 | Contrats runtime, `CommandService`/leases/audit, `ModuleRegistry` et bindings | — | Terminé — C1 PR #59 (`206ee69`), C2 PR #60 (`ca83cc1`), C3 PR #61 (`63fd5af`) fusionnés dans `feat/s5-business-ux` et inclus dans S5 | Oui — inclus dans S5 ; pas de `pentx command` dans le tag S5 |
| C4 | `pentx command` | — | Fusionné dans `main` via PR #63 (`44c34cb`) — CLI sur service de commandes clos et leases durables, correctifs d'aide et de construction paresseuse inclus | Oui — hors tag S5 |
| D4 | Stabilité benchmark et performance snapshot | — | Fusionné dans `main` via PR #64 (`1819bca`) — 20 samples / 2 warm-ups par défaut, assertions JSON CI, chemins rapides snapshot sans affaiblissement des validations/secrets | Oui |
| D6 | Garde-fou de dérive documentaire | — | Fusionné dans `main` via PR #65 (`c8c7869`) — `test_docs_consistency.py` (7 tests), checklist PR et alignement documentaire | Oui |
| D1 | Isolation processus et compensations | — | Terminé (ADR-0014) — D1a fusionné via PR #66 (`517f34b`), D1b via PR #67 (`9f55d68`), clôture PR #68 (`006f83b`) (runner subprocess par défaut, simulation `noop`, traces, tests) | Oui |
| D2a | Cadrage rétention/compaction et contrat de configuration | — | Fusionné dans `main` via PR #69 (`7746dad`) — ADR-0015 et résumé FR, aucun code runtime | Oui (cadrage ; D2b-1 PR #70 et D2b-2 PR #71 fusionnés) |
| D2b-1 | Configuration centralisée, snapshot SQLite v2/migration, compaction graphe | — | Fusionné dans `main` via PR #70 (`3e5eba3`, squash de `d14a901` + `954eb4c`) — 1263 tests OK à la fusion, couverture 87,8 %, CI 7/7 verte | Oui |
| D2b-2 | Rotation ops, preuves et CLI `pentx storage` | — | Fusionné dans `main` via PR #71 (`4136d0a`, squash de `0e72d13` + `1b400a3`) — 1280 tests OK, couverture globale 87,6 % (sûreté 93,4 %), CI 7/7 verte (quality/mypy, CodeQL, analyze, Python 3.11–3.14), benchmark planner OK, benchmark graphe à reconfirmer sur appareil au repos (échec p95 load+plan sous throttling, reproduit sur `3e5eba3`) ; D2 terminé, D2c différé | Oui |
| D3a | Audit/contrat docs-only du harnais wrappers legacy | — | Fusionné dans `main` via PR #73 (`ad35433`) — 7 modules exclus (4 853 lignes), décisions D3, modes de validation, planchers dédiés et critères d'acceptation ; aucun changement runtime/test/CI/couverture | Non (docs-only) |
| D3b | Harnais hermétique wrappers + baseline de couverture | — | Fusionné dans `main` via PR #74 (`239320e`) — 23 tests hermétiques, baseline 1303 tests OK (six wrappers legacy 84,1 %, `pentx_common.py` 80,3 %, total 82,7 %), `pyproject.toml` inchangé ; les quatre défauts préexistants sont corrigés par PR #77, #79, #80 et #81 ; D3b clôturé | Oui |
| D3c | Job/rapport de couverture dédié puis réintégration progressive | — | Job/rapport dédié fusionné dans `main` via PR #75 (`ba699e2`) — `coverage-legacy` Python 3.11–3.14, planchers `>= 70 %`/`>= 60 %`/`>= 75 %`, 10 tests ; 1313 tests OK, six wrappers 84,0 %, `pentx_common.py` 80,3 %, cœur 87,6 %, sûreté 93,4 %, `pyproject.toml` inchangé ; réintégration progressive en changements séparés : `owscan_wrapper.py` fusionné via PR #83 (`0a31a83`), `tool_manager.py` fusionné via PR #84 (`61b8834`, 126/131 = 96,2 %, cœur 87,8 %, sûreté 93,4 %, 1363 tests OK), `pentx_common.py` fusionné via PR #85 (`32f3015`, 807/998 = 80,9 %, cœur 87,6 %, sûreté 93,4 %, 1363 tests OK), `phase_scan.py` fusionné via PR #86 (`03f2fd7`, 336/379 = 88,7 %, cœur 87,6 %, 36 426 statements, 4 527 manqués, sûreté 93,4 %, 11 388 statements, 746 manqués, 1363 tests OK), `phase_recon.py` fusionné via PR #87 (`7485490`, 306/366 = 83,6 %, cœur 87,5 %, 36 792 statements, 4 585 manqués, sûreté 93,4 %, 11 388 statements, 746 manqués, 1363 tests OK), `phase_exploit.py` fusionné via PR #88 (`f3bdc93`, 218/275 = 79,3 %), `phase_vuln.py` fusionné via PR #89 `5f1df3d` (330/432 = 76,4 %, cœur 87,3 %, 37 499 statements, 4 746 manqués, sûreté 93,4 %, 11 388 statements, 746 manqués, 1363 tests OK), `omit` vide | Oui pour le job/rapport et la réintégration progressive ; D3c clôturé |
| D3d | Lab loopback opt-in, smoke, soak 4 h et runbook cible réelle | — | Fusionné dans `main` via PR #76 (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion) — `scripts/d3d_validation.py`, 17 tests dont soak 4 h simulé, workflow soak manuel/nightly, runbook [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md) ; seuils inchangés ; D3d clôturé | Oui |
| D3b/D3d follow-ups | HTTP brut, `--skip-nuclei`, isolation réseau opt-in, gate, `portid` XML, CSRF/BeautifulSoup | — | Fusionnés dans `main` via PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`) et PR #81 (`b865414`) ; `--offline` et `--loopback-only` sont opt-in et mutuellement exclusifs | Oui |
| Quasi-réel loopback | Validation quasi-réelle opt-in | — | Fusionné dans `main` via PR #78 (`4ef177e`) — `scripts/quasi_real_validation.py` désactivé par défaut (`--opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`, `--report`), garde loopback interne, rapport JSON rédigé ; `--loopback-only` reste le mode réseau distinct de `pentx.py` (PR #77) | Oui |
| Lots 1–3 | Hygiène single executor, packaging/preuves, schéma v3/mode/audit | — | Fusionnés dans `main` via PR #89 (`5f1df3d`), PR #90 (`1ccf40d`), PR #91 (`3775e23`, ADR-0016), et PR #92 (`c349a54`, ADR-0017) | Oui |
| Option A | Hygiène documentaire et packaging minimal | — | Fusionnée dans `main` via PR #93 (`8bc510e`) — dépendances runtime déclarées et contrôlées, doublon `LICENSE.md` retiré, documents resynchronisés ; `main` à `8bc510e` (2026-12-30) | Oui |
| D5 | Cadre architectural, matrice décision/perf et ADR post-D4 | — | Docs-only en revue sur `docs/lot-d5-architecture-adrs` (non fusionné) — ADR-0018 Accepté, ADR-0019 à ADR-0024 Proposés, résumés FR et alignement documentaire ; aucun code runtime, D2c différé | Non (docs-only, en revue) |

Total estimé : **45–59 j-h**, soit 9–12 semaines pour un développeur unique, ou
6–8 semaines en parallèle avec un reviewer sécurité. Les lots C1–C4, D4, D6,
D1, D2a/D2b, D3a–D3d, correctifs D3b/quasi-réel, lots 1–3, Option A, D5 et les
propositions post-D4 ne sont pas inclus dans cette estimation historique.

## 5. Dépendances

- S0-4 (scope) avant S0-2 (ledger) et S0-8 (cache de gate).
- S0-2 avant S0-3 (API d'approbation).
- S0-1 (WAL) avant S1 (mandat/ledger v2) et S3 (fenêtres).
- S1 avant S2 (le budget consomme le mandat).
- S0–S3 avant S4a (le graphe réutilise le socle, le mandat, le scope et les
  statuts d'action).
- S2 avant S4b (le planner consomme le budget et le coût dynamique).
- S4a avant S4b (le planner consomme le graphe).
- S4b avant S5 (le dashboard et le rapport exécutif consomment le planner).
- S3 avant S5 (le rapport doit exposer les statuts de destruction).
- C1–C3 étaient des prérequis runtime de S5 ; C4 n'est pas un prérequis de S5
  et a été livré séparément puis fusionné dans `main` via PR #63 (`44c34cb`).
- D2a (ADR-0015) précède D2b-1 (config, snapshot v2/migration, compaction
  graphe) puis D2b-2 (rotation ops, preuves, CLI `pentx storage`) ; D2b-2
  s'appuie sur le module de configuration unique de D2b-1.
- D3 est validé et scindé en D3a (audit/contrat docs-only, fusionné PR #73),
  D3b (harnais hermétique et baseline, fusionné PR #74), D3c (job/rapport de
  couverture dédié fusionné PR #75 `ba699e2`, puis réintégration progressive
  en changements séparés : `owscan_wrapper.py` fusionné PR #83 `0a31a83`,
  `tool_manager.py` fusionné PR #84 `61b8834`, `pentx_common.py` fusionné PR #85
  `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`) et D3d (lab loopback,
  smoke, soak 4 h, runbook cible réelle, fusionné PR #76 `3414ded` ; 17 tests
  D3d, 1330 tests OK à la fusion). Les correctifs D3b sont fusionnés via PR #77
  (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`) et PR #81 (`b865414`), et
  la validation quasi-réelle loopback via PR #78 (`4ef177e`,
  `scripts/quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`,
  garde loopback interne, rapport JSON rédigé) ; `--loopback-only` reste le
  mode réseau distinct de `pentx.py` (PR #77). D3b et D3d sont clôturés ; D3c
  est clôturé avec les sept modules legacy réintégrés et la modification finale
  `phase_vuln.py` fusionné via PR #89 `5f1df3d` ; Option A est fusionnée via
  PR #93 `8bc510e` ;
  `main` est à `8bc510e` ;
  voir [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md),
  [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md),
  [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md) et
  [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md). Les
  seuils cœur `>= 85 %` et sûreté `>= 90 %` ne doivent jamais être abaissés.
- D5 est un lot docs-only en revue sur `docs/lot-d5-architecture-adrs` :
  [ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md)
  est Accepté, ADR-0019 à ADR-0024 sont Proposés. E2a est prioritaire, E2b
  conditionnel après E2a, E3a conditionnel sous runtime conteneur et revue
  sécurité, E3b conditionnel après E3a/E2b, E1 fait l'objet d'une étude/ADR avec
  implémentation dans un lot séparé après D5, et E4 est différé après E1. Ces
  dépendances restent des propositions sans engagement de planning tant que
  l'ADR cible n'est pas accepté et le lot validé.
- S0-7 (CI) peut démarrer en parallèle de S0-1.

## 6. Stratégie de branches et merge

- `main` est l’unique branche d’intégration active ; son historique contient les
  jalons S0, S3, S5, C4, D1–D6, D3, les lots 1–3 et Option A (état courant :
  `8bc510e`, 2026-12-30). D5 est en revue sur une branche docs-only dédiée,
  non fusionnée.
- Une branche courte par changement depuis `main` : `feat/{description}`,
  `fix/{description}` ou `chore/{description}` ; ouvrir une PR vers `main`,
  attendre la CI verte et la revue avant fusion.
- Les anciennes branches de programme/sprint (`feat/pentx-autonomy`,
  `feat/s5-business-ux`, `feat/s*`) sont conservées uniquement comme historique ;
  ne plus les utiliser comme cible de PR.
- CI déclenchée sur les PR vers `main`, sur les push vers `main`, et sur les
  branches de travail déclarées.

## 7. Definition of Done globale

Une tâche est terminée lorsque :

1. Le code respecte l'ADR et le design document liés.
2. Les tests de conformité de l'ADR existent et passent.
3. Les tests existants contraires ont été réécrits avec référence ADR.
4. Aucun secret, aucune donnée sensible dans le code, les logs, le graphe ou le
   rapport.
5. Les erreurs sont explicites et fail-closed.
6. La performance est mesurée si le chemin critique change.
7. La documentation et `status.md` sont à jour.
8. La PR a un résumé, un risque, un rollback, et une revue sécurité si le module
   est critique.
9. La CI est verte sur Python 3.11–3.14.

## 8. Invariants de sûreté

- Pas d'action active hors scope.
- Pas de Tier 3 sans deux signaux ou fenêtre signée.
- Pas de `Confirmed` sans artefact rejouable.
- Pas de mutation d'approbation sans authentification.
- Pas de secret dans le graphe, le journal, les logs ou le rapport.
- Pas de continuation silencieuse après `Integrity-Error`.
- Pas d'élargissement de scope sans événement opérateur visible.
- Pas de contournement du budget par le mode `degraded`.

## 9. Risques majeurs

| Risque | Impact | Mitigation |
|---|---|---|
| Tests existants encodent l'ancienne doctrine | Régression ou faux sentiment de sûreté | Branche `test/refactor-doctrine`, nouveaux tests d'abord, puis adaptation des anciens |
| Scope enforcement casse des missions | Blocage d'usage légitime | Erreurs explicites, note de migration, pas de bypass warn-only |
| Auth API casse les clients | Missions suspendues | `pentx auth init`, token `~/.pentx/token` 0600, mise à jour CLI/dashboard |
| Suppression de `shell=True` casse des wrappers | Outils inutilisables | Tests de chaque wrapper, arguments en liste |
| Attestation ephemeral spoofée | Tier 3 sur production | Deux signaux, binding au nonce, audit |
| Coût dynamique trop lent | Mission bloquée | Cache borné, fallback greedy loggé |
| Dérive documentaire | Décisions incohérentes | ADR + PR template + `status.md` |
| Perte de clé de mandat | Mission impossible | Runbook, sauvegarde opérateur, pas de régénération silencieuse |

## 10. Hors périmètre de ce programme

- Refactor global des chemins `scripts/lib` vers `lib/` ou `config/` racine.
- Réécriture marketing complète du README (faite progressivement, S5).
- Support multi-tenant ou service central.
- Persistance de secrets ou de credentials.
- Actions non autorisées, furtivité offensive, ou contournement légal.

## 11. État et prochaines étapes

Phase 0 et Sprints S0 à S5 terminés ; `main` (`8bc510e`, 2026-12-30) porte
les jalons S0, S3 et S5 sous les tags `pentx-autonomy-s0`,
`pentx-autonomy-s3` et `pentx-autonomy-s5` (S1 et S2 inclus dans la promotion
S3). Les Sprints 4a et 4b ne sont pas des portes `main`. Sprint 5 (tâches) et
lots C1–C3 sont `done` (PR #54–#61, promotion PR #62 `66a2416`) ; le tag S5 ne
comporte pas `pentx command`. C4 (PR #63), D4 (PR #64), D6 (PR #65), D1
(PR #66–#68), D2a/D2b (PR #69–#71), D3a–D3d (PR #73–#76 et #77–#89), les lots
1–3 (PR #90–#92) et Option A (PR #93 `8bc510e`) sont fusionnés dans `main`. D1
(ADR-0014), D2 (ADR-0015), D3, les lots 1–3 et Option A sont terminés ; D2c
est différé ; D5 est un lot docs-only en revue (ADR-0018 Accepté, ADR-0019 à
ADR-0024 Proposés), sans code E1–E4. E1–E4 restent des propositions sans
engagement d'implémentation. L’état courant détaillé et unique est dans
[`status.md`](status.md).

1. D1 est clôturé (D1a PR #66 `517f34b`, D1b PR #67 `9f55d68`, clôture PR #68
   `006f83b`) et D2 est terminé : D2a PR #69 (`7746dad`), D2b-1 PR #70
   (`3e5eba3`), D2b-2 PR #71 (`4136d0a`) ; D2c est différé.
2. D3a–D3d sont fusionnés : D3a (PR #73), D3b (PR #74), D3c job/rapport dédié
   (PR #75 `ba699e2`) et D3d (PR #76 `3414ded`) ; les défauts D3b sont
   corrigés par PR #77, #79, #80 et #81, et le quasi-réel loopback est
   disponible via PR #78. D3b et D3d sont clôturés ; D3c est clôturé avec la
   réintégration progressive des sept modules legacy (`owscan_wrapper.py`
   fusionné via PR #83 `0a31a83`, `tool_manager.py` fusionné via PR #84
   `61b8834`, `pentx_common.py` fusionné via PR #85 `32f3015`,
   `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné
   via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`,
   dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`) selon
   [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md) ;
   aucun changement de seuil de couverture.
3. Faire valider le lot D5 docs-only (ADR-0018 Accepté, ADR-0019 à ADR-0024
   Proposés) puis étudier/valider E1–E4 séparément avant tout engagement ;
   mettre à jour les ADR si une décision change. D4 est fusionné (PR #64) et
   Option A via PR #93 (`8bc510e`) ; suivre la marge du benchmark graphe CI
   après D4.

## 12. Roadmap post-D4 — D5 en revue et propositions E1–E4 (sans engagement)

D4 (PR #64 `1819bca`), D6 (PR #65 `c8c7869`), D1 (PR #66–#68, ADR-0014), D2
(PR #69–#71, ADR-0015 ; D2c différé), D3 (PR #73–#89) et les lots 1–3
(PR #90–#92) sont fusionnés ; Option A est fusionnée via PR #93 (`8bc510e`),
qui porte `main` à `8bc510e`. D5 est un **lot docs-only en revue** sur
`docs/lot-d5-architecture-adrs` (non fusionné) : ADR-0018 est Accepté et
ADR-0019 à ADR-0024 sont Proposés. Aucun code E1–E4 n'est implémenté, aucune
dépendance n'est ajoutée et aucun code AGPL n'est importé. Les propositions
E1–E4 restent sans engagement d'implémentation, de calendrier ou de priorité et
ne modifient ni S5 ni le runtime actuel mono-agent/mono-branche.

| ID | Proposition | Dépendances / notes |
|---|---|---|
| D5 | Cadre architectural, matrice décision/perf et ADR post-D4 | Docs-only en revue (non fusionné) : [ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md) Accepté, [ADR-0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md) à [ADR-0024](../adr/0024-bounded-hierarchical-orchestration.md) Proposés ; D2c différé, budgets ADR-0012 inchangés. |
| E2a | Scope évolutif versionné et `scope.propose` | GO prioritaire, ADR-0019, R-22 ; preuve/justification obligatoires, auto-inclusion limitée au mandat initial signé, approbation opérateur asynchrone pour tout élargissement, denylists/zones interdites fail-closed, versions immuables/CAS, hors chemin chaud (gate p95 < 20 ms). |
| E2b | Proxy trafic obligatoire et preuves réseau rejouables | GO conditionnel après E2a, ADR-0020, R-23 ; routage obligatoire sans repli, échec fermé sur contournement/indisponibilité/preuve invalide, preuves rejouables sans secret, budget dédié proxy p95 < 50 ms CI / < 150 ms Termux. |
| E3a | Contrat d'exécution sandboxée shell/Kali | GO conditionnel (runtime conteneur + revue sécurité requis), ADR-0021, R-24/R-28 ; conteneur éphémère isolé, ressources bornées, corrélation `BranchLease`/`ActorRef`/`request_id`, aucun secret/chemin hôte, aucun repli hôte si indisponible. |
| E3b | Outils/skills/MCP dynamiques en deux temps | GO conditionnel après E3a/E2b, ADR-0022, R-25 ; `tool.propose` en sandbox uniquement, puis analyse statique/validation/approbation explicite liée aux hashes avant promotion déclarative dans `ModuleRegistry` via handlers revus. |
| E1 | Planificateur événementiel persistant | GO étude/ADR, implémentation dans un lot séparé après D5, ADR-0023, R-26 ; état/événements durables versionnés, replay déterministe, intention avant dispatch, corruption fail-closed, p95 planner < 100 ms et budgets graphe inchangés. |
| E4 | Orchestration hiérarchique bornée | Implémentation différée après E1, ADR-0024, R-26/R-18 ; plafonds de profondeur/fan-out/nœuds/concurrence/leases/timeouts/budgets, chaque action gatée et auditée, aucun swarm. |

### D5 — décisions documentaires et adaptations inspirées d'artex-phantom

1. **Cadre et matrice (ADR-0018, Accepté).** Verdicts E2a/E2b/E3a/E3b/E1/E4,
   risques R-22 à R-28, garde-fous perf et règle de non-implémentation sans lot
   dédié et ADR accepté.
2. **Scope évolutif versionné (ADR-0019, Proposé).** `scope.propose` avec preuve
   et justification ; auto-inclusion strictement limitée au mandat initial signé ;
   approbation opérateur asynchrone pour tout élargissement ; denylist/zone
   interdite rejetée fail-closed ; versions immuables, CAS et audit.
3. **Proxy trafic obligatoire (ADR-0020, Proposé).** Point de contrôle central
   pour le scope actif et le rate limiting, preuves durables/ordonnées/rejouables
   hors ligne sans secret, aucun contournement ni repli direct ; hôte sans
   isolation réseau ou preuve invalide = refus ; budget proxy dédié p95 < 50 ms
   CI / < 150 ms Termux, budgets ADR-0012 inchangés ; pas d'interception TLS.
4. **Exécution shell / outils Kali sandboxée (ADR-0021, Proposé).** Conteneur
   éphémère par défaut, racine lecture seule, ressources/workspace bornés,
   aucun secret/chemin hôte ni socket runtime, corrélation
   `BranchLease`/`ActorRef`/`request_id`, aucun repli hôte si indisponible.
5. **Outils / skills / MCP dynamiques en deux temps (ADR-0022, Proposé).**
   `tool.propose` uniquement en sandbox, puis gel/hash, analyse statique et
   validation/approbation explicite liée aux hashes avant promotion déclarative
   dans `ModuleRegistry` via handlers revus ; aucun chargement dynamique/plugin,
   MCP non fiable sans lancement automatique.
6. **Planificateur événementiel persistant (ADR-0023, Proposé).** État et
   événements durables versionnés, liaison mandat/scope/politique/budget/graphe,
   replay déterministe sans réseau/outil/mutation, intention avant dispatch,
   réconciliation anti-doublon, écrivain unique et corruption fail-closed.
7. **Orchestration hiérarchique bornée (ADR-0024, Proposé, différé après E1).**
   Bornes explicites de profondeur, fan-out, nœuds, workers, leases et timeouts,
   subdivision budgétaire atomique, chaque action repasse le gate complet et
   aucun swarm.
