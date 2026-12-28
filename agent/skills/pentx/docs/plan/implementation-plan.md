# Plan d'implémentation — Pentx Autonomy

Dernière mise à jour : 2026-12-28.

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
| D3c | Job/rapport de couverture dédié puis réintégration progressive | — | Job/rapport dédié fusionné dans `main` via PR #75 (`ba699e2`) — `coverage-legacy` Python 3.11–3.14, planchers `>= 70 %`/`>= 60 %`/`>= 75 %`, 10 tests ; 1313 tests OK, six wrappers 84,0 %, `pentx_common.py` 80,3 %, cœur 87,6 %, sûreté 93,4 %, `pyproject.toml` inchangé ; réintégration progressive en changements séparés : `owscan_wrapper.py` fusionné via PR #83 (`0a31a83`), `tool_manager.py` fusionné via PR #84 (`61b8834`, 126/131 = 96,2 %, cœur 87,8 %, sûreté 93,4 %, 1363 tests OK), `pentx_common.py` fusionné via PR #85 (`32f3015`, 807/998 = 80,9 %, cœur 87,6 %, sûreté 93,4 %, 1363 tests OK), `phase_scan.py` fusionné via PR #86 (`03f2fd7`, 336/379 = 88,7 %, cœur 87,6 %, 36 426 statements, 4 527 manqués, sûreté 93,4 %, 11 388 statements, 746 manqués, 1363 tests OK), `phase_recon.py` fusionné via PR #87 (`7485490`, 306/366 = 83,6 %, cœur 87,5 %, 36 792 statements, 4 585 manqués, sûreté 93,4 %, 11 388 statements, 746 manqués, 1363 tests OK), `phase_exploit.py` fusionné via PR #88 (`f3bdc93`, 218/275 = 79,3 %), `phase_vuln.py` en revue (330/432 = 76,4 %, cœur 87,3 %, 37 499 statements, 4 746 manqués, sûreté 93,4 %, 11 388 statements, 746 manqués, 1363 tests OK), `omit` vide | Oui pour le job/rapport et la réintégration progressive ; dernier module en revue |
| D3d | Lab loopback opt-in, smoke, soak 4 h et runbook cible réelle | — | Fusionné dans `main` via PR #76 (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion) — `scripts/d3d_validation.py`, 17 tests dont soak 4 h simulé, workflow soak manuel/nightly, runbook [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md) ; seuils inchangés ; D3d clôturé | Oui |
| D3b/D3d follow-ups | HTTP brut, `--skip-nuclei`, isolation réseau opt-in, gate, `portid` XML, CSRF/BeautifulSoup | — | Fusionnés dans `main` via PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`) et PR #81 (`b865414`) ; `--offline` et `--loopback-only` sont opt-in et mutuellement exclusifs | Oui |
| Quasi-réel loopback | Validation quasi-réelle opt-in | — | Fusionné dans `main` via PR #78 (`4ef177e`) — `scripts/quasi_real_validation.py` désactivé par défaut (`--opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`, `--report`), garde loopback interne, rapport JSON rédigé ; `--loopback-only` reste le mode réseau distinct de `pentx.py` (PR #77) | Oui |

Total estimé : **45–59 j-h**, soit 9–12 semaines pour un développeur unique, ou
6–8 semaines en parallèle avec un reviewer sécurité. Les lots C1–C4, D4, D6,
D1, D2a/D2b, D3a–D3d, correctifs D3b/quasi-réel et les propositions post-D4 ne sont pas inclus
dans cette estimation historique.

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
  `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` en revue) et D3d (lab loopback,
  smoke, soak 4 h, runbook cible réelle, fusionné PR #76 `3414ded` ; 17 tests
  D3d, 1330 tests OK à la fusion). Les correctifs D3b sont fusionnés via PR #77
  (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`) et PR #81 (`b865414`), et
  la validation quasi-réelle loopback via PR #78 (`4ef177e`,
  `scripts/quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`,
  garde loopback interne, rapport JSON rédigé) ; `--loopback-only` reste le
  mode réseau distinct de `pentx.py` (PR #77). D3b et D3d sont clôturés ; D3c
  est clôturé avec les sept modules legacy réintégrés et la modification finale
  `phase_vuln.py` en revue ;
  `main` est à `f3bdc93` ;
  voir [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md),
  [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md),
  [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md) et
  [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md). Les
  seuils cœur `>= 85 %` et sûreté `>= 90 %` ne doivent jamais être abaissés.
- E1 et E4 sont à étudier après D1 (isolation processus/compensations) et D2b
  (rétention/compaction SQLite) ; E2 et E3 nécessitent le cadre D5. Ces
  dépendances sont des propositions à valider, pas un engagement de planning.
- S0-7 (CI) peut démarrer en parallèle de S0-1.

## 6. Stratégie de branches et merge

- Branche programme : `feat/pentx-autonomy`.
- Une branche par sprint : `feat/s0-fondations`, `feat/s1-scope-mandate`,
  `feat/s2-risk-budget`, `feat/s3-destruction`,
  `feat/s4a-asset-graph-core`, `feat/s4b-dynamic-cost-planner`,
  `feat/s5-business-ux`.
- Branches de tâche : `feat/s{N}-{module}-{description}`.
- Hotfix : `fix/pentx-{description}` depuis la branche programme.
- PR de tâche → branche du sprint → branche programme. La PR de sprint peut être
  unique si le diff reste relisible ; sinon, découper par module.
- PR programme → `main` uniquement aux portes S0, S3, S5. État au 2026-12-28 :
  S0 (PR #20, tag `pentx-autonomy-s0`) et S3 (PR #40, tag
  `pentx-autonomy-s3`) sont promus ; S1 (PR #26) et S2 (PR #27–#32) sont inclus
  dans S3. S4a (PR #44–#47) et S4b (PR #48–#52) sont terminés et fusionnés dans
  `feat/pentx-autonomy`, sans porte `main`. Les tâches du Sprint 5 et les lots
  C1–C3 sont fusionnés dans `feat/s5-business-ux` via PR #54 (`15c7347`), #55
  (`f2bb154`), #56 (`c351543`), #57 (`ba21b61`), #58 (`eacdaf8`), #59
  (`206ee69`), #60 (`ca83cc1`) et #61 (`63fd5af`) ; S5 incluant C1–C3 est promu
  dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`).
- C4 (`pentx command`) est fusionné dans `main` via PR #63 (`44c34cb`) ; la
  régression d'aide dans `pentx.py` et l'instanciation prématurée de
  `MissionController` dans `command_cli.py:454` sont corrigées. D4 est fusionné
  via PR #64 (`1819bca`), D6 via PR #65 (`c8c7869`), D1a via PR #66
  (`517f34b`), D1b via PR #67 (`9f55d68`), clôture D1 via PR #68
  (`006f83b`), D2a via PR #69 (`7746dad`), D2b-1 via PR #70 (`3e5eba3`) et
  D2b-2 via PR #71 (`4136d0a`) ; D1 et D2 sont terminés (D2c différé).
- CI déclenchée sur les PR vers `main`, `developshadow`, `feat/pentx-autonomy`
  et `feat/s*`, et sur les push vers `main` et `feat/pentx-autonomy`.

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

Phase 0 et Sprints S0 à S5 terminés ; `feat/pentx-autonomy` (`841527b`)
contient le socle programme, et `main` (`4136d0a`) porte les jalons S0, S3 et
S5 sous les tags `pentx-autonomy-s0`, `pentx-autonomy-s3` et
`pentx-autonomy-s5` (S1 et S2 inclus dans la promotion S3). Les Sprints 4a et
4b ne sont pas des portes `main`. Sprint 5 (tâches) et lots C1–C3 : `done`,
fusionnés via PR #54–#61 et promus dans `main` via PR #62 (`66a2416`, tag
`pentx-autonomy-s5`) ; le tag S5 ne comporte pas `pentx command`. C4 (`pentx
command`) est fusionné dans `main` via PR #63 (`44c34cb`), D4 via PR #64
(`1819bca`), D6 via PR #65 (`c8c7869`), D1a via PR #66 (`517f34b`), D1b via
PR #67 (`9f55d68`), clôture D1 via PR #68 (`006f83b`), D2a via PR #69
(`7746dad`), D2b-1 via PR #70 (`3e5eba3`) et D2b-2 via PR #71 (`4136d0a`) ;
D1 (isolation processus/compensations, ADR-0014) et D2 (rétention/compaction,
ADR-0015) sont terminés et fusionnés (D2c différé). D3 est validé et scindé en
D3a–D3d : D3a (audit/contrat docs-only) est fusionné via PR #73 (`ad35433`),
D3b (harnais hermétique et baseline) est fusionné via PR #74 (`239320e`), D3c
(job/rapport de couverture dédié) est fusionné via PR #75 (`ba699e2`) avec
réintégration progressive terminée (`owscan_wrapper.py` fusionné
via PR #83 `0a31a83`, `tool_manager.py` fusionné via PR #84 `61b8834`,
`pentx_common.py` fusionné via PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` en revue), et D3d (lab
loopback/smoke/soak/runbook cible réelle) est fusionné via PR #76
(`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion). Les défauts D3b sont
corrigés par PR #77 (`4a93593`, HTTP brut, `--skip-nuclei`, réseau opt-in
`--offline`/`--loopback-only`), PR #79 (`3a41b15`, gate), PR #80 (`78c80e8`,
`portid` XML) et PR #81 (`b865414`, CSRF/BeautifulSoup) ; PR #78 (`4ef177e`)
ajoute la validation quasi-réelle loopback opt-in (`quasi_real_validation.py
--opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`, garde loopback interne, rapport JSON
rédigé). D3b et D3d sont clôturés ; D3c est clôturé avec les sept modules
legacy réintégrés et la modification finale `phase_vuln.py` en revue ;
`main` est à `f3bdc93`.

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
   dernier module `phase_vuln.py` en revue) selon
   [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md) ;
   aucun changement de seuil de couverture.
3. Faire valider les propositions D5 et E1–E4 ci-dessous avant tout
   engagement ; mettre à jour les ADR si une décision change. D4 est fusionné
   (PR #64) ; suivre la marge du benchmark graphe CI après D4.

## 12. Roadmap post-D4 — propositions à valider (sans engagement)

D4 (stabilité benchmark et performance snapshot) est fusionné via PR #64
(`1819bca`), D6 (garde-fou documentaire) via PR #65 (`c8c7869`), D1 (runner
et câblage compensation, ADR-0014) est terminé (D1a PR #66 `517f34b`, D1b
PR #67 `9f55d68`, clôture PR #68 `006f83b`), D2a (cadrage rétention/
compaction, ADR-0015) est fusionné via PR #69 (`7746dad`), D2b-1 via PR #70
(`3e5eba3`) et D2b-2 via PR #71 (`4136d0a`) ; D2 est terminé (D2c différé) et
ces lots sont suivis hors propositions. D3 est validé et scindé en D3a–D3d
(D3a fusionné PR #73, D3b fusionné PR #74, D3c job/rapport dédié fusionné
PR #75 `ba699e2` avec réintégration progressive terminée : `owscan_wrapper.py`
fusionné PR #83 `0a31a83`, `tool_manager.py` fusionné PR #84 `61b8834`,
`pentx_common.py` fusionné PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` en revue,
D3d fusionné PR #76 `3414ded` ; D3c clôturé ;
défauts D3b corrigés par PR #77, #79, #80 et
#81 ; validation quasi-réelle loopback PR #78 ; D3b et D3d clôturés ; voir
[`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md),
[`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md),
[`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md) et
[`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md)) et
suivi hors propositions. D4 est fusionné (PR #64) et ne fait plus partie des
propositions ; seules D5 et E1–E4 restent à valider.
Les éléments ci-dessous sont des **propositions à valider**, sans engagement
d'implémentation, de calendrier ou de priorité. Ils ne modifient ni le périmètre
de S5, ni le runtime actuel mono-agent/mono-branche.

| ID | Proposition | Dépendances / notes |
|---|---|---|
| D5 | Cadre architectural et ADR des adaptations post-D4 | Inclut le scope évolutif versionné, le proxy trafic, la sandbox, les outils dynamiques et le planner/orchestration ci-dessous ; aucun code AGPL importé. |
| E1 | Planificateur événementiel persistant | À étudier après D1 et D2b-2. |
| E2 | Scope évolutif versionné + proxy trafic obligatoire | À valider dans D5. |
| E3 | Exécution shell/Kali sandboxée + outils/skills/MCP dynamiques en deux temps | À valider dans D5 ; traçabilité `BranchLease`, `ActorRef`, `request_id` ; promotion via `ModuleRegistry`. |
| E4 | Orchestration hiérarchique bornée | À étudier après D1 et D2b-2. |

### D5 — Adaptations inspirées d'artex-phantom (propositions, sans import AGPL)

1. **Scope évolutif versionné.** L'agent ne modifie jamais librement le scope :
   il soumet uniquement `scope.propose` avec preuve et justification.
   L'auto-inclusion est strictement limitée à ce qui est couvert par le mandat
   initial ; tout élargissement exige une approbation opérateur asynchrone ; toute
   denylist ou zone interdite est rejetée fail-closed.
2. **Proxy trafic obligatoire.** Point de contrôle réseau central assurant le
   filtrage du scope actif et le rate limiting, et produisant des preuves
   rejouables pour `ObservationService` ; aucun contournement silencieux.
3. **Exécution shell / outils Kali sandboxée.** Contrat dédié en conteneur
   éphémère isolé, tracé par `BranchLease`, `ActorRef` et `request_id`.
4. **Création dynamique d'outils / skills / MCP en deux temps.** Prototypage
   libre en sandbox via `tool.propose`, puis validation/analyse statique et
   approbation avant promotion dans `ModuleRegistry` ; aucun chargement direct.
5. **Planificateur événementiel persistant et orchestration hiérarchique
   bornée.** État de planification durable et reprise, orchestration planner/
   workers bornée et traçable ; à étudier après D1 (isolation
   processus/compensations) et D2b-2 (rotation ops, preuves et CLI `pentx storage`,
   terminé).
