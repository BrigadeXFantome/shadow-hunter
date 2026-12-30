# Critères d'acceptation

## État d'avancement (2026-12-30)

- Phase 0 et Sprints S0 à S4b : terminés et fusionnés dans
  `feat/pentx-autonomy`. S0 (PR #20, `a1df4e7`, tag `pentx-autonomy-s0`) et S3
  (PR #40, `d08bfbd`, tag `pentx-autonomy-s3`) sont promus dans `main` ; S1
  (PR #26) et S2 (PR #27–#32) sont inclus dans la promotion S3. S4a a été
  clôturé via PR #47 (`1816fba`) ; S4b via PR #48 à #52 (`7f0b983`).
- Sprint 5 (tâches) et lots C1–C3 : `done`, fusionnés dans
  `feat/s5-business-ux` via PR #54 (`15c7347`), #55 (`f2bb154`), #56
  (`c351543`), #57 (`ba21b61`), #58 (`eacdaf8`), #59 (`206ee69`), #60
  (`ca83cc1`) et #61 (`63fd5af`). S5 inclut C1–C3 et le tag S5 ne comporte pas
  `pentx command` ; S5 est promu dans `main` via PR #62 (`66a2416`, tag
  `pentx-autonomy-s5`).
- C4 (`pentx command`) est fusionné dans `main` via PR #63 (`44c34cb`) ; la
  régression d'aide dans `pentx.py` et l'instanciation prématurée de
  `MissionController` dans `command_cli.py:454` sont corrigées.
- D4 (stabilité benchmark et performance snapshot) est fusionné dans `main` via
  PR #64 (`1819bca`) et D6 (garde-fou documentaire) via PR #65 (`c8c7869`).
- D1 (isolation processus et compensations, ADR-0014) est terminé : D1a
  (runner borné, `compensation_runner.py`) est fusionné dans `main` via PR #66
  (`517f34b`), D1b (câblage `CompensationController`, simulation `noop`
  subprocess, traces et tests) via PR #67 (`9f55d68`) et la clôture D1 via
  PR #68 (`006f83b`).
- D2a (rétention, compaction et contrat de configuration, ADR-0015, docs-only)
  est fusionné dans `main` via PR #69 (`7746dad`) ; D2b-1 (config runtime,
  ledger, snapshot v2/migration, compaction graphe) est fusionné via PR #70
  (`3e5eba3`) ; D2b-2 (rotation ops, preuves, CLI `pentx storage`) est fusionné
  dans `main` via PR #71 (`4136d0a`, squash de `0e72d13` + `1b400a3`) ; D2 est
  terminé et D2c est différé.
- D3 est validé et scindé en D3a–D3d : D3a est l'audit/contrat docs-only
  [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md),
  fusionné via PR #73 (`ad35433`) ; D3b (harnais hermétique et baseline
  [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md)) est
  fusionné via PR #74 (`239320e`) ; D3c (job/rapport de couverture dédié,
  [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md)) est fusionné
  via PR #75 (`ba699e2`) avec réintégration progressive en changements séparés
  (`owscan_wrapper.py` fusionné via PR #83 `0a31a83`, `tool_manager.py`
  fusionné via PR #84 `61b8834`, `pentx_common.py` fusionné via PR #85
  `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`) ; D3d (lab
  loopback, smoke, soak 4 h et runbook
  cible réelle,
  [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md)) est
  fusionné via PR #76 (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion).
  Les quatre défauts préexistants D3b sont corrigés par PR #77 (`4a93593`, HTTP
  brut, `--skip-nuclei`, isolation réseau opt-in `--offline`/`--loopback-only`),
  PR #79 (`3a41b15`, gate), PR #80 (`78c80e8`, `portid` XML) et PR #81
  (`b865414`, CSRF/BeautifulSoup) ; PR #78 (`4ef177e`) ajoute la validation
  quasi-réelle loopback opt-in (`scripts/quasi_real_validation.py --opt-in` ou
  `PENTX_QUASI_REAL_OPT_IN=1`, garde loopback interne, rapport JSON rédigé),
  désactivée par défaut. D3b et D3d sont clôturés ; D3c est clôturé avec les
  sept modules legacy réintégrés, dont `phase_vuln.py` fusionné via PR #89
  (`5f1df3d`). Lots 1–3 fusionnés via PR #90 (`1ccf40d`), PR #91 (`3775e23`)
  et PR #92 (`c349a54`) ; Option A fusionnée via PR #93 (`8bc510e`). D4 est
  fusionné (PR #64) et ne fait plus partie des propositions ; D2c est différé.
  D5 est un lot docs-only en revue sur `docs/lot-d5-architecture-adrs` (non
  fusionné) : ADR-0018 est Accepté, ADR-0019 à ADR-0024 sont Proposés, aucun
  code E1–E4 n'est implémenté ni engagé. `main` est à `8bc510e` (mis à jour le
  2026-12-30). Voir [`status.md`](status.md) pour l'état courant unique.

## Definition of Done d'une tâche

- [ ] L'ADR et le design document liés sont respectés.
- [ ] Les tests de conformité de l'ADR existent et passent.
- [ ] Les tests existants contraires sont réécrits avec référence ADR.
- [ ] Aucun secret ni donnée sensible dans le code, les logs, le graphe, le
      journal ou le rapport.
- [ ] Les erreurs sont explicites et fail-closed.
- [ ] La performance est mesurée si le chemin critique change.
- [ ] `status.md` et le backlog sont à jour.
- [ ] La PR contient résumé, risque, rollback et checklist.
- [ ] CI verte sur Python 3.11–3.14.
- [ ] Revue sécurité effectuée pour les modules critiques.

## Invariants de sûreté

| Invariant | Test obligatoire |
|---|---|
| Aucune action active hors scope | Cible hors root refusée ; CNAME/CDN/IPv6/IDN |
| Aucun Tier 3 sans deux signaux ou fenêtre signée | Un signal → refus ; deux signaux → label |
| Aucun `Confirmed` sans artefact rejouable | Finding sans artefact → `Suspected` |
| Aucune mutation d'approbation sans auth | Requête sans token → 401 |
| Aucun secret dans les sorties | Patterns de secrets absents |
| Aucune continuation après `Integrity-Error` | Corruption WAL/ledger → arrêt |
| Aucun élargissement de scope silencieux | Événement opérateur requis |
| Aucun contournement du budget en mode dégradé | Fallback greedy avec contrôles |

## Performance

- Graph load + plan, 10k/50k : CI p95 < 750 ms ; Termux p95 < 1 000 ms.
- Gate sans réseau : p95 < 20 ms.
- Décision planner : p95 < 100 ms.
- Fallback `degraded` loggé et visible ; aucun bypass de sûreté.
- Caches bornés et invalidés par policy/scope/graph version.

## Sécurité et qualité

- `ruff`, typecheck, `bandit`, `pip-audit` verts.
- Couverture globale ≥ 85 % ; modules de sûreté ≥ 90 %.
- Tests hermétiques, sans réseau ni outils hôte.
- Tests de concurrence pour budget/ledger/WAL.
- Tests de corruption et de replay.
- Tests d'injection shell/HTML.
- Tests d'accessibilité du dashboard (texte + couleur).

## Documentation

- ADR accepté pour toute décision de sécurité/architecture/dépendance.
- Design document pour chaque nouveau module.
- Résumé FR pour chaque ADR.
- `status.md` mis à jour à chaque sprint.
- Liens relatifs valides.
- README/SKILL conformes au runtime réel.

## Revue et merge

- `main` (`c349a54`, 2026-12-30) est l’unique branche d’intégration active ;
  les PR partent d’une branche courte `feat/`, `fix/` ou `chore/` et ciblent
  `main`.
- Les anciennes branches de programme/sprint (`feat/pentx-autonomy`, `feat/s*`)
  restent uniquement comme historique et ne sont plus des cibles de PR.
- CI verte, pas de push direct sur `main`, pas de force-push, squash merge.
- Revue sécurité explicite pour `mandate`, `scope_resolver`, `risk_gate`,
  `destruction_policy`, `action_journal`, `approval_api`, `runtime_contracts`,
  `command_service`, `module_registry`, `module_bindings`, `observation_service`,
  `compensation` et `compensation_runner`.
- Tag de jalon : `pentx-autonomy-s0`, `pentx-autonomy-s3`, `pentx-autonomy-s5`
  (créés et publiés).

## Critères de sortie par jalon

### S0

**État : atteint (2026-12-16).** Porte programme PR #19 (`4149c25`), promotion
dans `main` PR #20 (`a1df4e7`), tag `pentx-autonomy-s0`.

- S0-1 à S0-8 et S0-T terminés.
- Anciens tests de doctrine réécrits.
- Aucune nouvelle autonomie activée.
- Baseline performance enregistrée.
- Merge `main` + tag.

### S3

**État : atteint (2026-12-21).** Clôture PR #39 (`399d35e`), durcissement CodeQL
PR #41 (`83dae0e`, 818 tests verts), synchronisation PR #42 (`88cacd0`), promotion
dans `main` PR #40 (`d08bfbd`), tag `pentx-autonomy-s3`.

- Profils de destruction autoritaires et versionnés : toute action inconnue est
  refusée par défaut et le tier d'autorisation ne peut pas être abaissé.
- Fenêtres signées bornées à cible/thème/action/période/nonce, à usage unique,
  avec rejeu, corruption et concurrence refusés.
- Tier 3 impossible sans deux signaux ephemeral ou fenêtre signée valide ;
  succès ephemeral labellisé `Auto-Approved-Ephemeral`.
- Tier 2/3 réversible sans plan de compensation refusé ; échec de compensation
  en `Compensation-Failed`, notifié, journalisé et bloquant pour la branche.
- `DestructiveBatchRequest` explicite, limité en taille, sans mélange de thèmes
  ou cibles hors autorisation ; suspension locale de la branche concernée.
- Les autres branches continuent ; la reprise exige une nouvelle évaluation du
  gate.
- Simulation n'invoque aucun outil destructif.
- Tests de conformité ADR-0004, couverture des nouveaux modules de sûreté ≥ 90 %,
  revue sécurité et CI verte.
- Merge `main` + tag `pentx-autonomy-s3`.

### S4a

**État : atteint côté programme (2026-12-23) ; aucune porte `main`.** S4a-1 à
S4a-5 fusionnés dans `feat/pentx-autonomy` via PR #44 à #47 (S4a-5 `1816fba`).
Critères complets dans
[`sprint-4a-asset-graph.md`](sprint-4a-asset-graph.md).

- Replay déterministe et snapshot valide.
- Corruption → arrêt de mutation et mode lecture seule/simulation.
- Corrélation multi-niveaux fonctionnelle sur un scénario de test.
- Confiance explicable et contradictoire.
- Benchmark 10k/50k dans les seuils CI/Termux ou fallback `degraded` loggé.
- Aucun secret dans le graphe.

### S4b

**État : atteint côté programme (2026-12-23) ; aucune porte `main`.** S4b-1 à
S4b-5 fusionnés dans `feat/pentx-autonomy` via PR #48 à #52 (S4b-5 `7f0b983`).
Critères complets dans
[`sprint-4b-dynamic-cost-planner.md`](sprint-4b-dynamic-cost-planner.md).

- Même graphe/policy/budget → même plan.
- Valeur égale → action la moins risquée.
- Résistance élevée → action plus discrète.
- Confiance insuffisante → action de désambiguïsation, pas d'action à fort
  impact.
- Outil absent → action retirée du set faisable.
- Fallback visible et sûr.

### C1–C3 (inclus dans la porte S5)

**État : `done`.** C1 fusionné via PR #59 (`206ee69`), C2 via PR #60
(`ca83cc1`), C3 via PR #61 (`63fd5af`) dans `feat/s5-business-ux`.

- C1 : contrats `ActorRef`, `ExecutionContext`, `BranchLease`, `AgentSpec`,
  `ModuleManifest`, `KnowledgeRef` (ADR-0013) strictement validés et immuables ;
  `CommandService` à registre fermé, leases durables à epochs, idempotence
  `request_id`, audit `commands.jsonl`/`leases.jsonl` hash-chaîné et fail-closed ;
  pilote `branch.resume` conservant mandat, scope, gate et compensations ;
  projection observation `1.1` en lecture seule.
- C2 : `ModuleRegistry` immuable sur `config/modules.json` strict, rejet des
  doublons, dépendances manquantes/cycliques, commandes dupliquées et secrets ;
  cohérence exacte avec `CommandRegistry` ; projection `modules`/`agents`
  lecture seule (schéma `1.2`) ; aucune autorité ni chargement dynamique.
- C3 : `ModuleBindingRegistry` immuable, plan par défaut `mission-core` →
  `branch.resume`, validation exhaustive/unique/connue/bornée, revalidation par
  `ModuleRegistry`, projection `bindings` lecture seule (schéma `1.3`) ; aucun
  import, chargement dynamique ni autorité supplémentaire.
- Tests et CI : 1186 tests, couverture cœur 88,5 %, modules de sûreté 93,6 %
  (`module_bindings.py` 100 %) ; CI verte Python 3.11–3.14, quality, CodeQL et
  analyze ; aucune commande `pentx command` exposée dans le tag S5.

### S5

**État : tâches `done`, C1–C3 inclus et S5 promu dans `main` via PR #62
(`66a2416`, tag `pentx-autonomy-s5`).** S5-1 fusionné via PR #54 (`15c7347`),
S5-2 via PR #55 (`f2bb154`), S5-3 via PR #56 (`c351543`), S5-4 via PR #57
(`ba21b61`), S5-5 via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58)
(`eacdaf8`) ; C1–C3 via PR #59–#61. Dépend de S3, S4a et S4b.
Critères complets dans
[`sprint-5-business-ux.md`](sprint-5-business-ux.md).

- Impact business labellisé.
- Dashboard et résumé exécutif.
- C1–C3 revus et inclus dans S5 ; aucune régression de mandat, scope,
  gate, budget, approbation ou compensation ; aucun chargement dynamique.
- `pentx command` (C4) n'est pas inclus dans le tag S5 ; il est fusionné
  séparément dans `main` via PR #63 (`44c34cb`).
- README/SKILL/docs de statut, backlog, acceptance, release et plan alignés sur
  PR #54–#88, C4, D4, D6, D1 (D1a et D1b), D2a (ADR-0015, docs-only, PR #69),
  D2b-1 (PR #70 fusionnée), D2b-2 (PR #71 fusionnée), D3a (contrat docs-only
  fusionné via PR #73, [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md)),
  D3b (harnais hermétique et baseline fusionnés via PR #74, [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md)),
  D3c (job/rapport dédié fusionné via PR #75 `ba699e2`, [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md), `owscan_wrapper.py` fusionné via PR #83 `0a31a83`, `tool_manager.py` fusionné via PR #84 `61b8834`, `pentx_common.py` fusionné via PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`),
  D3d (fusionné via PR #76 `3414ded`, [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md)),
  correctifs D3b (PR #77, #79, #80, #81) et validation quasi-réelle loopback
  opt-in (PR #78, `quasi_real_validation.py --opt-in` ou
  `PENTX_QUASI_REAL_OPT_IN=1` ; `--loopback-only` reste le mode réseau distinct
  de `pentx.py`).
- Revue sécurité et démo contrôlée effectuées ; merge dans `main` via PR #62 et
  tag `pentx-autonomy-s5` publié.

### C4, D4, D6, D1, D2, D3, correctifs D3b/quasi-réel et propositions post-S5

- C4 (`pentx command`) : fusionné dans `main` via PR #63 (`44c34cb`) ; régression
  d'aide `pentx.py` et instanciation prématurée de `MissionController`
  (`command_cli.py:454`) corrigées ; hors tag S5.
- D4 (stabilité benchmark et performance snapshot) : fusionné dans `main` via
  PR #64 (`1819bca`) ; 20 samples mesurés / 2 warm-ups par défaut, assertions
  JSON CI et chemins rapides snapshot sans affaiblissement des validations, de
  l'intégrité ni du scan de secrets.
- D6 (garde-fou documentaire) : fusionné dans `main` via PR #65 (`c8c7869`) ;
  `scripts/tests/test_docs_consistency.py` vérifie liens, index/résumés ADR,
  documents canoniques, constantes runtime/benchmark et checklist PR.
- D1 (isolation processus et compensations, ADR-0014) : terminé. D1a fusionné
  via PR #66 (`517f34b`) — runner borné, worker subprocess, allowlist, scan de
  secrets, timeout/annulation/reap, `in-process-explicit` sur opt-in explicite ;
  D1b fusionné via PR #67 (`9f55d68`) — runner subprocess par défaut,
  simulation `noop` via runner, traces `execution_mode`/`explicit_opt_in`/
  `fallback_used`, mapping d'erreurs fail-closed et tests d'intégration.
  Critères de sortie satisfaits : suite complète verte (1236 tests, CI PR 7/7),
  revue effectuée, PR fusionnée.
- D2a (rétention, compaction et configuration, ADR-0015) : `done` (docs-only,
  sans changement runtime), fusionné dans `main` via PR #69 (`7746dad`).
  Critères satisfaits : ADR-0015 et résumé FR rédigés et indexés ; contrat
  unique `StorageRetentionConfig` défini (8 MiB / 4 archives ops, compaction
  graphe 64 MiB ou explicite sans suppression d'archives, aucune purge
  automatique audit/graphe/preuves, précédence CLI > env > config > défaut,
  validation fail-closed, seuils actifs et sources dans `pentx storage
  status`) ;
  snapshot SQLite v2 et migration explicite décrits ; design, runbook, testing,
  plan et statuts alignés.
- D2b-1 (configuration, snapshot v2/migration, compaction graphe) : fusionné
  dans `main` via PR #70 (`3e5eba3`, squash de `d14a901` + `954eb4c`).
  Critères satisfaits : `StorageRetentionConfig` validé avec précédence,
  sources et rejet fail-closed ; ledger hash-chaîné `mission/retention.jsonl` ;
  snapshot SQLite v2 avec lecture v1 sans auto-migration et migration explicite
  avec backup `.v1.bak` ; compaction par seuil ou explicite avec archives
  immuables, checkpoints et reprise fail-closed ; tests de crash/fail-closed ;
  validation à la fusion : 1263 tests OK, couverture 87,8 %, `ruff`/`mypy`/
  `bandit -lll`/`compileall`/`git diff --check` OK, benchmarks pass, CI PR #70
  7/7 verte.
- D2b-2 (rotation ops, preuves, CLI `pentx storage`) : `done`, fusionné dans
  `main` via PR #71 (`4136d0a`, squash de `0e72d13` + `1b400a3`).
  Critères satisfaits : rotation aux frontières d'enregistrement
  avec archives scellées checksummées et audit `ops_rotation`, suppression
  plafonnée de la plus ancienne archive ops avec échec si l'audit échoue,
  lecteurs agrégés trace/gate-audit/rapport/observation, conservation de
  l'en-tête de trace lors de la suppression de son archive ; inventaire
  déterministe des preuves, vérification SHA-256, purge explicite
  `--confirm` avec audit intent/result, protection des preuves référencées sauf
  `--include-referenced`, downgrade `Confirmed`→`Suspected`, nettoyage des
  propositions expirées non consommées ; CLI `pentx storage
  status|compact|prune` en lecture seule pour `status`, sources par champ,
  erreur non nulle sur configuration invalide, JSON déterministe, aucun secret,
  aucune mutation en échec ; validation à la fusion : 1280 tests OK, couverture
  globale 87,6 % (sûreté 93,4 %), `compileall`/`pyflakes` ciblé/
  `test_docs_consistency`/`git diff --check` OK, CI PR #71 7/7 verte
  (quality/mypy, CodeQL, analyze, Python 3.11–3.14), benchmark planner OK,
  benchmark graphe à reconfirmer sur appareil au repos (échec p95 load+plan
  sous throttling, reproduit sur la base `3e5eba3`) ; append actif sans fsync
  par enregistrement pour préserver le budget gate ADR-0012, archives/ledger
  toujours fsyncés. `ruff` indisponible et `mypy`
  en erreur d'environnement lors de la validation locale, mais la CI
  quality/mypy a validé les correctifs `1b400a3`. D2 est terminé ; D2c
  (généralisation aux autres chaînes d'audit) est différé.
- D3a (audit/contrat docs-only du harnais wrappers legacy) : `done`, fusionné
  dans `main` via PR #73 (`ad35433`), sans changement runtime/test/CI/
  couverture. Critères de sortie satisfaits par ce contrat : inventaire des 7
  modules exclus (4 853 lignes) avec `pentx_common.py` traité séparément ;
  tests existants et limites de sûreté/contexte documentés ; décisions D3
  actées (job/rapport de couverture dédié avec planchers explicites `>= 70 %`
  agrégé et `>= 60 %` par wrapper legacy, `>= 75 %` séparé pour
  `pentx_common.py`, réintégration progressive sans abaisser cœur `>= 85 %` ni
  sûreté `>= 90 %` ; lab loopback automatisé et cible réelle manuelle avec
  autorisation explicite ; seams de test acceptés et correctifs sécurité isolés ;
  smoke court opt-in et soak 4 h manuel/nightly) ; modes, scénarios D3b–D3d et
  critères d'acceptation définis dans
  [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md).
- D3b (harnais hermétique et baseline de couverture) : `done`, fusionné dans
  `main` via PR #74 (`239320e`). 23 tests hermétiques
  couvrent les phases 1–4, les vrais contextes de scope/gate/budget/tier/safe
  mode, `owscan_wrapper.py`, `tool_manager.py` et les contrats directs de
  `pentx_common.py` ; les artefacts/findings/rédaction sont vérifiés sans
  réseau externe ni binaire hôte. Baseline informative dans
  [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md) :
  1303 tests OK, six wrappers legacy 84,1 % (minimum 76,3 %), `pentx_common.py`
  80,3 %, total 82,7 % ; `pyproject.toml` et seuils inchangés. Les quatre
  défauts préexistants découverts sont corrigés dans des PR séparées : PR #77
  (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`) et PR #81 (`b865414`).
  D3b est clôturé.
- D3c (job/rapport de couverture dédié puis réintégration progressive) : le
  job/rapport dédié est fusionné dans `main` via PR #75 (`ba699e2`) :
  `coverage-legacy` sur Python 3.11–3.14, planchers `>= 70 %` agrégé et
  `>= 60 %` par wrapper legacy, `>= 75 %` séparé pour `pentx_common.py`, échec
  fermé, rapport [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md).
  Validation locale : 1313 tests OK, six wrappers 84,0 % (minimum 76,3 %),
  `pentx_common.py` 80,3 %, cœur 87,6 %, sûreté 93,4 %, `pyproject.toml` et
  garde-fou `shell=True` inchangés. La réintégration progressive des modules
  dans `omit` se poursuit en changements séparés : `owscan_wrapper.py` est
  fusionné via PR #83 (`0a31a83`, 91/91 statements, 100,0 %, cœur 87,7 %),
  `tool_manager.py` est fusionné via PR #84 (`61b8834`, 126/131 statements,
  96,2 %, cœur 87,8 %, sûreté 93,4 %, 1363 tests OK), `pentx_common.py` est
  fusionné via PR #85 (`32f3015`, 807/998 statements, 80,9 %, cœur 87,6 %,
  36 047 statements, 4 482 manqués, sûreté 93,4 %, 1363 tests OK), et
  `phase_scan.py` est fusionné via PR #86 (`03f2fd7`, 336/379 statements,
  88,7 %, cœur 87,6 %, 36 426 statements, 4 527 manqués, sûreté 93,4 %,
  11 388 statements, 746 manqués, 1363 tests OK), `phase_recon.py` est fusionné
  via PR #87 (`7485490`, 306/366 statements, 83,6 %, cœur 87,5 %, 36 792
  statements, 4 585 manqués, sûreté 93,4 %, 11 388 statements, 746 manqués,
  1363 tests OK), `phase_exploit.py` est fusionné via PR #88 (`f3bdc93`,
  218/275 statements, 79,3 %), et le dernier module `phase_vuln.py` est fusionné
  via PR #89 (`5f1df3d`, 330/432 statements, 76,4 %, cœur 87,3 %, 37 499 statements, 4 746 manqués,
  sûreté 93,4 %, 11 388 statements, 746 manqués, 1363 tests OK) ; aucun module
  n'est exclu (`omit` vide), sans abaisser cœur `>= 85 %` ni sûreté `>= 90 %`.
- D3d (lab loopback, smoke, soak 4 h, runbook cible réelle) : fusionné dans
  `main` via PR #76 (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion),
  critères de sortie couverts par `scripts/d3d_validation.py`,
  `scripts/tests/test_d3d_validation.py` (17 tests dont soak 4 h à horloge
  simulée), `.github/workflows/d3d-soak.yml` (schedule/workflow_dispatch
  uniquement, jamais PR) et
  [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md) :
  opt-in désactivé par défaut, loopback seul avec garde réseau, vrais
  mandat/gate safe-mode/scope avec refus externe et Tier 3, smoke borné 2 s,
  soak 4 h avec résistance simulée, 2 tentatives max, backoff plafonné, bornes
  ressources/nettoyage/fuites, checkpoints et rapports JSON atomiques rédigés,
  rétention explicite. Seuils cœur/sûreté inchangés ; D3d est clôturé.
- Correctifs D3b et validation quasi-réelle : PR #77 (`4a93593`) corrige le
  HTTP brut et honore `--skip-nuclei`, et ajoute l'isolation réseau opt-in
  `--offline`/`--loopback-only` de `pentx.py` (mutuellement exclusifs,
  processus CLI, restaurés à la sortie) ; PR #79 (`3a41b15`) applique les gates
  avant le profil runtime en cache ; PR #80 (`78c80e8`) parse le `portid` XML
  nmap ; PR #81 (`b865414`) garde l'import `BeautifulSoup` avec protection
  CSRF. PR #78 (`4ef177e`) ajoute `scripts/quasi_real_validation.py`
  (désactivé par défaut via `--opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`,
  `--report`, garde loopback interne, rapport JSON rédigé) ; il n'accepte pas
  `--loopback-only`, qui appartient au mode réseau de `pentx.py`. D3b et D3d
  sont clôturés ; D3c est clôturé avec les sept modules legacy réintégrés, dont
  `phase_vuln.py` fusionné via PR #89 (`5f1df3d`).
- **D5 — cadre architectural et ADR post-D4 (`docs-only`, en revue sur
  `docs/lot-d5-architecture-adrs`, non fusionné)** :
  - [ ] [ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md)
    est `Accepted` et [ADR-0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md)
    à [ADR-0024](../adr/0024-bounded-hierarchical-orchestration.md) sont
    `Proposed` ; chaque ADR et son résumé FR existent et sont liés depuis les
    index `docs/adr/README.md` et `docs/plan/README.md`.
  - [ ] La matrice ADR-0018 couvre E2a (GO prioritaire), E2b (GO conditionnel
    après E2a), E3a (GO conditionnel sous runtime/revue sécurité), E3b (GO
    conditionnel après E3a/E2b), E1 (GO étude/ADR, implémentation séparée après
    D5) et E4 (implémentation différée après E1), avec risques R-22 à R-28 et
    budgets ADR-0012 inchangés.
  - [ ] Les ADR fixent les invariants minimaux : scope versionné/CAS et
    approbation asynchrone (0019) ; proxy obligatoire, preuves rejouables et
    budget dédié p95 < 50 ms CI / < 150 ms Termux (0020) ; conteneur éphémère
    isolé sans secret/chemin hôte ni repli hôte (0021) ; promotion
    `tool.propose` en deux temps liée aux hashes (0022) ; planner événementiel
    persistant/rejouable et p95 < 100 ms (0023) ; bornes d'orchestration
    explicites (0024).
  - [ ] Aucun code runtime, aucune dépendance, aucun import AGPL et aucun
    travail D2c n'est ajouté ; les documents plan/design/dev sont alignés et
    `test_docs_consistency.py` vérifie ADR, statuts, résumés et références D5.
- **E1–E4 (implémentations futures)** : restent des propositions sans
  engagement d'implémentation, de calendrier ou de priorité et ne modifient pas
  les critères de sortie S5. Chaque implémentation exigera l'acceptation de son
  ADR cible, un lot séparé, des tests de conformité et le respect des limites de
  la matrice D5 (dont budgets ADR-0012 et absence de repli non sûr) ; D2c reste
  différé.

## Lot 3 — schéma findings v3, mode d'engagement et audit des preuves (2026-12-30)

Référence normative : [ADR-0017](../adr/0017-findings-schema-v3-engagement-mode-and-evidence-audit.md)
et [résumé FR](adr-0017-summary.md).

- **3A-1 — schéma v3 et propagation (`done`, `943685c`)** :
  `SCHEMA_VERSION = 3`, compatibilité v1/v2, modes `client`/`lab`/`ctf`,
  validation finding/artefact, rejet des versions futures et des conflits,
  propagation contexte/exécution, champs de chaînage interdits dans les
  artefacts.
- **3A-2 — persistance et fusion (`done`, `5cde5ff`)** : nouvelle écriture avec
  mode en v3, ajout legacy sans mode en v2 `Confirmed`, propagation par
  `add()`/`set_poc()`/fusion de répertoires sans réécriture des sources,
  archivage futur refusé fail-closed.
- **3B — journal d'audit (`done`, `a33d7df`)** : `evidence_audit.jsonl`
  append-only hash-chaîné (`schema_version = 1`, `GENESIS_HASH = "0" * 64`),
  JSONL canonique, verrouillage, fsync et permissions privées, vérification de
  chaîne, rejet des champs bruts/secrets, événements store/prune, échec
  d'audit bloquant les mutations et lectures seules sans effet de bord.
- **3C — documentation et garde-fous (`done`)** : ADR-0017 et résumé FR, index
  ADR, alignement data-model/reporting/interfaces/architecture,
  plan/statut/backlog/risques/acceptation/release/testing, README/SKILL/
  CHANGELOG, et `test_docs_consistency.py` vérifiant les constantes et
  références documentaires ; Lot 3 complet fusionné via PR #92 (`c349a54`).
- **Critères de sortie** : tests ciblés des lots 3A/3B/3C verts, suite complète
  verte, `git diff --check` propre, aucun secret ni contenu brut dans le
  journal, aucune régression de compatibilité legacy v1/v2.
