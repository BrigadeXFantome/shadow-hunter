# Statut du programme

Dernière mise à jour : 2027-01-02

## État courant

**État courant (source unique de vérité, 2027-01-02) : `main` est à `fbe82b9` (PR #104).** Phase 0, Sprints 0–5, C1–C4, D1, D2, D4, D6, D3a–D3d, les lots 1–3, Option A, D5, E2a, E2b, E3a.0/E3a.1, E3a.2 et E3a.3 sont terminés et fusionnés. D3c est clos avec les sept modules legacy réintégrés, dont `phase_vuln.py` via PR #89 (`5f1df3d`), et `pyproject.toml` ne contient plus aucun `omit`. D2c est différé. D5 est fusionné en docs-only via PR #94 (`ff11141`) : ADR-0018 est Accepté. E2a est fusionné via PR #95 (`773ad50`) : scope versionné immuable et hash-chaîné, `scope.propose` avec preuves/justification, approbation asynchrone/CAS, rollback audité, intégration gate/mission/run-context/action/journal, API/CLI et tests dédiés. E2b est fusionné via PR #96 (`9533a92`). E3a.0 (ADR-0025) et E3a.1 (backend local borné `local-process-group`, assurance `non-sandboxed`, sonde de capacités sans effet de bord, sélection persistée au démarrage de mission, CLI `--execution-profile`) sont fusionnés via PR #97 (`ef78b36`). E3a.2 (backend conteneur isolé ADR-0021 `isolated-container` avec runtime rootless approuvé et vérifié, image épinglée par digest, autorité/lease avant création et près de la complétion, limites de ressources, sorties/artefacts rédigés et bornés, nettoyage fail-closed et tests hermétiques/intégration opt-in) est fusionné via PR #98 (`b4a6075`). E3a.3 (relais proxy loopback épinglé par checksum, préflight et CI conteneur) est fusionné via PR #99 (`72cc4c5`). Les ADR-0019, ADR-0020, ADR-0021 et ADR-0025 sont ratifiés **Acceptés** après les implémentations E2a/E2b/E3a fusionnées ; les ADR-0022 (E3b), ADR-0023 (E1) et ADR-0024 (E4) restent **Proposés**, non implémentés et différés. L'exécution distante `remote` reste différée. E3b, E1 et E4 ne sont pas engagés. Les ADR-0026 (marque `Projet-Shadow`/slug `projet-shadow`, runtime `pentx` stable) et ADR-0027 (monorepo modulaire en place) sont Acceptés et fusionnés via PR #100 (`e02c3ef`), qui aligne la base documentaire Projet-Shadow, découple les dépendances runtime et renomme la configuration racine en `projet-shadow.jsonc`. PR #101 (`2d535a9`) met à jour l'URL de clone active ; PR #102 (`86f0e64`) ajoute le verrou de dépendances runtime `requirements.lock` épinglé par hashes ; PR #103 (`46bb47c`) fait consommer ce verrou par `install.sh` et la CI avec `--require-hashes` ; PR #104 (`fbe82b9`) rend les fixtures de test AF_UNIX robustes aux `TMPDIR` longs sans modifier la limite runtime de 103 octets. Ce lot documentaire `docs/align-status-and-adrs` réaligne les statuts et ratifie les ADR-0019/0020/0021/0025 ; aucun code runtime, `dev-env` ou réglage GitHub n'est modifié.

Les lots post-S5 sont fusionnés dans `main` : PR #89 (`5f1df3d`) réintègre `phase_vuln.py` ; PR #90 (`1ccf40d`) livre le Lot 1 (nettoyage du single executor) ; PR #91 (`3775e23`) livre le Lot 2 (contrats packaging/preuves, ADR-0016) ; PR #92 (`c349a54`) livre le Lot 3 (schéma findings v3, `engagement_mode`, `evidence_audit.jsonl`, ADR-0017) ; PR #93 (`8bc510e`) livre Option A (hygiène documentaire et packaging minimal) ; PR #94 (`ff11141`) fusionne D5 (cadre architectural, ADR-0018 à ADR-0024 et alignement documentaire) ; PR #95 (`773ad50`) fusionne E2a ; PR #96 (`9533a92`) fusionne E2b ; PR #97 (`ef78b36`) fusionne E3a.0/E3a.1 ; PR #98 (`b4a6075`) fusionne E3a.2 ; PR #99 (`72cc4c5`) fusionne E3a.3 ; PR #100 (`e02c3ef`) aligne la base Projet-Shadow et fusionne les ADR-0026/0027 ; PR #101 (`2d535a9`) met à jour l'URL de clone ; PR #102 (`86f0e64`) ajoute `requirements.lock` ; PR #103 (`46bb47c`) fait consommer ce verrou par `install.sh` et la CI ; PR #104 (`fbe82b9`) stabilise les fixtures AF_UNIX sous `TMPDIR` long. Les autres documents de statut renvoient à ce fichier ; les sections datées ci-dessous et le Journal sont conservés comme historique et ne remplacent pas cet état courant.

## Historique détaillé (sections datées)

**Phase 0 et Sprints 0 à 3 : terminés.** S0 et S3 sont promus dans `main` sous
les tags `pentx-autonomy-s0` et `pentx-autonomy-s3` ; S1, S2 et S3 sont intégrés
dans `feat/pentx-autonomy` et inclus dans la promotion S3 (`main` à `d08bfbd`,
arbre identique à `feat/pentx-autonomy` à `88cacd0`).
**Sprint 4a — AssetGraph : `done`.** S4a-1 à S4a-3 sont `done` et
fusionnés dans `feat/pentx-autonomy` (PR [#44](https://github.com/BrigadeXFantome/shadow-hunter/pull/44) et [#45](https://github.com/BrigadeXFantome/shadow-hunter/pull/45)) ;
S4a-4 est `done` et fusionné via PR
[#46](https://github.com/BrigadeXFantome/shadow-hunter/pull/46) (`fb3f1e0`) ;
S4a-5 (benchmark 10k/50k, caches bornés, mode dégradé explicite et exports sans
secrets) est `done` et fusionné via PR
[#47](https://github.com/BrigadeXFantome/shadow-hunter/pull/47) (`1816fba`,
branche `feat/s4a-5-graph-benchmark` à `3d099cf`).
**Sprint 4b — Coût dynamique et planner : `done`.** S4b-1 à S4b-5 sont `done`
et fusionnés dans `feat/pentx-autonomy` via PR
[#48](https://github.com/BrigadeXFantome/shadow-hunter/pull/48) à
[#52](https://github.com/BrigadeXFantome/shadow-hunter/pull/52) (S4b-5 via PR
[#52](https://github.com/BrigadeXFantome/shadow-hunter/pull/52), `7f0b983`, CI
verte Python 3.11–3.14, quality et CodeQL ; 1027 tests, couverture 88,8 %,
modules de sûreté 93,2 %).
**Sprint 5 — Business et UX : `done` et promu dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`), incluant les lots C1–C3 fusionnés via PR #59 à #61.** S5-1 est `done` et fusionné dans
`feat/s5-business-ux` via PR #54 (`15c7347`) : modèles de coût locaux versionnés,
résolution d'impact déterministe en lecture seule, pondération optionnelle du
planner et trace de rationale v1.2. S5-2 est `done` et fusionné dans
`feat/s5-business-ux` via PR #55 (`f2bb154`) : résumé exécutif A4 imprimable et
miroir Markdown avec contexte mission, labels/statuts/preuves et
rédaction/échappement. S5-3 est `done` et fusionné dans `feat/s5-business-ux`
via PR #56 (`c351543`) : `ObservationService` en lecture seule, CLI `pentx
observe` (texte/JSON) et console web locale authentifiée par jeton, avec tests
service/CLI/serveur. S5-4 (modes canoniques, parcours opérateur lié au hash,
notifications durables et intégration gate/mission/observation/CLI) est `done`
et fusionné dans `feat/s5-business-ux` via PR #57 (`ba21b61`) après CI verte ;
S5-5 (honnêteté documentaire et release) est `done` et fusionné dans
`feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`) après CI verte (premier passage Python 3.12 du
benchmark graphe à 896,457 ms contre budget CI 750 ms, vert après relance ;
watchpoint non bloquant).

**Lot C1 — runtime commandes : `done`.** Fusionné dans `feat/s5-business-ux` via
PR [#59](https://github.com/BrigadeXFantome/shadow-hunter/pull/59) (`206ee69`) après CI
verte (quality, tests Python 3.11–3.14, CodeQL, analyze) : ADR-0013 et contrats
runtime partagés, `CommandService` avec registre fermé, leases durables à epochs,
idempotence et audit hash-chaîné, pilote `branch.resume`, projection
`commands`/`leases` strictement en lecture seule dans `ObservationService`
(schéma `1.1`) ; 1161 tests, couverture cœur 88,4 %, modules de sûreté 93,4 %.

**Lot C2 — registre modules/agents : `done`.** Fusionné dans `feat/s5-business-ux`
via PR [#60](https://github.com/BrigadeXFantome/shadow-hunter/pull/60) (`ca83cc1`)
après CI verte (quality, tests Python 3.11–3.14, CodeQL, analyze) :
`ModuleRegistry` immuable sur les contrats ADR-0013, catalogue strict
`config/modules.json` (enveloppe fermée, clés dupliquées/nombres non finis/
limites/secrets rejetés), validation des doublons, dépendances manquantes ou
cycliques et commandes dupliquées, cohérence exacte avec `CommandRegistry`
appliquée à la composition du pilote, projections `modules`/`agents` strictement
en lecture seule dans `ObservationService` (schéma `1.2`) ; aucune autorité ni
chargement dynamique. 1175 tests, couverture cœur 88,4 %, modules de sûreté
93,5 %, `module_registry.py` 99,5 %.

**Lot C3 — liaisons de commandes modules : `done`.** Fusionné dans
`feat/s5-business-ux` via PR [#61](https://github.com/BrigadeXFantome/shadow-hunter/pull/61)
(`63fd5af`) après CI verte (quality, tests Python 3.11–3.14, CodeQL, analyze) :
`module_bindings.py` immuable (`BindingDescriptor`, `ModuleCommandBinding`,
`ModuleBindingRegistry`), plan par défaut `mission-core` → `branch.resume`,
validation exhaustive, unique, connue et bornée fail-closed, dérivation du
`CommandRegistry` pilote puis revalidation par `ModuleRegistry`, projection
`bindings` strictement en lecture seule dans `ObservationService` (schéma
`1.3`) ; aucun import/chargement dynamique ni autorité supplémentaire.
1186 tests, couverture cœur 88,5 %, modules de sûreté 93,6 %,
`module_bindings.py` 100 %, `module_registry.py` 99,6 %.

**Lot C4 — `pentx command` : `done`.** Fusionné dans `main` via PR #63
(`44c34cb`) : CLI `list`, `leases`, `lease acquire`, `lease release` et
`run branch.resume` sur le service de commandes clos et les leases durables,
audit hash-chaîné, construction paresseuse de `MissionController` et
correctifs d'aide `pentx.py` inclus ; aucun chargement dynamique ni pouvoir
supplémentaire. Il n'est pas inclus dans `pentx-autonomy-s5`.

**D4 — stabilité benchmark et performance snapshot : `done`.** Fusionné dans
`main` via PR #64 (`1819bca`) : 20 samples mesurés après 2 warm-ups par défaut,
assertions JSON en CI et chemins rapides de chargement de snapshot sans
affaiblissement des validations, de l'intégrité ni du scan de secrets.

**D6 — garde-fou de dérive documentaire : `done`.** Fusionné dans `main` via
PR #65 (`c8c7869`) : `scripts/tests/test_docs_consistency.py` (liens,
index/résumés ADR, documents canoniques, constantes runtime/benchmark,
checklist PR), ligne D6 dans `.github/PULL_REQUEST_TEMPLATE.md` et alignement
des statuts.

**D1 — isolation processus et compensations : `done` (ADR-0014).**
D1a est `done` et fusionné dans `main` via PR #66 (`517f34b`) : contrat et
runner borné `compensation_runner.py` (protocole JSON
`pentx-compensation-runner/1`, worker subprocess par opération, allowlist
d'adaptateurs, limites de taille/profondeur, scan de secrets, timeout,
annulation, terminate/kill/reap, mode `in-process-explicit` sur opt-in
explicite uniquement). D1b est `done` et fusionné dans `main` via PR #67
(`9f55d68`, squash) : `CompensationController` utilise le
runner subprocess par défaut, la simulation passe par `noop` allowlisté sans
fallback silencieux, les traces `execution_mode`/`explicit_opt_in`/
`fallback_used` sont exposées dans les résultats et journaux `after`, et les
tests d'intégration couvrent configuration, allowlist, indisponibilité,
mapping d'erreurs et pré-annulation. Validation locale complète : 47 tests
ciblés (compensation + cohérence documentaire), suite complète 1236 tests OK,
`ruff`/`mypy` (69 fichiers)/`bandit -lll`/`compileall` et `git diff --check`
OK, et CI PR 7/7 verte. D1 est clôturé (clôture documentaire PR
[#68](https://github.com/BrigadeXFantome/shadow-hunter/pull/68), `006f83b`).

**D2 — rétention, compaction, schéma SQLite et preuves : D2a `done` (docs-only, fusionné via PR #69 `7746dad`), D2b-1 `done` (fusionné via PR #70 `3e5eba3`), D2b-2 `done` (fusionné via PR #71 `4136d0a`) ; D2 terminé, D2c différé.**

D2a est fusionné dans `main` via PR [#69](https://github.com/BrigadeXFantome/shadow-hunter/pull/69) (`7746dad`) : ADR-0015 et son résumé FR fixent le contrat unique `StorageRetentionConfig` (seuils par défaut `8 MiB` par segment ops, `4` archives ops, compaction graphe à `64 MiB` ou explicite sans suppression d'archives, aucune purge automatique audit/graphe/preuves), la précédence `CLI > env > config > défaut`, la validation fail-closed, les sources prévues pour `pentx storage status` (D2b-2), le snapshot SQLite v2 avec migration explicite et le ledger `mission/retention.jsonl`.

D2b-1 est fusionné dans `main` via PR [#70](https://github.com/BrigadeXFantome/shadow-hunter/pull/70) (`3e5eba3`, squash de `d14a901` et `954eb4c`) : `scripts/lib/storage_retention.py` résout et valide la configuration avec sources et fournit le ledger d'audit hash-chaîné `mission/retention.jsonl` ; `graph_loader.py` gère le snapshot SQLite v2, la lecture v1 sans auto-migration et la migration explicite v1 → v2 avec backup `.v1.bak` ; `graph_events.py` et le coordinateur `graph_compaction.py` fournissent compaction par seuil ou explicite, archives immuables, checkpoints et tail ancré avec reprise fail-closed ; l'intégration couvre `graph_ingest.py` et `mission.py`. Validation à la fusion : 1263 tests OK, couverture globale 87,8 %, `ruff`/`mypy`/`bandit -lll`/`compileall` et `git diff --check` OK, `benchmark_graph.py` et `benchmark_planner.py` pass, CI PR #70 7/7 verte.

D2b-2 est fusionné dans `main` via PR [#71](https://github.com/BrigadeXFantome/shadow-hunter/pull/71) (`4136d0a`, squash de `0e72d13` + `1b400a3`) : rotation des logs ops `mission/trace.jsonl` et `output/gate-audit.jsonl` aux frontières d'enregistrement avec archives `<stem>.segment-<seq:06d>.jsonl` vérifiées par SHA-256 et audit `ops_rotation` dans `mission/retention.jsonl` ; lecteurs agrégés trace/gate-audit/rapport/observation avec échec fermé sur archive manquante ou altérée ; inventaire et purge explicite des preuves via `pentx storage prune --confirm` (vérification SHA-256, protection des preuves référencées sauf `--include-referenced`, downgrade `Confirmed` → `Suspected` avant suppression, audit intent/result) ; nettoyage des propositions expirées non consommées ; CLI `pentx storage status|compact|prune` avec `status` strictement lecture seule et provenance par champ (`default|config|env|cli`), JSON déterministe sans secret, mutations exigeant `--confirm`. Validation à la fusion : 1280 tests OK, couverture globale 87,6 % (modules de sûreté 93,4 %), `compileall`/`pyflakes` ciblé/`test_docs_consistency`/`git diff --check` OK, CI PR #71 7/7 verte (quality/mypy, CodeQL, analyze, Python 3.11–3.14), benchmark planner OK, benchmark graphe à reconfirmer sur appareil au repos (échec p95 load+plan sous throttling, reproduit sur la base `3e5eba3`) ; append actif sans fsync par enregistrement pour préserver le budget gate ADR-0012, archives/ledger toujours fsyncés ; `ruff` indisponible et `mypy` en erreur d'environnement lors de la validation locale, mais la CI quality/mypy a validé les correctifs `1b400a3`. D2 est terminé ; D2c (autres chaînes d'audit) est différé.

**D3 — harnais wrappers legacy et validation réelle/soak : validé, scindé en D3a–D3d ; D3a fusionné (PR #73), D3b fusionné (PR #74), D3c job/rapport dédié fusionné (PR #75 `ba699e2`, réintégration progressive terminée : `owscan_wrapper.py` fusionné via PR #83 `0a31a83`, `tool_manager.py` fusionné via PR #84 `61b8834`, `pentx_common.py` fusionné via PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d` ; D3c clôturé), D3d fusionné (PR #76 `3414ded`). Les quatre défauts préexistants D3b sont corrigés par PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`) et PR #81 (`b865414`) ; PR #78 (`4ef177e`) ajoute la validation quasi-réelle loopback opt-in (`--loopback-only` reste le mode réseau distinct de `pentx.py`, PR #77). D3b, D3d et D3c sont clôturés (`phase_vuln.py` fusionné via PR #89 `5f1df3d`). État courant : `main` est à `8bc510e` (2026-12-30), D5 docs-only en revue.**

D3a est l'audit/contrat docs-only [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md), fusionné dans `main` via PR #73 (`ad35433`) sans changement runtime, test, CI ou configuration de couverture. Décisions actées : les sept fichiers exclus par `pyproject.toml` (`phase_recon.py`, `phase_scan.py`, `phase_vuln.py`, `phase_exploit.py`, `owscan_wrapper.py`, `tool_manager.py`, `pentx_common.py`, 4 853 lignes) sont dans le périmètre, avec traitement séparé de `pentx_common.py` ; D3b fournit le harnais hermétique (faux binaires temporaires, loopback HTTP, vrais `RunContext`/gate/scope) et la baseline de couverture ; D3c ajoute d'abord un job/rapport dédié avec plancher explicite (`>= 70 %` agrégé et `>= 60 %` par wrapper legacy sur six modules ; `>= 75 %` séparé pour `pentx_common.py`) puis réintègre progressivement les modules au dénominateur principal sans jamais abaisser cœur `>= 85 %` ni sûreté `>= 90 %` ; D3d couvre le lab loopback automatisé, le smoke court opt-in, le soak 4 h manuel/nightly avec résistance simulée et le runbook cible réelle manuel avec autorisation écrite explicite et mandat signé. Les correctifs de sécurité découverts sont isolés dans un commit/PR distinct.

D3b est fusionné dans `main` via PR #74 (`239320e`) : `tests/_hermetic_harness.py`, `tests/test_hermetic_phases.py`, `tests/test_hermetic_wrappers.py` et `tests/test_hermetic_common.py` (23 tests hermétiques) ; baseline informative dans [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md) : 1303 tests OK, six wrappers legacy 84,1 % (minimum 76,3 %), `pentx_common.py` 80,3 %, total sept modules 82,7 %, sans modification de `pyproject.toml` ni des seuils cœur/sûreté. Les quatre défauts préexistants sont corrigés dans des PR séparées : `_http_raw` et `--skip-nuclei` avec isolation réseau opt-in par PR #77 (`4a93593`), profil de gate avant profil runtime par PR #79 (`3a41b15`), parsing `portid` XML nmap par PR #80 (`78c80e8`) et garde CSRF/import `BeautifulSoup` par PR #81 (`b865414`). D3b est clôturé.

D3c (première étape : job/rapport dédié) est fusionné dans `main` via PR #75 (`ba699e2`) : job `coverage-legacy` dans `.github/workflows/tests.yml` sur Python 3.11–3.14, `scripts/coverage-legacy.toml`, `scripts/check_legacy_coverage.py` et `scripts/tests/test_legacy_coverage.py` (10 tests) ; planchers explicites `>= 70 %` agrégé et `>= 60 %` par wrapper legacy sur six modules, `>= 75 %` séparé pour `pentx_common.py`, échec fermé sur rapport absent/invalide ; cœur `>= 85 %`, sûreté `>= 90 %`, garde-fou `shell=True` et `pyproject.toml` inchangés. Validation locale : 1313 tests OK, rapport six wrappers 84,0 % agrégé (minimum 76,3 %), `pentx_common.py` 80,3 %, couverture cœur 87,6 %, sûreté 93,4 % ; rapport dans [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md). Première étape de réintégration progressive fusionnée via PR #83 (`0a31a83`) : `lib/owscan_wrapper.py` retiré de `omit` dans `pyproject.toml`, tests directs `scripts/tests/test_owscan_wrapper.py` (4 tests), 91/91 statements (100,0 %), cœur 87,7 %, sûreté 93,4 %, suite 1363 tests OK, rapport dédié six wrappers 84,1 % et `pentx_common.py` 80,9 % ; `ruff`/`mypy`/`bandit`/`compileall`, `benchmark_planner.py` et `test_docs_consistency.py` OK. Deuxième étape fusionnée via PR #84 (`61b8834`) : `lib/tool_manager.py` retiré de `omit` dans `pyproject.toml`, tests hermétiques directs existants `ToolManagerHermeticTests` (4 tests) et contrôles `test_security_hygiene.py`, 126/131 statements (96,2 %), cœur 87,8 % (35 049 statements, 4 293 manqués), sûreté 93,4 %, suite 1363 tests OK, rapport dédié six wrappers 84,1 % et `pentx_common.py` 80,9 % ; `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`, `benchmark_planner.py` et `test_docs_consistency.py` OK. Troisième étape fusionnée via PR #85 (`32f3015`) : `lib/pentx_common.py` retiré de `omit` dans `pyproject.toml`, tests directs et indirects existants (`test_hermetic_common.py`, `test_common_store.py`, `test_security_hygiene.py`, `test_network_policy.py` et appelants), 807/998 statements (80,9 %), cœur 87,6 % (36 047 statements, 4 482 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, rapport dédié six wrappers 84,1 % et `pentx_common.py` 80,9 % ; `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`, `benchmark_planner.py` et `test_docs_consistency.py` OK. Quatrième étape fusionnée via PR #86 (`03f2fd7`) : `lib/phase_scan.py` retiré de `omit` dans `pyproject.toml`, tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants), 336/379 statements (88,7 %), cœur 87,6 % (36 426 statements, 4 527 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, rapport dédié six wrappers 84,1 % et `pentx_common.py` 80,9 % ; `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`, `benchmark_planner.py` et `test_docs_consistency.py` OK. Cinquième étape fusionnée via PR #87 (`7485490`) : `lib/phase_recon.py` retiré de `omit` dans `pyproject.toml`, tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants), 306/366 statements (83,6 %), cœur 87,5 % (36 792 statements, 4 585 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, rapport dédié six wrappers 84,1 % et `pentx_common.py` 80,9 % ; `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`, `benchmark_planner.py` et `test_docs_consistency.py` OK. Sixième étape fusionnée via PR #88 (`f3bdc93`) : `lib/phase_exploit.py` retiré de `omit` dans `pyproject.toml`, tests directs et indirects existants (`test_hermetic_phases.py`, `test_phase_exploit_profile.py`, `test_security_hygiene.py` et appelants), 218/275 statements (79,3 %), cœur 87,5 % (37 067 statements, 4 644 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, rapport dédié six wrappers 84,1 % et `pentx_common.py` 80,9 % ; `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`, `benchmark_planner.py` et `test_docs_consistency.py` OK. Septième et dernière étape fusionnée via PR #89 (`5f1df3d`) : `lib/phase_vuln.py` retiré de `omit` (liste vide), tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants), 330/432 statements (76,4 %), cœur 87,3 % (37 499 statements, 4 746 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, rapport dédié six wrappers 84,1 % et `pentx_common.py` 80,9 % ; `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`, `benchmark_planner.py` et `test_docs_consistency.py` OK. D3c est clôturé avec les sept modules réintégrés, sans modifier les seuils cœur `>= 85 %` et sûreté `>= 90 %`.

D3d (lab loopback, smoke, soak 4 h et runbook cible réelle) est fusionné dans `main` via PR #76 (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion) : `scripts/d3d_validation.py` est désactivé par défaut (`--opt-in` ou `PENTX_D3D_OPT_IN=1`), avec serveur HTTP loopback éphémère et garde réseau, vrai mandat signé/gate safe-mode/contexte de scope avec refus externe et refus Tier 3, smoke 2 s par défaut et soak 4 h manuel/nightly via `.github/workflows/d3d-soak.yml` (jamais déclenché par PR), scénarios `ok`/`403`/`429`/`503`/`rate_limit`/`reset` avec 2 tentatives maximum et `Retry-After` plafonné, bornes durée/timeout/espace (2/16 MiB)/mémoire (64/128 MiB)/nettoyage/fuites fd, checkpoints et rapport JSON atomiques et rédigés (redacted), rétention explicite `--keep-artifacts`, `scripts/tests/test_d3d_validation.py` (17 tests dont soak 4 h à horloge simulée) et runbook [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md). Validation locale : 1330 tests OK, couverture cœur 87,7 %, sûreté 93,4 %, seuils inchangés. D3d est clôturé. PR #77 (`4a93593`) corrige aussi le HTTP brut et `--skip-nuclei` tout en ajoutant l'isolation réseau opt-in `--offline`/`--loopback-only` de `pentx.py` ; PR #78 (`4ef177e`) ajoute la validation quasi-réelle loopback opt-in via `scripts/quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`, désactivée par défaut, avec garde loopback interne et rapport JSON rédigé, sans accepter `--loopback-only` (flag réseau distinct de `pentx.py`).

- Branche programme : `feat/pentx-autonomy` ; Phase 0 via PR [#7](https://github.com/BrigadeXFantome/shadow-hunter/pull/7), S0 via PR [#9](https://github.com/BrigadeXFantome/shadow-hunter/pull/9), [#11](https://github.com/BrigadeXFantome/shadow-hunter/pull/11) et jalon [#19](https://github.com/BrigadeXFantome/shadow-hunter/pull/19), S1 via PR [#26](https://github.com/BrigadeXFantome/shadow-hunter/pull/26) (`b8c76ba`), S2 via PR [#27](https://github.com/BrigadeXFantome/shadow-hunter/pull/27)–[#31](https://github.com/BrigadeXFantome/shadow-hunter/pull/31) et clôture [#32](https://github.com/BrigadeXFantome/shadow-hunter/pull/32) (`e958c27`), S3 via clôture [#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) (`399d35e`), durcissement [#41](https://github.com/BrigadeXFantome/shadow-hunter/pull/41) (`83dae0e`) et synchronisation `main` [#42](https://github.com/BrigadeXFantome/shadow-hunter/pull/42) (`88cacd0`, arbre inchangé), S4a-1 à S4a-3 via PR [#44](https://github.com/BrigadeXFantome/shadow-hunter/pull/44) et [#45](https://github.com/BrigadeXFantome/shadow-hunter/pull/45) (`545935f`), S4a-4 via PR [#46](https://github.com/BrigadeXFantome/shadow-hunter/pull/46) (`fb3f1e0`), S4a-5 via PR [#47](https://github.com/BrigadeXFantome/shadow-hunter/pull/47) (`1816fba`).
- Branches S4a : `feat/s4a-asset-graph-core` fusionnée dans `feat/pentx-autonomy` via PR [#44](https://github.com/BrigadeXFantome/shadow-hunter/pull/44) (modèle de graphe, event sourcing et snapshots) ; `feat/s4a-3-graph-ingest` fusionnée via PR [#45](https://github.com/BrigadeXFantome/shadow-hunter/pull/45) (découverte, enrichissement et corrélation) ; `feat/s4a-4-confidence-invalidation` fusionnée via PR [#46](https://github.com/BrigadeXFantome/shadow-hunter/pull/46) (confiance noisy-OR, fraîcheur, conflits, `min_confidence`, invalidation policy/scope/preuve et stale facts) ; `feat/s4a-5-graph-benchmark` fusionnée via PR [#47](https://github.com/BrigadeXFantome/shadow-hunter/pull/47) (`1816fba`, benchmark 10k/50k, budgets ADR-0012, caches bornés, mode dégradé explicite et exports sans secrets).
- Branche S5-1 : `feat/s5-1-business-impact` depuis `feat/pentx-autonomy` (`841527b`), fusionnée dans `feat/s5-business-ux` via PR [#54](https://github.com/BrigadeXFantome/shadow-hunter/pull/54) (`15c7347`, S5-1 `done`).
- Branche S5-2 : `feat/s5-2-executive-report` depuis `feat/s5-business-ux` (`15c7347`), fusionnée dans `feat/s5-business-ux` via PR [#55](https://github.com/BrigadeXFantome/shadow-hunter/pull/55) (`f2bb154`, S5-2 `done`).
- Branche S5-3 : `feat/s5-3-observatory` depuis `feat/s5-business-ux` (`f2bb154`), fusionnée dans `feat/s5-business-ux` via PR [#56](https://github.com/BrigadeXFantome/shadow-hunter/pull/56) (`c351543`, S5-3 `done`).
- Branche S5-4 : `feat/s5-4-autonomy-notifications` depuis `feat/s5-business-ux` (`c351543`), fusionnée dans `feat/s5-business-ux` via PR [#57](https://github.com/BrigadeXFantome/shadow-hunter/pull/57) (`ba21b61`, S5-4 `done`).
- Branche S5-5 : `feat/s5-5-docs-release` depuis `feat/s5-business-ux` (`cc37f04`), fusionnée dans `feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`, S5-5 `done`, aucun changement runtime).
- Lots C1–C3 : branches `feat/c1-runtime-contracts` (C1, PR [#59](https://github.com/BrigadeXFantome/shadow-hunter/pull/59), `206ee69`), `feat/c2-module-registry` (C2, PR [#60](https://github.com/BrigadeXFantome/shadow-hunter/pull/60), `ca83cc1`) et `feat/c3-module-bindings` (C3, PR [#61](https://github.com/BrigadeXFantome/shadow-hunter/pull/61), `63fd5af`), fusionnées dans `feat/s5-business-ux` et incluses dans S5, promu dans `main` via PR #62.
- Branche C4 : `feat/c4-command-cli`, fusionnée dans `main` via PR #63 (`44c34cb`) ; correctifs d'aide et de construction paresseuse `MissionController` inclus.
- Branches D4/D6/D1/D2a/D2b : D4 fusionné dans `main` via PR #64 (`1819bca`) ; D6 fusionné via PR #65 (`c8c7869`) ; D1a fusionné via PR #66 (`517f34b`) ; D1b fusionné via PR #67 (`9f55d68`) ; clôture D1 via PR #68 (`006f83b`) ; D2a docs-only fusionné via PR #69 (`7746dad`) ; D2b-1 fusionné via PR #70 (`3e5eba3`) ; D2b-2 fusionné via PR #71 (`4136d0a`) ; D2 terminé (D2c différé). D3 est validé et scindé en D3a–D3d ; D3a docs-only est fusionné dans `main` via PR #73 (`ad35433`), D3b (harnais hermétique et baseline) est fusionné via PR #74 (`239320e`), D3c (job/rapport de couverture dédié) est fusionné via PR #75 (`ba699e2`) avec réintégration progressive terminée (`owscan_wrapper.py` fusionné via PR #83 `0a31a83`, `tool_manager.py` fusionné via PR #84 `61b8834`, `pentx_common.py` fusionné via PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d` ; D3c clôturé), et D3d (lab loopback/smoke/soak/runbook cible réelle) est fusionné via PR #76 (`3414ded`). Les défauts D3b sont corrigés par PR #77 (`4a93593`, HTTP brut, `--skip-nuclei`, réseau opt-in `--offline`/`--loopback-only`), PR #79 (`3a41b15`, gate), PR #80 (`78c80e8`, `portid` XML) et PR #81 (`b865414`, CSRF/BeautifulSoup) ; PR #78 (`4ef177e`) ajoute la validation quasi-réelle loopback opt-in (`scripts/quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`, garde loopback interne, rapport JSON rédigé). D3b, D3d et D3c sont clôturés ; `main` est à `8bc510e` (Option A fusionnée, D5 docs-only en revue).
- Branches sprint : `feat/s1-scope-mandate` ; S1-1 fusionné via PR [#21](https://github.com/BrigadeXFantome/shadow-hunter/pull/21) (`d278418`), S1-2 fusionné via PR [#22](https://github.com/BrigadeXFantome/shadow-hunter/pull/22) (`a8e9f2b`), S1-3 fusionné via PR [#23](https://github.com/BrigadeXFantome/shadow-hunter/pull/23) (`1c520ca`), S1-4 fusionné via PR [#24](https://github.com/BrigadeXFantome/shadow-hunter/pull/24) (`4c49daf`), S1-5 fusionné via PR [#25](https://github.com/BrigadeXFantome/shadow-hunter/pull/25) (`48b2a7b`).
- Branche S2-1 : `feat/s2-risk-budget` depuis `feat/pentx-autonomy` (`b8c76ba`), fusionnée via PR [#27](https://github.com/BrigadeXFantome/shadow-hunter/pull/27) (`1213284`).
- Branche S2-2 : `feat/s2-baseline-calibration` depuis `feat/pentx-autonomy`, fusionnée via PR [#28](https://github.com/BrigadeXFantome/shadow-hunter/pull/28) (`c8f7e06`).
- Branche S2-3 : `feat/s2-detection-score` depuis `feat/pentx-autonomy`, fusionnée via PR [#29](https://github.com/BrigadeXFantome/shadow-hunter/pull/29) (`91a5a0f`).
- Branche S2-4 : `feat/s2-circuit-breaker` depuis `feat/pentx-autonomy` (`91a5a0f`), fusionnée via PR [#30](https://github.com/BrigadeXFantome/shadow-hunter/pull/30) (`c902422`).
- Branche S2-5 : `feat/s2-cost-planner` depuis `feat/pentx-autonomy` (`c902422`), fusionnée via PR [#31](https://github.com/BrigadeXFantome/shadow-hunter/pull/31) (`105a67c`) ; branche de tâche supprimée ; clôture S2 via PR [#32](https://github.com/BrigadeXFantome/shadow-hunter/pull/32) (`e958c27`) dans `feat/pentx-autonomy`.
- Branche S3 : `feat/s3-destruction` créée depuis `feat/pentx-autonomy` (`105a67c`) ; plan détaillé dans [`sprint-3-destruction.md`](sprint-3-destruction.md).
- Branches S3-1/S3-2 : `feat/s3-1-destruction-policy` fusionnée via PR [#33](https://github.com/BrigadeXFantome/shadow-hunter/pull/33) (`2753167`) et `feat/s3-2-signed-windows` via PR [#34](https://github.com/BrigadeXFantome/shadow-hunter/pull/34) (`50da719`) dans `feat/s3-destruction` ; correctif CodeQL S3-2 intégré (`765d09a`).
- Branches S3-3/S3-4 : `feat/s3-3-destructive-batch` fusionnée via PR [#35](https://github.com/BrigadeXFantome/shadow-hunter/pull/35) (`bb753be`) et `feat/s3-4-compensation` via PR [#36](https://github.com/BrigadeXFantome/shadow-hunter/pull/36) (`64a9aef`) dans `feat/s3-destruction` ; correctif outils via PR [#37](https://github.com/BrigadeXFantome/shadow-hunter/pull/37) (`983ed0b`).
- Branche S3-5 : `feat/s3-5-branch-suspension` fusionnée via PR [#38](https://github.com/BrigadeXFantome/shadow-hunter/pull/38) (`de08f9b`) dans `feat/s3-destruction` ; branche supprimée.
- Clôture S3 : revue sécurité, démo contrôlée, documentation et correctif des statuts d'action ; PR [#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) fusionnée dans `feat/pentx-autonomy` (`399d35e`), CI verte (Python 3.11–3.14, quality, CodeQL ; couverture 88,8 %, sûreté 93,2 %) ; 816 tests verts.
- Durcissement CodeQL pour la promotion S3 : minimum TLS 1.2 (`_http_raw`, `tls_check`), rédaction des secrets dans `phase_scan` (store, `secrets.json`, preuve PoC) et détection d'open redirect par `Location`/hostname ; 2 tests ajoutés, 818 tests verts ; PR [#41](https://github.com/BrigadeXFantome/shadow-hunter/pull/41) fusionnée dans `feat/pentx-autonomy` (`83dae0e`), suivie de la synchronisation `main` PR [#42](https://github.com/BrigadeXFantome/shadow-hunter/pull/42) (`88cacd0`, arbre inchangé).
- Branche tâche : `feat/s1-gate-cli-integration` (S1-5) fusionnée ; S1 intégré au programme via PR [#26](https://github.com/BrigadeXFantome/shadow-hunter/pull/26) (`b8c76ba`) ; branche locale supprimée.
- Documentation : S0 et S3 fusionnés dans `main` avec les tags `pentx-autonomy-s0` et `pentx-autonomy-s3` (PR [#20](https://github.com/BrigadeXFantome/shadow-hunter/pull/20) pour S0 à `a1df4e7`, PR [#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40) pour S3 à `d08bfbd`) ; S1 et S2 inclus dans la promotion S3.
- Runtime : journal d'actions hash-chaîné, vérification TLS, scope fail-closed
  avec DNS pinning, ledger d'approbations fail-closed (TTL, usage unique,
  révocation, liaison mandat/empreinte, contrôle d'intégrité à chaque gate),
  API d'approbation loopback authentifiée par token `~/.pentx/token` (`0600`,
  `pentx auth init`) et preuves content-addressed (`0600`) avec statuts
  explicites, redaction centralisée, échappement HTML et scan de rapport
  fail-closed ; wrappers d'outils exécutés sans shell avec arguments en liste,
  clé locale remplacée par un placeholder non versionné et flags incomplets
  rejetés explicitement ; cache de décisions auto du gate borné et à TTL court,
  clé cible normalisée/empreinte d'action/`policy_version`/epoch, invalidé sur
  changement de politique, scope, mandat, graphe ou feedback, recalcul
  fail-closed sur entrée corrompue ou cache indisponible ; gate durci selon
  ADR-0001/0002/0004 : scope puis intégrité du ledger puis refus hard-deny
  (`DOS`, `DATA_DESTRUCTION`, `SUPPLY_CHAIN`) avant toute autorisation humaine,
  overrides manuels legacy sans effet, grant sans scope refusé, approbations
  expirées ou rejouées bloquantes ; module de mandat signé HMAC-SHA256
  (`scripts/lib/mandate.py`) avec JSON canonique, clé locale
  `~/.pentx/mandate.key` (`0600`, `pentx mandate init`), vérification
  signature/expiration avec skew 60 s/`policy_hash`/liaison mission-mandat-nonce,
  erreurs typées et `plan_hash` limité à l'audit ; ledger d'approbations v2
  versionné/hash-chaîné avec champs canoniques (`issued_at`, `decision`,
  `use_limit`, `used_count`, `revoked_at`), refus strict du v1 en lecture et
  migration explicite validée/atomique avec sauvegarde `.v1.bak` ; nouveau
  `scope_resolver.py` avec modes par root (`active`, `passive`, `contextual`,
  `out`), IDNA 2008, IPv4/IPv6/CIDR, CNAME/CDN vhost, exclusions,
  wildcard explicite, pinning DNS/anti-rebinding et empreinte de décision,
  attestation ephemeral Tier 3 à deux signaux dans
  `scripts/lib/ephemeral_attestation.py` (racine `ephemeral: true` du mandat
  plus label/tag machine, TXT DNS ou header HTTP lié au nonce du mandat,
  expiration bornée par le TTL d'attestation et l'expiration du mandat,
  résultat `Auto-Approved-Ephemeral` journalisé dans la décision de scope),
  façade `scope_context.py` compatible, intégration `run_context.py` et
  `risk_gate.py` (dont autorisation contextuelle et propagation des labels) ;
  S1-5 : mandat vérifié à chaque décision du gate et propagé à la mission et à
  la CLI, absence explicite `--gate-absent`/`GateAbsent` auditée, suppression
  des contournements legacy, CLI `mandate create --interactive|--answers-file`,
  `status`, `amendments`, `history`, `approve`/`reject` et propositions
  d'extension/tier/budget/exclusion, questionnaire interactif 4 phases avec
  fiche récapitulative, amendements dynamiques re-signés avec nouveau nonce et
  historique signé (Co-Pilot avec approbation opérateur ; Auto-Pilot limité aux
  extensions in-root, tiers 0–3 et budgets +20 %), propositions automatiques
  depuis les découvertes de mission et notices opérateur ; S2-1 :
  `scripts/lib/risk_budget.py` (réservations/règlements/consommation
  atomiques, TTL, concurrence, budget destructif, score de détection, ledger
  JSONL hash-chaîné `0600` fail-closed, reprise/expiration/invalidation),
  estimation `RiskManager.estimate_budget`, intégration `RiskGate` avec
  consommation avant toute autorisation (cache, humain, Tier 3 éphémère,
  high-risk), `PLAN` exempté, persistance du score via `record_feedback` et
  refus fail-closed sur dépassement ou intégrité ; S2-2 :
  `scripts/lib/baseline_calibration.py` (calibration `GET`/`HEAD` à bas débit,
  plafond 300 s par défaut configurable dans `gate_policy.json`, timeout borné
  au temps restant, annulation et fallback déterministe 1 requête/seconde,
  concurrence 1), `RiskGate.apply_calibration()` fail-closed avec invalidation
  du cache, epoch et audit, exécution avant les actions actives puis
  persistance dans `state.json`/`execution.json` et section dédiée du résumé de
  mission ; S2-3 : `scripts/lib/detection_score.py` (signaux `429`/`403`/`503`,
  WAF/challenge, latence et reset de connexion, poids versionnés `1.0`, score
  normalisé `[0, 1]`, réduction immédiate du débit et augmentation progressive
  après fenêtre stable), intégration `RiskGate.record_feedback()` persistée et
  auditée, détection des resets dans `ResistanceSignal`/`ActionExecutor`,
  observations de résistance et brouillon d'événement `budget_signal` compatible
  AssetGraph exposés par la mission et le résumé, configuration
  `detection_score` dans `gate_policy.json` ; S2-4 :
  `scripts/lib/circuit_breaker.py` (états `closed`/`open`/`half_open`/
  `suspended`/`stopped`, cooldown, résistance `429`/`503` soutenue, sonde
  unique, seuils 80 %/100 %, persistance atomique `0600` et restauration
  stricte par branche), intégration `RiskGate` (cache contourné hors `closed`,
  sonde de récupération limitée au plafond de score via
  `RiskBudget.allow_detection_recovery`, isolement des branches, reprise
  opérateur), `MissionController` (suspension/arrêt, notices, re-planification,
  reprise, état persistant) et section `Circuit Breaker & Suspension` du
  rapport échappée ; S2-5 : `scripts/lib/planner.py` (politique versionnée
  `1.0`, coût déterministe base/tier/requêtes/destructif/résistance, valeur
  attendue et confiance minimale par action, filtrage confiance/capacité/
  budget/intégrité, tri par phase puis valeur/risque/coût, alternatives
  motivées, rationale et fallback dégradé sous budget), intégration
  `MissionController` (statut budget/détection du gate, exceptions
  fail-closed) et `MissionTrace` (plan complet dans les décisions) ; S3-1 :
  `scripts/lib/destruction_policy.py` et `config/destruction_policy.json`
  (profils versionnés des 21 actions, `authorization_tier` 0–3, réversibilité,
  blast radius, compensation, thèmes autorisés, validation stricte
  default-deny et `policy_hash`) ; S3-2 :
  `scripts/lib/destructive_window.py` (fenêtres HMAC-SHA256 à séparation de
  domaine liées mandat/nonce/politique/thème/cibles/actions/tier/temps/usage,
  limites mandat et politique, stockage JSONL hash-chaîné `0600` verrouillé
  sans symlink, consommation atomique unique, refus rejeu/dépassement/
  révocation/corruption, métadonnées d'audit sans signature), intégration
  `RiskGate` avant hard-deny et budget (source `signed_window`, label
  `Signed-Window`) et CLI `pentx mandate window issue|status|revoke` ; S3-3 :
  `scripts/lib/destructive_gate.py` (demande canonique `pentx.destructive-batch.v1`
  liée au mandat, nonce, politique, thème, cibles et actions, limites
  d'actions/cibles, refus wildcard/doublon/cible non résolue ou hors scope,
  thème mixte, compensation manquante et hash altéré, approbation unique
  `bth_<batch_id>` liée au hash canonique et à l'audit, décisions
  opérateur, suspension de la seule branche affectée via
  `BranchCircuitBreaker.suspend()`, vérification individuelle de chaque action
  par fenêtre signée ou attestation ephemeral à deux signaux, consommation
  atomique unique, simulation sans consommation ni reprise, et reprise
  uniquement après autorisation complète) ; S3-4 :
  `scripts/lib/compensation.py` (plans et profils validés strictement,
  capture d'état avant exécution, restauration et vérification bornées par
  timeout, idempotence et cache de résultats, journalisation avant/après,
  notification et suspension de branche sur échec `Compensation-Failed`,
  simulation avec adaptateur no-op), intégration `ActionExecutor` (refus des
  actions Tier 2/3 sans plan valide avant exécution, liaison du hash de plan
  dans les décisions `RiskGate`, séquence capture → action → compensation →
  règlement, statut `Compensation-Failed` bloquant, arrêt en mode simulation),
  `DestructiveBatchGate` (plans de compensation optionnels par action et hash
  lié à la décision) et `action_journal` (événements de compensation
  hash-chaînés validés) ; S3-5 :
  `BranchCircuitBreaker` et `RiskGate` étendus avec raisons typées
  (`scope_extension`, `scope_changed`, `tier_escalation`, `destructive_batch`,
  `budget_suspended_80`, `mandate_changed`, `policy_changed`,
  `compensation_failed`, `signed_window_missing`, `signed_window_invalid`),
  portée/horodatage/action requise persistés, normalisation des alias legacy,
  détection des changements de mandat/politique, suspension sur fenêtre signée
  absente/invalide, mission (notices et reprise explicite après gate, mandat et
  ledger), et section rapport avec raison typée, portée, horodatage et action
  requise ; clôture S3 : `ActionResult.outcome` et
  `to_dict()["outcome"]` canoniques (`Executed`, `Compensated`, `Simulated`,
  `Suspended`, `Denied`, `Compensation-Failed`), dérivation déterministe des
  entrées d'historique legacy, section `## Action Outcomes` et timeline OODA du
  résumé Mission Control ; revue sécurité sans primitive d'exécution dangereuse
  dans les modules de destruction, risque résiduel R-21 du thread daemon de
  compensation documenté, et démo contrôlée hermétique en cinq scénarios ;
  S4a-1 à S4a-3 : AssetGraph event-sourced avec événements hash-chaînés,
  snapshots SQLite/replay et loader fail-closed, ingestion découverte/scan/vuln
  et corrélation multi-niveaux, cycle de vie graphe dans la mission et
  rapports ; S4a-4 : confiance noisy-OR versionnée avec déduplication
  source/artefact, plafond de famille, fraîcheur, pénalité de conflit et seuils
  `min_confidence`, invalidation des faits stale et des décisions dépendantes
  sur changement de politique/scope/mandat/preuve, réconciliation et replay
  graphe, tests `test_confidence.py`/`test_graph_ingest.py`/`test_planner.py` ;
  S4a-5 : benchmark synthétique `benchmark_graph.py`, budgets CI/Termux
  `lib/graph_performance.py`, cache de coûts planner borné et invalidable, mode
  dégradé explicite dans la mission et le rapport, exports graphe atomiques
  `0600` scannés contre les secrets, tests `test_graph_performance.py` et
  `test_graph_benchmark.py`, fusionnés via PR #47 ; S5-1 :
  `scripts/lib/business_impact.py` et `config/cost_models.json` (modèles locaux
  versionnés, priorité `Operator-Provided` puis `Model-Based-Estimate` puis
  `Not-Quantified`, fourchettes et unités préservées, cache invalidable et
  résolution en lecture seule), intégration planner optionnelle avec trace
  `impact_weighting` dans le rationale v1.2 et fallback dégradé
  `cost_unavailable`, tests `test_business_impact.py` et
  `test_degraded_fallback.py` ; S5-1 fusionné dans `feat/s5-business-ux` via
  PR #54 (`15c7347`) ; S5-2 : `report_gen.py` et `mission_report.py` génèrent
  `exec-summary.html` (A4 une page, CSS inline, sans JavaScript/ressource
  externe) et `exec-summary.md` avec contexte mission optionnel, scope/
  autorisation/mandat, statuts et outcomes distincts, labels/fourchettes
  d'impact, incertitudes/conflits, mode dégradé, trous de données, hypothèses et
  limites, échappement/rédaction et downgrade `Confirmed` sans preuve ;
  `write_summary()` régénère le résumé compact sans dupliquer Mission Control ;
  tests `test_report_gen.py`/`test_mission_report.py` ; S5-2 fusionné dans
  `feat/s5-business-ux` via PR #55 (`f2bb154`) ; S5-3 : `observation_service.py`
  (DTO déterministe lecture seule, mode/plan/alternatives, budget/détection/
  breaker/graphe, findings avec preuve rejouable, heuristiques Phase 4
  `Suspected`, file approbations/suspensions, rapports allowlistés, intégrité),
  `observation_cli.py` (`pentx observe` texte/JSON/`--serve`),
  `observation_server.py` et `observation_ui/` (console locale loopback, jeton
  Bearer rotatif, `sessionStorage`, CSP/headers, rate limit), tests
  `test_observation_service.py` (19), `test_observation_cli.py` (8),
  `test_observation_server.py` (9) ; validation locale : 1097 tests OK,
  couverture 89,1 % (`observation_service.py` 88,4 %), `ruff`/`mypy` (61
  fichiers)/`bandit -lll`/`compileall`, `node --check`, benchmark planner et CLI
  skill-packs OK ; S5-3 fusionné dans `feat/s5-business-ux` via PR #56
  (`c351543`), CI verte (quality, tests Python 3.11–3.14, CodeQL) ; S5-4 :
  `autonomy_mode.py` (modes canoniques `co_pilot`/`auto_pilot`, ledger
  `mode-transitions.jsonl` hash-chaîné, parcours opérateur
  `prepare → analyze → commit` lié au hash et au mandat signé, rétrogradation
  automatique de sécurité), `notifications.py` (outbox durable
  `notifications.jsonl` hash-chaînée, accusés atomiques séparés,
  déduplication/conflits et rédaction), `mode_cli.py` (`pentx mode`,
  `pentx notifications`, acteurs agent rejetés), intégration `RiskGate`
  (mode effectif/avertissements/fallback et hooks de rétrogradation),
  `Mission` (approbation de plan selon mode effectif, notifications durables
  suspension/intégrité/compensation/budget épuisé), `ObservationService` et
  `observation_cli.py` (mode du ledger et section notifications), tests
  `test_autonomy_mode.py` (6), `test_notifications.py` (5) et tests
  gate/mission/observation adaptés ; validation locale : 1111 tests OK,
  couverture 88,6 %, `ruff`/`mypy` (62 fichiers)/`bandit -lll`/`compileall`/
  `node --check`, `pip-audit`, benchmark planner/graphe et CLI skill-packs OK.
- Limites runtime explicites (S5-5) : un seul agent et une seule branche de
  mission (`branch_id` par défaut `main`) ; suspension, budget et circuit
  breaker sont des contrôles de sûreté/isolation, pas une orchestration
  multi-agent/multi-branche. `--swarm` et `--obscura` sont indisponibles et
  rejetés explicitement (code 2). Les heuristiques Phase 4 restent `Suspected`
  et tout `Confirmed` sans preuve rejouable valide est rétrogradé.
- `main` : `4136d0a`, jalons S0 (PR [#20](https://github.com/BrigadeXFantome/shadow-hunter/pull/20), `a1df4e7`, tag `pentx-autonomy-s0`), S3 (PR [#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40), tag `pentx-autonomy-s3`) et S5 (PR [#62](https://github.com/BrigadeXFantome/shadow-hunter/pull/62), `66a2416`, tag `pentx-autonomy-s5`) fusionnés ; S1, S2 et le durcissement S3 sont inclus dans la promotion S3. S4a-1 à S4a-5 sont fusionnés dans `feat/pentx-autonomy` (S4a-5 via PR #47 `1816fba`) ; S4b-1 à S4b-5 sont fusionnés via PR #48 à #52 (S4b-5 `7f0b983`), Sprints 4a et 4b `done` ; les tâches du Sprint 5 (`done`) et les lots C1–C3 (`done`) sont fusionnés dans `feat/s5-business-ux` via PR #54 (`15c7347`), #55 (`f2bb154`), #56 (`c351543`), #57 (`ba21b61`), #58 (`eacdaf8`), #59 (`206ee69`), #60 (`ca83cc1`) et #61 (`63fd5af`) et promus via PR #62. C4 (`pentx command`) est fusionné dans `main` via PR #63 (`44c34cb`), D4 via PR #64 (`1819bca`), D6 via PR #65 (`c8c7869`), D1a via PR #66 (`517f34b`), D1b via PR #67 (`9f55d68`), clôture D1 via PR #68 (`006f83b`), D2a via PR #69 (`7746dad`) et D2b-1 via PR #70 (`3e5eba3`) et D2b-2 via PR #71 (`4136d0a`) ; D1 et D2 sont terminés (D2c différé).
- CI : quality gate, couverture, audit de dépendances et CodeQL actifs sur
  les PR de sprint et de programme ; la couverture des modules de sûreté inclut
  `lib/mandate.py`, `lib/scope_resolver.py`,
  `lib/ephemeral_attestation.py`, `lib/mandate_evolution.py`,
  `lib/mandate_wizard.py`, `lib/risk_budget.py`,
  `lib/destruction_policy.py`, `lib/baseline_calibration.py`,
  `lib/detection_score.py`, `lib/circuit_breaker.py`,
  `lib/destructive_window.py`, `lib/destructive_gate.py`,
  `lib/compensation.py`, `lib/confidence.py` et `lib/graph_ingest.py`.

## Décisions prises

| Date | Décision | Référence |
|---|---|---|
| 2026-12-15 | Doctrine Mandat + Risk Budget + Delta | ADR-0001, ADR-0003, ADR-0005 |
| 2026-12-15 | Co-Pilot par défaut, Auto-Pilot opt-in | ADR-0009 |
| 2026-12-15 | Scope fail-closed, CNAME/CDN vhost, deux signaux ephemeral | ADR-0002 |
| 2026-12-15 | Tiers 0–3, fenêtres signées, compensation, suspension de branche | ADR-0004 |
| 2026-12-15 | AssetGraph custom + event sourcing + SQLite | ADR-0005 |
| 2026-12-15 | Coût dynamique, goal selectors, alternatives | ADR-0006 |
| 2026-12-15 | Confiance noisy-OR + fraîcheur + conflits | ADR-0007 |
| 2026-12-15 | Impact business hybride, labels et fourchettes | ADR-0008 |
| 2026-12-15 | Preuves rejouables, statuts explicites, redaction | ADR-0010 |
| 2026-12-15 | WAL hash-chain, snapshots, recovery | ADR-0011 |
| 2026-12-15 | Performance CI/Termux et fallback dégradé | ADR-0012 |
| 2026-12-15 | Branche programme + branches sprint + portes S0/S3/S5 | Plan |
| 2026-12-15 | Docs sous `agent/skills/pentx/docs/`, méta-docs racine | Plan |
| 2026-12-15 | ADR/design EN, plan/résumés FR, méta-docs racine EN | Plan |
| 2026-12-25 | Contrats runtime partagés, service de commandes, registre modules et bindings inclus dans la porte S5 | ADR-0013 |
| 2026-12-26 | Runner de compensation borné, allowlist, opt-in in-process explicite, simulation `noop` subprocess et câblage contrôleur fail-closed | ADR-0014 |
| 2026-12-26 | Contrat unique de configuration rétention/compaction, valeurs par défaut sans purge automatique, snapshot SQLite v2, migration explicite et audit de rétention | ADR-0015 |
| 2026-12-29 | Vérification des hashes déclarés à l'écriture des preuves, rafraîchissement PoC idempotent et provenance de redaction complète | ADR-0016 |
| 2026-12-27 | D3 validé et scindé en D3a–D3d : 7 modules exclus en périmètre avec `pentx_common.py` séparé, job/rapport de couverture dédié avec planchers explicites puis réintégration progressive sans abaisser cœur 85 %/sûreté 90 %, lab loopback automatisé et cible réelle manuelle autorisée, seams de test acceptés et correctifs sécurité isolés, smoke opt-in et soak 4 h manuel/nightly | [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md) |
| 2026-12-30 | D5 docs-only (fusionné via PR #94, `ff11141`) : cadre et matrice décision/perf, ADR-0018 Accepté, ADR-0019 à ADR-0024 Proposés, résumés FR et alignement documentaire ; E2a implémenté sur branche en revue, autres E1–E4 non engagés, D2c différé | ADR-0018 à ADR-0024 |
| 2026-12-31 | E3a.2 backend conteneur isolé fusionné via PR #98 (`b4a6075`) : `isolated-container`, runtime rootless approuvé/vérifié, image épinglée par digest, autorité/lease, limites, preuves rédigées, nettoyage fail-closed ; `remote` différé | ADR-0021, ADR-0025 |
| 2027-01-01 | E3a.3 relais proxy loopback épinglé par checksum, préflight et CI conteneur fusionné via PR #99 (`72cc4c5`) | ADR-0020, ADR-0025 |
| 2027-01-01 | Alignement documentaire Projet-Shadow (docs-only, branche `docs/align-projet-shadow-baseline`, en attente de validation) : ADR-0026 (marque `Projet-Shadow`/slug `projet-shadow`, runtime `pentx` stable) et ADR-0027 (monorepo modulaire en place), index/résumés FR et resynchronisation sur `main` à `72cc4c5` ; aucun code, `dev-env` ou réglage GitHub | ADR-0026, ADR-0027 |
| 2027-01-02 | PR #100 (`e02c3ef`) fusionne l'alignement de la base Projet-Shadow : ADR-0026/0027 Acceptés, découplage des dépendances et renommage de la configuration racine en `projet-shadow.jsonc` | ADR-0026, ADR-0027 |
| 2027-01-02 | PR #101 (`2d535a9`) met à jour l'URL de clone ; PR #102 (`86f0e64`) ajoute `requirements.lock` épinglé par hashes ; PR #103 (`46bb47c`) fait consommer ce verrou par `install.sh` et la CI ; PR #104 (`fbe82b9`) stabilise les fixtures AF_UNIX sous `TMPDIR` long sans changer la limite runtime de 103 octets | Installation, CI |
| 2027-01-02 | Lot documentaire `docs/align-status-and-adrs` : réalignement de l'état courant sur `main` à `fbe82b9` (PR #104), ratification des ADR-0019/0020/0021/0025 en Acceptés ; ADR-0022/0023/0024 laissés Proposés, non implémentés et différés (E3b/E1/E4) | ADR-0019, ADR-0020, ADR-0021, ADR-0025 |

## Blocages

- Aucun blocage technique. Lors de la validation locale de D2b-2, `ruff` était
  indisponible et `mypy` échouait sur une erreur d'environnement interne ; les
  autres validations (`unittest`, `coverage`, `compileall`, `pyflakes`,
  `test_docs_consistency`, `git diff --check`) ont été exécutées localement et la
  CI PR #71 7/7 (quality/mypy, CodeQL, analyze, Python 3.11–3.14) reste la
  référence. Point de vigilance non bloquant : surveiller la marge du benchmark
  graphe CI en Python 3.12 après D4 ; `benchmark_graph.py` reste à reconfirmer
  sur appareil au repos pour D2b-2 (échec p95 load+plan sous throttling, reproduit
  sur la base `3e5eba3`).

## D5 (fusionné), E2a/E2b/E3a (fusionnés, ADR acceptés) et E3b/E1/E4 (propositions non implémentées)

D5 est un lot **docs-only fusionné** dans `main` via PR #94 (`ff11141`), basé
sur l'état Option A (`8bc510e`, PR #93). [ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md)
est Accepté. E2a est fusionné via PR #95 (`773ad50`), E2b via PR #96
(`9533a92`), E3a.0/E3a.1 via PR #97 (`ef78b36`), E3a.2 via PR #98 (`b4a6075`)
et E3a.3 via PR #99 (`72cc4c5`). Les ADR-0019, ADR-0020, ADR-0021 et
ADR-0025 sont **Acceptés** (ratifiés dans `docs/align-status-and-adrs`) ; les
ADR-0022 (E3b), ADR-0023 (E1) et ADR-0024 (E4) restent **Proposés**, non
implémentés et différés. E3a.0/E3a.1 livrent
[ADR-0025](../adr/0025-adaptive-execution-profiles.md), son résumé, le backend
local borné `local-process-group` avec assurance `non-sandboxed`, la sonde de
capacités sans effet de bord, la sélection persistée au démarrage de mission et
la CLI `--execution-profile`. E3a.2 ajoute le backend conteneur isolé
`isolated-container` avec vérification runtime rootless/cgroup v2/seccomp/
AppArmor-SELinux, image épinglée par digest, autorité/lease corrélés, limites
bornées, rédaction des sorties/preuves, nettoyage fail-closed et réconciliation
des orphelins. E3a.3 ajoute le relais proxy loopback épinglé par checksum, le
préflight et la CI conteneur. `remote` reste différé. E3b, E1 et E4 ne sont ni
planifiés, ni engagés, ni inclus dans S5. Toute implémentation supplémentaire
exige la validation explicite d'un lot séparé. Les ADR-0026 et ADR-0027 sont
Acceptés et fusionnés via PR #100 (`e02c3ef`) ; PR #101 (`2d535a9`), PR #102
(`86f0e64`), PR #103 (`46bb47c`) et PR #104 (`fbe82b9`) mettent à jour l'URL de
clone, le verrou de dépendances runtime, sa consommation par `install.sh`/CI et
les fixtures AF_UNIX sous `TMPDIR` long. `main` est à `fbe82b9` (PR #104).
D2c reste différé ; les budgets ADR-0012 restent inchangés.

| ID | Proposition | Notes et cible |
|---|---|---|
| D5 | Cadre architectural, matrice décision/perf et ADR des adaptations post-D4 | Docs-only fusionné via PR #94 (`ff11141`) : ADR-0018 Accepté ; ADR-0019/0020/0021/0025 ratifiés Acceptés, ADR-0022/0023/0024 Proposés non implémentés et différés ; aucun import AGPL, aucune dépendance, aucun code runtime ; D2c différé. |
| E2a | Scope évolutif versionné et `scope.propose` | **Fusionné via PR #95 (`773ad50`)**, [ADR-0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md) Accepté, R-22 : preuve/justification obligatoires, auto-inclusion limitée au mandat initial signé, approbation opérateur asynchrone pour tout élargissement, denylists/zones interdites rejetées fail-closed, versions immuables et CAS, rollback audité, intégration gate/mission/run-context/action, API/CLI, hors chemin chaud (gate p95 < 20 ms). |
| E2b | Proxy trafic obligatoire et preuves réseau rejouables | **Fusionné via PR #96 (`9533a92`)**, [ADR-0020](../adr/0020-mandatory-traffic-proxy-and-replayable-evidence.md) Accepté, R-23 : proxy local-first zéro-config et preuves réseau rejouables ; échec fermé sur contournement/indisponibilité/preuve invalide, budgets ADR-0012 inchangés. |
| E3a | Contrat d'exécution sandboxée shell/Kali et profils adaptatifs | **E3a.0/E3a.1 fusionnés via PR #97 (`ef78b36`), E3a.2 via PR #98 (`b4a6075`) et E3a.3 via PR #99 (`72cc4c5`)** ; [ADR-0021](../adr/0021-sandboxed-shell-kali-execution-contract.md) et [ADR-0025](../adr/0025-adaptive-execution-profiles.md) Acceptés : E3a.1 (backend local borné `local-process-group`, assurance `non-sandboxed`, sonde sans effet de bord, sélection persistée, `--execution-profile`) ; E3a.2 ajoute `isolated-container` (runtime rootless approuvé/vérifié, image épinglée, autorité/lease, limites, preuves rédigées, nettoyage fail-closed) ; E3a.3 ajoute le relais proxy loopback épinglé par checksum, le préflight et la CI conteneur ; R-24/R-28. `remote` reste différé ; aucun repli hôte silencieux pour `isolated`. |
| E3b | Outils/skills/MCP dynamiques en deux temps | **Proposé — non implémenté / différé**, [ADR-0022](../adr/0022-two-stage-dynamic-tools-skills-mcp-promotion.md), R-25. `tool.propose` en sandbox uniquement, puis analyse statique/validation/approbation explicite liée aux hashes avant promotion déclarative dans `ModuleRegistry` via handlers revus. |
| E1 | Planificateur événementiel persistant | **Proposé — non implémenté / différé**, cible [ADR-0023](../adr/0023-persistent-event-driven-planner.md), R-26. État/événements durables versionnés, replay déterministe, intention avant dispatch, replay sans réseau/outil, corruption fail-closed, p95 planner < 100 ms et budgets graphe inchangés. |
| E4 | Orchestration hiérarchique bornée | **Proposé — non implémenté / différé**, cible [ADR-0024](../adr/0024-bounded-hierarchical-orchestration.md), R-26/R-18. Plafonds de profondeur/fan-out/nœuds/concurrence/leases/timeouts/budgets, chaque action gatée et auditée, aucun swarm. |

Détails, invariants, tests futurs et références de risques dans les ADR
ci-dessus, [backlog](backlog.md), [acceptance-criteria](acceptance-criteria.md),
[risks](risks.md) et [implementation-plan](implementation-plan.md).

## Prochaines actions

1. D1 est clôturé (D1a PR #66 `517f34b`, D1b PR #67 `9f55d68`, clôture PR #68
   `006f83b`, ADR-0014) et D2 est terminé : D2a PR #69 (`7746dad`), D2b-1 PR
   #70 (`3e5eba3`), D2b-2 PR #71 (`4136d0a`) ; D2c est différé.
2. D3a–D3d sont fusionnés : D3a (PR #73), D3b (PR #74), D3c job/rapport dédié
   (PR #75 `ba699e2`) et D3d (PR #76 `3414ded`). Les défauts D3b sont corrigés
   par PR #77, #79, #80 et #81, et la validation quasi-réelle loopback est
   disponible via PR #78 ; D3b, D3d et D3c sont clôturés. La réintégration
   progressive D3c est terminée (`owscan_wrapper.py` fusionné via PR #83
   `0a31a83`, `tool_manager.py` fusionné via PR #84 `61b8834`,
   `pentx_common.py` fusionné via PR #85 `32f3015`, `phase_scan.py` fusionné
   via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`,
   `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module
   `phase_vuln.py` fusionné via PR #89 `5f1df3d`, cœur 87,3 %, sûreté 93,4 %,
   `omit` vide). Ne jamais abaisser les seuils cœur `>= 85 %` et sûreté `>= 90 %`.
3. Lots 1 à 3 fusionnés dans `main` : PR #90 (`1ccf40d`), PR #91 (`3775e23`),
   PR #92 (`c349a54`) ; Option A fusionnée via PR #93 (`8bc510e`). D5 est
   fusionné via PR #94 (`ff11141`). `main` est à `fbe82b9` (PR #104,
   2027-01-02) après PR #100 (`e02c3ef`), PR #101 (`2d535a9`), PR #102
   (`86f0e64`), PR #103 (`46bb47c`) et PR #104 (`fbe82b9`).
4. D5 est fusionné (PR #94 `ff11141`, docs-only : ADR-0018 Accepté). E2a
   (PR #95 `773ad50`), E2b (PR #96 `9533a92`), E3a.0/E3a.1 (PR #97 `ef78b36`),
   E3a.2 (PR #98 `b4a6075`) et E3a.3 (PR #99 `72cc4c5`) sont fusionnés ; les
   ADR-0019, ADR-0020, ADR-0021 et ADR-0025 sont ratifiés Acceptés dans
   `docs/align-status-and-adrs`. Les ADR-0022 (E3b), ADR-0023 (E1) et
   ADR-0024 (E4) restent Proposés, non implémentés et différés ; E3b, E1 et E4
   restent non engagés et nécessitent chacun une validation séparée. ADR-0026
   et ADR-0027 sont Acceptés et fusionnés via PR #100 (`e02c3ef`). D2c et
   `remote` restent différés. Suivre la marge du benchmark graphe CI après D4.

## Journal

Les entrées ci-dessous sont datées et conservées comme historique ; les mentions
« en attente de revue » décrivent l'état à leur date et ne sont pas le statut
courant, qui fait foi dans « État courant ».

| Date | Événement |
|---|---|
| 2026-12-15 | Création des branches programme et docs |
| 2026-12-15 | Rédaction VISION, GLOSSARY, 12 ADR, plan, design, dev, ops |
| 2026-12-15 | Alignement AGENTS/README/SKILL et trigger CI |
| 2026-12-15 | Validation locale des liens et des schémas JSON |
| 2026-12-15 | Commits logiques, push des branches programme et docs |
| 2026-12-15 | Ouverture de la PR #7 (docs → programme) |
| 2026-12-15 | CI PR #7 verte (Python 3.11–3.14) |
| 2026-12-15 | Merge PR #7 et checkpoint Phase 0 |
| 2026-12-15 | Création de `feat/s0-fondations` ; démarrage S0-7 |
| 2026-12-15 | S0-7 : quality gate, CodeQL, annotations mypy, correctifs lint |
| 2026-12-15 | Validations locales S0-7 : 215 tests, mypy, bandit, coverage, pip-audit |
| 2026-12-15 | PR #8 (S0-7 → sprint) et PR #9 (sprint → programme) mergées ; CodeQL/TLS corrigés |
| 2026-12-15 | S0-1 : journal d’actions hash-chaîné, replay, verrou, queue tronquée |
| 2026-12-15 | S0-1 : 237 tests verts, action_journal 99 %, mypy 34 fichiers, revue en cours |
| 2026-12-15 | PR #10 (S0-1 → sprint) mergée ; CI verte (3.11–3.14, quality, CodeQL) |
| 2026-12-15 | PR #11 (sprint → programme) ouverte pour S0-1 |
| 2026-12-15 | S0-4 : scope fail-closed, IDNA, IPv6/CIDR, CNAME/CDN, DNS pinning, journalisation |
| 2026-12-15 | S0-4 : 261 tests verts, scope_context 98 %, mypy 34 fichiers, bandit/coverage OK |
| 2026-12-15 | PR #12 (S0-4 → sprint) ouverte |
| 2026-12-15 | PR #12 (S0-4 → sprint) mergée ; S0-4 terminé |
| 2026-12-15 | S0-2 : ledger fail-closed (TTL, consommation, révocation, hash-chain, mandat/empreinte) et gate/API/mission durcis |
| 2026-12-15 | S0-2 : 280 tests verts, mypy 34 fichiers, bandit OK, safety 93,3 %, coverage 86,0 %, revue en cours |
| 2026-12-15 | PR #13 (S0-2 → sprint) mergée ; S0-2 terminé |
| 2026-12-15 | S0-3 : auth API Bearer token `~/.pentx/token` 0600, `pentx auth init`/`--rotate`, comparaison constante, tokens jamais loggés, bind loopback |
| 2026-12-15 | S0-3 : 292 tests verts, mypy 34 fichiers, bandit OK, safety 93,3 %, coverage 86,1 %, revue en cours |
| 2026-12-15 | PR #14 (S0-3 → sprint) mergée ; S0-3 terminé |
| 2026-12-16 | S0-5 : artefacts content-addressed 0600, statuts explicites, downgrade `Suspected`, redaction persistée/rendue, HTML échappé, scan fail-closed, résumé exécutif avec impacts |
| 2026-12-16 | S0-5 : 303 tests verts, mypy 34 fichiers, bandit OK, pip-audit sans vulnérabilité, safety 93,3 %, coverage 85,4 %, benchmark planner et CLI skill-packs OK, revue en cours |
| 2026-12-16 | PR #15 (S0-5 → sprint) mergée ; S0-5 terminé ; branche `feat/s0-6-security-hygiene` créée |
| 2026-12-16 | S0-6 : `run_cmd` et wrappers sans shell, arguments en liste, `shutil.which`, clé API remplacée par placeholder, flags `--swarm`/`--obscura` rejetés explicitement |
| 2026-12-16 | S0-6 : 315 tests verts, tests d'injection de commande, mypy 34 fichiers, bandit HIGH OK, safety 93,3 %, coverage 85,4 %, revue en cours |
| 2026-12-16 | PR #16 (S0-6 → sprint) mergée ; S0-6 terminé ; branche `feat/s0-8-gate-cache` créée |
| 2026-12-16 | S0-8 : cache de décisions auto par cible/action/`policy_version`/epoch, TTL borné, invalidation politique/scope/mandat/graphe/feedback, recalcul fail-closed sur cache corrompu ou indisponible |
| 2026-12-16 | S0-8 : 335 tests verts, mypy 34 fichiers, bandit HIGH OK, safety 93,3 %, coverage 86,0 %, benchmark planner et CLI skill-packs OK, revue en cours |
| 2026-12-16 | PR #17 (S0-8 → sprint) mergée ; S0-8 terminé ; branche `test/refactor-doctrine` créée |
| 2026-12-16 | S0-T : tests d'invariants d'abord (hard-deny non autorisable, scope avant hard-deny, grant vide fail-closed, expiration bloquante), gate réordonné et anciens tests adaptés avec références ADR-0001/0002/0004 |
| 2026-12-16 | S0-T : 338 tests verts, mypy 34 fichiers, bandit HIGH OK, safety 93,4 %, coverage 86,0 %, benchmark planner et CLI skill-packs OK, revue en cours |
| 2026-12-16 | PR #18 (S0-T → sprint) mergée ; S0-T terminé ; Sprint 0 complet |
| 2026-12-16 | PR #19 (gate S0 → programme) mergée ; PR #20 (programme → `main`) mergée ; tag `pentx-autonomy-s0` créé et poussé |
| 2026-12-16 | Création de `feat/s1-scope-mandate` et `feat/s1-mandate-module` ; démarrage S1-1 |
| 2026-12-16 | S1-1 : `lib/mandate.py` (JSON canonique, HMAC-SHA256 temps constant, validation stricte, expiration/skew, policy hash, liaison nonce/mandat/mission), clé `~/.pentx/mandate.key` `0600`, `pentx mandate init`/`--rotate`, erreurs typées |
| 2026-12-16 | S1-1 : 382 tests verts, mandate 92,0 %, safety 93,1 %, coverage 86,3 %, mypy 35 fichiers, bandit HIGH OK, benchmark planner et CLI skill-packs OK, revue en cours |
| 2026-12-16 | S1-1 : PR #21 ouverte puis fusionnée dans `feat/s1-scope-mandate` (`d278418`) ; alerte CodeQL chmod corrigée ; branche `feat/s1-mandate-module` supprimée ; création de `feat/s1-ledger-v2` |
| 2026-12-16 | S1-2 : ledger v2 versionné/hash-chaîné (`schema_version: 2`, champs canoniques `issued_at`/`decision`/`use_limit`/`used_count`/`revoked_at`), rejet strict v1, migration explicite validée/atomique avec sauvegarde `.v1.bak`, compatibilité API/CLI/gate |
| 2026-12-16 | S1-2 : 388 tests verts, approvals 83,6 %, safety 91,6 %, coverage 86,1 %, mypy 35 fichiers, bandit HIGH OK, compileall/benchmark planner/CLI skill-packs OK, revue en cours |
| 2026-12-16 | S1-2 : PR #22 fusionnée dans `feat/s1-scope-mandate` (`a8e9f2b`) ; branche `feat/s1-ledger-v2` supprimée ; création de `feat/s1-scope-resolver` |
| 2026-12-16 | S1-3 : `scope_resolver.py` (modes par root, IDNA 2008, IPv4/IPv6/CIDR, CNAME/CDN vhost, exclusions, pinning/anti-rebinding, empreinte), façade `scope_context.py`, intégrations `run_context.py`/`risk_gate.py` |
| 2026-12-16 | S1-3 : 404 tests verts, scope_resolver 92,7 %, scope_context 98,8 %, safety 91,4 %, coverage 86,3 %, mypy 36 fichiers, bandit HIGH OK, compileall/benchmark planner/CLI skill-packs OK, revue en cours |
| 2026-12-16 | S1-3 : PR #23 fusionnée dans `feat/s1-scope-mandate` (`1c520ca`) ; branche `feat/s1-scope-resolver` supprimée ; création de `feat/s1-ephemeral-attestation` |
| 2026-12-16 | S1-4 : `ephemeral_attestation.py` (deux signaux Tier 3 : racine `ephemeral: true` + label machine/TXT DNS/header HTTP lié au nonce et au TTL, expiration mandat/TTL, anti-rejeu de preuve, `Auto-Approved-Ephemeral`), intégration `scope_resolver.py`/`scope_context.py`/`risk_gate.py` |
| 2026-12-16 | S1-4 : 436 tests verts, ephemeral_attestation 97,7 %, scope_resolver 92,5 %, scope_context 98,8 %, safety 92,2 %, coverage 86,9 %, mypy 37 fichiers, bandit HIGH OK, compileall/benchmark planner/CLI skill-packs OK, revue en cours |
| 2026-12-17 | S1-4 : PR #24 fusionnée dans `feat/s1-scope-mandate` (`4c49daf`) ; branche `feat/s1-gate-cli-integration` créée pour S1-5 |
| 2026-12-17 | S1-5 : `mandate_evolution.py` (5 types d'amendements, auto-approbation bornée, re-signature nonce, historique signé, store `0600`), `mandate_wizard.py` (questionnaire 4 phases, fiche, `--answers-file`), gate/CLI/mission branchés, `--gate-absent` explicite, `pentx mandate create/status/amendments/history/approve/reject/propose-*` |
| 2026-12-17 | S1-5 : 473 tests verts, coverage 86,3 %, modules S1-5 evolution 92,4 %/wizard 95,0 %, safety 90,9 % avec ces modules, compileall/benchmark planner/CLI skill-packs/bandit HIGH/mypy `--no-native-parser` (39 fichiers) OK ; `ruff` non installé localement, à valider en CI |
| 2026-12-18 | S1-5 : CI PR #25 verte (Python 3.11–3.14, quality, CodeQL), fusionnée dans `feat/s1-scope-mandate` (`48b2a7b`) ; branche `feat/s1-gate-cli-integration` supprimée localement |
| 2026-12-18 | Sprint 1 clôturé : revue de sécurité de fin de sprint, statut et backlog mis à jour, préparation de la fusion `feat/s1-scope-mandate` → `feat/pentx-autonomy` |
| 2026-12-18 | S2-1 : `risk_budget.py` (réservations/règlements/consommation atomiques, TTL, concurrence, destructif, détection, ledger JSONL hash-chaîné `0600`), estimateur `RiskManager`, intégration `RiskGate` (cache, humain, Tier 3, high-risk, `PLAN` exempté, feedback persistant), tests de concurrence/intégration et schéma d'événements aligné |
| 2026-12-18 | S2-1 : 526 tests verts, coverage 86,7 %, safety modules 91,3 % (risk_budget 93,1 %), mypy 40 fichiers, bandit HIGH, coverage ciblée 90 % ; `ruff` à valider en CI |
| 2026-12-18 | S2-1 : PR #27 fusionnée dans `feat/pentx-autonomy` (`1213284`) ; branche `feat/s2-baseline-calibration` créée pour S2-2 |
| 2026-12-18 | S2-2 : `baseline_calibration.py` (sondes `GET`/`HEAD`, plafond 300 s configurable, bas débit, timeout borné, annulation, fallback 1 req/s concurrence 1), politique `gate_policy.json`, `RiskGate.apply_calibration` fail-closed avec cache/epoch/audit, exécution mission avant actions actives, persistance et rapport, fallback par défaut sans calibrateur |
| 2026-12-18 | S2-2 : 559 tests verts, coverage 87,1 %, safety modules 91,4 % (baseline_calibration 92,7 %), mypy 41 fichiers, bandit HIGH, compileall/benchmark planner/CLI skill-packs OK ; `ruff` à valider en CI ; PR [#28](https://github.com/BrigadeXFantome/shadow-hunter/pull/28) fusionnée dans `feat/pentx-autonomy` (`c8f7e06`) |
| 2026-12-18 | S2-3 : `detection_score.py` (signaux résistance, poids versionnés, score `[0, 1]`, réduction immédiate, stabilité avant augmentation), `gate_policy.json`, `RiskGate`/`ResistanceSignal`/`ActionExecutor`/mission/rapport et brouillon `budget_signal` AssetGraph |
| 2026-12-18 | S2-3 : 577 tests verts, coverage 87,2 %, safety modules 91,6 % (detection_score 95,7 %), mypy 42 fichiers, bandit HIGH, compileall OK ; `ruff` à valider en CI ; PR [#29](https://github.com/BrigadeXFantome/shadow-hunter/pull/29) ouverte vers `feat/pentx-autonomy` |
| 2026-12-18 | S2-4 : `circuit_breaker.py` (états, cooldown, résistance soutenue, sonde unique, 80 %/100 %, persistance `0600` stricte par branche), intégration `RiskGate` (cache, récupération budgétaire, reprise), mission/rapport et tests dédiés |
| 2026-12-18 | S2-4 : 603 tests verts, coverage 87,2 %, safety modules 91,5 % (circuit_breaker 90,2 %), mypy `--no-native-parser` 43 fichiers, bandit HIGH, compileall/benchmark planner/CLI skill-packs OK, audit runtime sans vulnérabilité ; `ruff` non installé localement, à valider en CI ; PR [#30](https://github.com/BrigadeXFantome/shadow-hunter/pull/30) ouverte vers `feat/pentx-autonomy` |
| 2026-12-19 | S2-5 : `planner.py` (politique versionnée, coût base/tier/requêtes/destructif/résistance, valeur et confiance par action, filtrage applicabilité/capacité/confiance/budget/intégrité, tri par phase puis valeur/risque/coût, alternatives, rationale, fallback dégradé sans contournement du budget), `MissionController` (statut budget/détection du gate) et `MissionTrace` (plan complet par décision) |
| 2026-12-19 | S2-5 : 619 tests verts, coverage 87,3 %, safety modules 91,5 %, planner 89,0 %, mypy `--no-native-parser` 43 fichiers, bandit HIGH, pyflakes OK, compileall/benchmark planner/CLI skill-packs OK ; `ruff` non installé localement, à valider en CI |
| 2026-12-19 | S2-5 : PR [#31](https://github.com/BrigadeXFantome/shadow-hunter/pull/31) ouverte vers `feat/pentx-autonomy` ; CI verte (tests Python 3.11–3.14, quality, CodeQL) |
| 2026-12-19 | S2-5 : PR #31 fusionnée par squash dans `feat/pentx-autonomy` (`105a67c`) ; branche `feat/s2-cost-planner` supprimée ; Sprint 2 clôturé |
| 2026-12-19 | Sprint 2 : statut, backlog, plan de sprint et documentation opérateur mis à jour ; 619 tests, couverture 87,3 %, safety 91,5 %, planner 89,0 % |
| 2026-12-19 | Sprint 3 : plan détaillé proposé (`sprint-3-destruction.md`) avec profils de destruction, fenêtres signées, batch, compensation, suspension de branche, ordre des PR, matrice ADR-0004 et porte S3 |
| 2026-12-19 | S3-1 : PR #33 fusionnée dans `feat/s3-destruction` (`2753167`) ; S3-2 : PR #34 fusionnée (`50da719`), correctif CodeQL intégré (`765d09a`) |
| 2026-12-19 | S3-3 : `destructive_gate.py`, `BranchCircuitBreaker.suspend()`, tests batch/fenêtre/ephemeral/suspension et couverture de sûreté ajoutée à la CI ; validation en cours |
| 2026-12-20 | S3-4 : `compensation.py`, événements de compensation dans `action_journal.py`, intégration `ActionExecutor`/`RiskGate`/`DestructiveBatchGate`/mission et couverture de sûreté ajoutée à la CI ; 798 tests verts, couverture 88,7 %, modules de sûreté 93,1 % (`compensation.py` 99,7 %) ; validation en cours |
| 2026-12-20 | S3-3 : PR [#35](https://github.com/BrigadeXFantome/shadow-hunter/pull/35) fusionnée dans `feat/s3-destruction` (`bb753be`) ; S3-4 : PR [#36](https://github.com/BrigadeXFantome/shadow-hunter/pull/36) fusionnée (`64a9aef`) ; correctif outils PR [#37](https://github.com/BrigadeXFantome/shadow-hunter/pull/37) (`983ed0b`) |
| 2026-12-20 | S3-5 : `BranchCircuitBreaker`/`RiskGate` étendus (raisons typées, portée, reprise explicite, détection mandat/politique/fenêtre, compensation, batch), mission/rapport et nouveau `test_branch_suspension.py` ; 813 tests verts, compileall/benchmark planner/CLI skill-packs OK ; `ruff`/mypy/bandit/coverage à valider en CI ; validation et PR en cours |
| 2026-12-20 | S3-5 : PR [#38](https://github.com/BrigadeXFantome/shadow-hunter/pull/38) fusionnée dans `feat/s3-destruction` (`de08f9b`) ; branche supprimée ; implémentation S3 complète |
| 2026-12-21 | Clôture S3 : correctif des statuts d'action (`ActionResult.outcome`, `## Action Outcomes`, timeline OODA, fallback legacy) et 3 nouveaux tests ; démo contrôlée hermétique (5 scénarios) ; 816 tests verts en 57,017 s, compileall/benchmark/CLI/`git diff --check` OK ; revue sécurité et risque résiduel R-21 documentés ; PR [#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) vers `feat/pentx-autonomy`, CI verte (Python 3.11–3.14, quality, CodeQL ; couverture 88,8 %, sûreté 93,2 %) |
| 2026-12-21 | Durcissement CodeQL de la branche programme : minimum TLS 1.2, rédaction des valeurs de secrets et de la réponse dans `phase_scan`, détection d'open redirect fondée sur `Location`/hostname ; 818 tests verts ; PR [#41](https://github.com/BrigadeXFantome/shadow-hunter/pull/41) fusionnée dans `feat/pentx-autonomy` (`83dae0e`) |
| 2026-12-21 | Synchronisation `main` → `feat/pentx-autonomy` via PR [#42](https://github.com/BrigadeXFantome/shadow-hunter/pull/42) (`88cacd0`, arbre identique à `main`) ; promotion S3 `feat/pentx-autonomy` → `main` via squash PR [#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40) (`d08bfbd`, arbre identique) et tag `pentx-autonomy-s3` poussé ; S1 et S2 inclus dans le jalon S3 ; S4a/S4b/S5 `todo`, aucune tâche `in-progress` |
| 2026-12-22 | S4a-1/S4a-2 fusionnés dans `feat/pentx-autonomy` via PR [#44](https://github.com/BrigadeXFantome/shadow-hunter/pull/44) (AssetGraph, événements hash-chaînés, snapshots SQLite/replay) ; S4a-3 fusionné via PR [#45](https://github.com/BrigadeXFantome/shadow-hunter/pull/45) (`545935f`, ingestion et corrélation graphe, cycle de vie mission/rapports) |
| 2026-12-22 | S4a-4 implémenté sur `feat/s4a-4-confidence-invalidation` : confiance noisy-OR versionnée, fraîcheur/déduplication/conflits/plafond famille, seuils `min_confidence`, invalidation politique/scope/mandat/preuve, stale facts et réconciliation/replay graphe ; tests `test_confidence.py`/`test_graph_ingest.py`/`test_planner.py`/`test_mission.py` ; revue/merge et validation complète en cours |
| 2026-12-22 | S4a-4 fusionné dans `feat/pentx-autonomy` via PR [#46](https://github.com/BrigadeXFantome/shadow-hunter/pull/46) (`fb3f1e0`) ; S4a-5 implémenté sur `feat/s4a-5-graph-benchmark` : `benchmark_graph.py` (10k/50k reproductible, cold/warm, planner, gate sans réseau, p95, mémoire, JSON), budgets `graph_performance.py`, cache de coûts planner borné/invalidable, mode dégradé explicite mission/rapport, exports `graph-export.json` atomiques `0600` sans secrets ; tests `test_graph_benchmark.py`/`test_graph_performance.py` et tests mission ; validation complète et revue en cours |
| 2026-12-22 | S4a-5 validé localement : 937 tests OK (`114,044 s`), `compileall`, benchmarks planner/graphe et CLI skill-packs OK ; benchmark graphe 10k/50k Termux : p95 load+plan froid 444,4 ms / chaud 403,5 ms, décision planner 0,128 ms, gate sans réseau 2,122 ms, pic mémoire graphe 31,835 MB ; `ruff`/`mypy`/`bandit`/`coverage` à confirmer en CI |
| 2026-12-23 | S4b-5 : fallback greedy dégradé (`fallback_reason` fermé, rationale v1.1 rétrocompatible 1.0, `graph_degraded` propagé hors `Integrity-Error`/`read_only`, notices et lignes de résumé) ; PR [#52](https://github.com/BrigadeXFantome/shadow-hunter/pull/52) fusionnée dans `feat/pentx-autonomy` (`7f0b983`), CI verte (Python 3.11–3.14, quality, CodeQL) ; 1027 tests, couverture 88,8 %, sûreté 93,2 %, benchmarks planner/graphe OK ; Sprint 4b clôturé |
| 2026-12-23 | S4a-5 fusionné dans `feat/pentx-autonomy` via PR [#47](https://github.com/BrigadeXFantome/shadow-hunter/pull/47) (`1816fba`, branche `feat/s4a-5-graph-benchmark` à `3d099cf`) ; Sprint 4a clôturé |
| 2026-12-23 | S5-1 implémenté sur `feat/s5-1-business-impact` : `business_impact.py` et `config/cost_models.json` (modèles locaux versionnés, labels `Operator-Provided`/`Model-Based-Estimate`/`Not-Quantified`, fourchettes et unités sans conversion, cache/invalidation), pondération planner optionnelle et trace `impact_weighting` dans le rationale v1.2, fallback `cost_unavailable`, tests `test_business_impact.py`/`test_degraded_fallback.py` ; validation locale : 1055 tests OK, couverture 89,1 % (`business_impact.py` 96,3 %), `ruff`/`mypy`/`bandit` sans HIGH, `compileall`, benchmark planner et graphe 10k/50k (`status=pass`, p95 froid 380,5 ms, planner 0,304 ms, gate 1,847 ms, pic 31,835 MB), CLI skill-packs et docs de statut mis à jour ; fusionné dans `feat/s5-business-ux` via PR #54 (`15c7347`) |
| 2026-12-23 | S5-2 implémenté sur `feat/s5-2-executive-report` : `report_gen.py` (`build_exec_summary`/`build_exec_summary_html` avec contexte optionnel, HTML A4 une page print-ready, miroir Markdown, sections scope/autorisation/mandat, findings/preuves, impact, incertitudes/conflits, trous de données, hypothèses/limites), chargement de `mission/state.json` dans `run()`, `mission_report.py` (`build_executive_context`, régénération compacte de `exec-summary.md`/`exec-summary.html` sans dupliquer Mission Control), rédaction/échappement/scan fail-closed et downgrade `Confirmed` sans artefact ; tests `test_report_gen.py`/`test_mission_report.py` ; validation locale : 1061 tests OK, couverture 89,1 % (`report_gen.py` 90,3 %, `mission_report.py` 89,4 %), `ruff`/`mypy`/`bandit`/`compileall`, benchmark planner, CLI skill-packs et docs de statut OK ; fusionné dans `feat/s5-business-ux` via PR [#55](https://github.com/BrigadeXFantome/shadow-hunter/pull/55) (`f2bb154`) |
| 2026-12-24 | S5-3 implémenté sur `feat/s5-3-observatory` : service de lecture seule `ObservationService` (DTO déterministe, mode/plan/alternatives, budget/détection/breaker/graphe, findings/preuves rejouables, heuristiques `Suspected`, file unifiée, rapports allowlistés, intégrité), CLI `pentx observe` texte/JSON/`--serve`, serveur loopback authentifié par jeton rotatif et UI statique sans inline ; correction `_record_hash` en `@classmethod` et `replay_readonly()`/`inspect_approval_ledger_readonly()` ; tests service/CLI/serveur ; validation locale : 1097 tests OK, couverture 89,1 % (`observation_service.py` 88,4 %), `ruff`/`mypy` (61 fichiers)/`bandit -lll`/`compileall`/`node --check`,   benchmark planner et CLI skill-packs OK ; S5-3 fusionné via PR #56 (`c351543`) |
| 2026-12-24 | S5-3 fusionné dans `feat/s5-business-ux` via PR [#56](https://github.com/BrigadeXFantome/shadow-hunter/pull/56) (`c351543`) après CI verte (quality, tests Python 3.11–3.14, CodeQL) ; S5-3 `done`, S5-4 `in-progress` (planification, aucun code écrit), S5-5 `todo` |
| 2026-12-24 | S5-4 implémenté sur `feat/s5-4-autonomy-notifications` : `autonomy_mode.py`, `notifications.py`, `mode_cli.py`, intégration `RiskGate`/`Mission`/`ObservationService`/CLI, rétrogradations automatiques et notifications durables ; validation locale : 1111 tests OK, couverture 88,6 %, `ruff`/`mypy` (62 fichiers)/`bandit -lll`/`compileall`/`node --check`, `pip-audit`, benchmark planner/graphe (statut pass, p95 load+plan froid 713,0 ms, warm 696,8 ms, planner 0,574 ms, gate 4,297 ms, pic 31,84 MB) et CLI skill-packs OK ; PR [#57](https://github.com/BrigadeXFantome/shadow-hunter/pull/57) ouverte vers `feat/s5-business-ux` en attente de revue |
| 2026-12-24 | S5-4 fusionné dans `feat/s5-business-ux` via PR [#57](https://github.com/BrigadeXFantome/shadow-hunter/pull/57) (`ba21b61`) après CI verte ; S5-4 `done`, S5-5 `in-progress` (planification, aucun code écrit) |
| 2026-12-24 | S5-5 documentation honesty/release implémentée sur `feat/s5-5-docs-release` (docs uniquement, aucun changement runtime) : README, SKILL, reporting, statut, CHANGELOG et checklist release alignés (runtime mono-agent/mono-branche, `--swarm`/`--obscura` indisponibles et rejetés code 2, heuristiques Phase 4 `Suspected`, `Confirmed` sans preuve rejouable rétrogradé) ; validation locale : 1111 tests OK, couverture 88,6 % (sûreté 93,2 %), `ruff`/`mypy` (62 fichiers)/`bandit -lll`/`compileall`/`node --check`, `pip-audit`, benchmarks planner (2 actions économisées) et graphe 10k/50k (`status=pass`), CLI skill-packs/rejets et liens (92 liens, 0 manquant) OK ; PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) ouverte vers `feat/s5-business-ux` en attente de revue |
| 2026-12-24 | PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) fusionnée dans `feat/s5-business-ux` (`eacdaf8`) ; S5-5 et les tâches du Sprint 5 `done`, porte S5 (revue sécurité, démo contrôlée, promotion/tag) restante ; CI verte après relance, watchpoint non bloquant benchmark graphe Python 3.12 (p95 896,457 ms contre budget 750 ms) |
| 2026-12-25 | PR [#59](https://github.com/BrigadeXFantome/shadow-hunter/pull/59) fusionnée dans `feat/s5-business-ux` (`206ee69`) après CI verte (quality, tests Python 3.11–3.14, CodeQL, analyze ; 1161 tests, couverture 88,4 %, sûreté 93,4 %) ; lot C1 `done` (contrats runtime, `CommandService`, leases/audit, pilote `branch.resume`, projection observation `1.1`) ; C2 à planifier avant code |
| 2026-12-25 | PR [#60](https://github.com/BrigadeXFantome/shadow-hunter/pull/60) fusionnée dans `feat/s5-business-ux` (`ca83cc1`) après CI verte (quality, tests Python 3.11–3.14, CodeQL, analyze ; 1175 tests, couverture 88,4 %, sûreté 93,5 %, `module_registry.py` 99,5 %) ; lot C2 `done` (`ModuleRegistry` immuable, catalogue strict `config/modules.json`, cohérence `CommandRegistry`, projections `modules`/`agents`, observation `1.2`) ; C3 à planifier avant code |
| 2026-12-25 | PR [#61](https://github.com/BrigadeXFantome/shadow-hunter/pull/61) fusionnée dans `feat/s5-business-ux` (`63fd5af`) après CI verte (quality, tests Python 3.11–3.14, CodeQL, analyze ; 1186 tests, couverture 88,5 %, sûreté 93,6 %, `module_bindings.py` 100 %) ; lot C3 `done` (`module_bindings.py` immuable, plan `mission-core` → `branch.resume`, projection observation `1.3`) ; documentation de pilotage alignée (statut, backlog, acceptance, release, plan, design, ADR-0013, testing, risques, README/SKILL, CHANGELOG) et propositions post-C4 D1–D6/E1–E4 inscrites sans engagement |
| 2026-12-25 | PR [#62](https://github.com/BrigadeXFantome/shadow-hunter/pull/62) fusionnée dans `main` (`66a2416`) et tag `pentx-autonomy-s5` publié ; S5 incluant C1–C3 promu, sans `pentx command` dans le tag S5 ; synchronisation `0d5d0f2` |
| 2026-12-25 | C4 (`pentx command`) rebasé sur `main` (`66a2416`) sur `feat/c4-command-cli` ; régression d'aide `pentx.py` corrigée, construction paresseuse de `MissionController` ajoutée dans `command_cli.py`, tests ciblés `test_command_cli.py` (13) et `test_observation_cli.py` (8) verts ; documentation C4/S5 alignée ; en attente de revue/fusion |
| 2026-12-25 | PR [#63](https://github.com/BrigadeXFantome/shadow-hunter/pull/63) fusionnée dans `main` (`44c34cb`) ; C4 (`pentx command`) `done` sur le service de commandes clos et les leases durables, hors tag S5 |
| 2026-12-25 | PR [#64](https://github.com/BrigadeXFantome/shadow-hunter/pull/64) fusionnée dans `main` (`1819bca`, squash) ; D4 `done` (benchmark 20 samples / 2 warm-ups par défaut, assertions JSON CI, chemins rapides snapshot sans affaiblissement validation/intégrité/secrets) ; 1204 tests verts avant la branche D6 |
| 2026-12-25 | D6 implémenté sur `feat/d6-docs-guardrail` : `scripts/tests/test_docs_consistency.py` (7 tests : liens, index/résumés ADR, documents canoniques, constantes runtime/benchmark, checklist PR), ligne D6 dans `.github/PULL_REQUEST_TEMPLATE.md` et alignement documentaire (README, SKILL, VISION, plan, design, ADR, release, testing, risques, CHANGELOG) ; validation : 7 tests ciblés OK, suite complète 1211 tests OK, `ruff`/`mypy` (68 fichiers)/`bandit -lll`/`compileall` et `git diff --check` OK |
| 2026-12-25 | PR [#65](https://github.com/BrigadeXFantome/shadow-hunter/pull/65) fusionnée dans `main` (`c8c7869`) ; D6 `done` (garde-fou documentaire et alignement des statuts) |
| 2026-12-26 | PR [#66](https://github.com/BrigadeXFantome/shadow-hunter/pull/66) fusionnée dans `main` (`517f34b`) ; D1a `done` (`compensation_runner.py` : protocole borné, worker subprocess, allowlist, opt-in in-process explicite, timeout/annulation/reap, tests runner et smoke Termux) |
| 2026-12-26 | D1b implémenté sur `feat/d1b-compensation-runner-wiring` : runner subprocess par défaut, simulation `noop` via runner sans fallback, traces `execution_mode`/`explicit_opt_in`/`fallback_used`, mapping d'erreurs, ADR-0014 et alignement documentaire D1 ; validation locale : 47 tests ciblés (compensation + cohérence documentaire) OK, suite complète 1236 tests OK, `ruff`/`mypy` (69 fichiers)/`bandit -lll`/`compileall` et `git diff --check` OK ; PR #67 ouverte |
| 2026-12-26 | PR [#67](https://github.com/BrigadeXFantome/shadow-hunter/pull/67) fusionnée dans `main` (`9f55d68`, squash) après CI 7/7 verte ; D1b `done` et D1 `done` (D1a PR #66 `517f34b`, ADR-0014) ; clôture documentaire de D1 |
| 2026-12-26 | PR [#68](https://github.com/BrigadeXFantome/shadow-hunter/pull/68) fusionnée dans `main` (`006f83b`) ; clôture D1 et enregistrement des propositions D1–D6/E1–E4 |
| 2026-12-26 | D2a préparé sur `feat/d2-retention-compaction` (docs uniquement, aucun changement runtime) : ADR-0015 et résumé FR, contrat `StorageRetentionConfig`, rétention/compaction graphe sans suppression d'archives, snapshot v2 et migration explicite, preuves ; alignement design/runbook/testing/plan/statuts effectué |
| 2026-12-26 | PR [#69](https://github.com/BrigadeXFantome/shadow-hunter/pull/69) fusionnée dans `main` (`7746dad`) ; D2a `done` (docs-only, ADR-0015) |
| 2026-12-26 | D2b-1 implémenté sur `feat/d2b-1-graph-snapshot-v2` (PR [#70](https://github.com/BrigadeXFantome/shadow-hunter/pull/70) ouverte, commits `d14a901` et `954eb4c`) : configuration centralisée `StorageRetentionConfig` avec sources et ledger `mission/retention.jsonl`, snapshot SQLite v2 avec migration explicite et backup `.v1.bak`, compaction graphe avec archives/checkpoints et reprise fail-closed ; validation locale : 1263 tests OK, couverture 87,8 %, `ruff`/`mypy`/`bandit -lll`/`compileall`/`git diff --check` OK, benchmarks graphe et planner pass, CI PR 7/7 verte ; alignement documentaire D2b-1 en cours ; en attente de fusion |
| 2026-12-26 | PR [#70](https://github.com/BrigadeXFantome/shadow-hunter/pull/70) fusionnée dans `main` (`3e5eba3`, squash de `d14a901` + `954eb4c`) ; D2b-1 `done` (config centralisée, ledger rétention, snapshot SQLite v2/migration, compaction graphe) |
| 2026-12-26 | D2b-2 implémenté localement sur `feat/d2b-2-ops-rotation-evidence-cli` (en attente de revue) : rotation ops auditée, lecteurs agrégés, inventaire/purge explicite des preuves avec `--confirm`/SHA-256/downgrade/audit, nettoyage des propositions expirées non consommées, CLI `pentx storage status|compact|prune`, tests de conformité ; validation locale : 1280 tests OK, couverture globale 87,6 % (sûreté 93,4 %), `compileall`/`pyflakes`/`test_docs_consistency`/`git diff --check` OK ; benchmark planner OK, benchmark graphe à reconfirmer sur appareil au repos (échec p95 load+plan sous throttling, reproduit sur `3e5eba3`) ; append actif sans fsync par enregistrement, archives/ledger fsyncés ; `ruff` indisponible et `mypy` en erreur d'environnement |
| 2026-12-27 | PR [#71](https://github.com/BrigadeXFantome/shadow-hunter/pull/71) fusionnée dans `main` (`4136d0a`, squash de `0e72d13` + `1b400a3`) après CI 7/7 verte ; D2b-2 `done` et D2 terminé (D2a PR #69, D2b-1 PR #70, D2b-2 PR #71), D2c différé ; validation à la fusion : 1280 tests OK, couverture globale 87,6 % (sûreté 93,4 %), `compileall`/`pyflakes` ciblé/`test_docs_consistency`/`git diff --check` OK, benchmark planner OK, benchmark graphe à reconfirmer sur appareil au repos (échec p95 load+plan sous throttling, reproduit sur `3e5eba3`) ; clôture documentaire D2 sur `docs/d2-closeout` (docs uniquement, aucun changement runtime) |
| 2026-12-27 | D3a préparé sur `feat/d3-legacy-wrapper-integration` (docs-only, aucun changement runtime/test/CI/couverture) : audit des 7 modules exclus (4 853 lignes), contrat [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md), planchers de couverture dédiés, modes loopback/smoke/soak/cible réelle, seams et critères d'acceptation ; alignement README/SKILL/VISION/dev/plan/risks/CHANGELOG ; `test_docs_consistency` 7 tests OK et `git diff --check` OK |
| 2026-12-27 | PR [#73](https://github.com/BrigadeXFantome/shadow-hunter/pull/73) fusionnée dans `main` (`ad35433`) ; D3a `done` (contrat docs-only) |
| 2026-12-27 | D3b implémenté sur `feat/d3b-hermetic-harness` (en attente de revue) : harnais hermétique `_hermetic_harness.py`, tests phases/wrappers/`pentx_common`, 23 tests hermétiques, baseline [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md) (1303 tests OK, six wrappers legacy 84,1 %, `pentx_common.py` 80,3 %, total 82,7 %, `pyproject.toml` inchangé) ; défauts préexistants documentés pour correctif séparé |
| 2026-12-27 | PR [#74](https://github.com/BrigadeXFantome/shadow-hunter/pull/74) fusionnée dans `main` (`239320e`) après CI 7/7 verte ; D3b `done` et `main` synchronisée |
| 2026-12-27 | D3c implémenté sur `feat/d3c-coverage-reintegration` (en attente de revue, aucun commit/push/PR) : job `coverage-legacy` Python 3.11–3.14, `coverage-legacy.toml`, `check_legacy_coverage.py`, 10 tests ; planchers `>= 70 %`/`>= 60 %`/`>= 75 %`, cœur 87,6 %, sûreté 93,4 %, 1313 tests OK, rapport six wrappers 84,0 % / `pentx_common.py` 80,3 % ; [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md) |
| 2026-12-27 | PR [#75](https://github.com/BrigadeXFantome/shadow-hunter/pull/75) fusionnée dans `main` (`ba699e2`) ; D3c job/rapport dédié `done`, réintégration progressive en changements séparés |
| 2026-12-27 | D3d implémenté sur `feat/d3d-soak-validation` (en attente de revue, aucun commit/push/PR) : `d3d_validation.py` opt-in désactivé par défaut, lab loopback/garde réseau, smoke 2 s + soak 4 h simulé, 17 tests, workflow soak manuel/nightly, runbook [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md) ; validation locale 1330 tests OK, seuils inchangés |
| 2026-12-27 | PR [#76](https://github.com/BrigadeXFantome/shadow-hunter/pull/76) fusionnée dans `main` (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion) ; D3d `done` et clôturé (lab loopback, smoke, soak 4 h, workflow, runbook) |
| 2026-12-28 | PR #77 (`4a93593`), #78 (`4ef177e`), #79 (`3a41b15`), #80 (`78c80e8`) et #81 (`b865414`) fusionnées dans `main` ; `main` à `b865414`. D3b/D3d clôturés : quatre défauts préexistants corrigés (HTTP brut/`--skip-nuclei`/isolation réseau opt-in `--offline`/`--loopback-only`, gate, `portid` XML, CSRF/BeautifulSoup), validation quasi-réelle loopback opt-in (`quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`, garde loopback interne, rapport rédigé). D4 retiré des propositions ; D3c réintégration progressive reste le prochain `todo` |
| 2026-12-28 | D3c réintégration progressive, premier module `owscan_wrapper.py` implémenté sur `feat/d3c-reintegrate-owscan-wrapper` (en attente de revue) : retrait de `omit` dans `pyproject.toml`, `tests/test_owscan_wrapper.py` (4 tests directs), `test_legacy_coverage.py` aligné ; validation locale 1363 tests OK, cœur 87,7 %, sûreté 93,4 %, `owscan_wrapper.py` 91/91 = 100,0 %, rapport dédié six wrappers 84,1 % / `pentx_common.py` 80,9 %, `ruff`/`mypy`/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK ; seuils inchangés |
| 2026-12-28 | PR [#83](https://github.com/BrigadeXFantome/shadow-hunter/pull/83) fusionnée dans `main` (`0a31a83`) ; premier module D3c `owscan_wrapper.py` `done`, cœur 87,7 %, sûreté 93,4 % |
| 2026-12-28 | D3c réintégration progressive, deuxième module `tool_manager.py` implémenté sur `feat/d3c-reintegrate-tool-manager` (en attente de revue) : retrait de `omit` dans `pyproject.toml`, `test_legacy_coverage.py` aligné, `ToolManagerHermeticTests` préexistants (4 tests) et `test_security_hygiene.py` ; validation locale 1363 tests OK, cœur 87,8 % (35 049 statements, 4 293 manqués), sûreté 93,4 %, `tool_manager.py` 126/131 = 96,2 %, rapport dédié six wrappers 84,1 % / `pentx_common.py` 80,9 %, `ruff`/`mypy`/`bandit`/`compileall`/`benchmark_planner.py` OK ; seuils inchangés |
| 2026-12-28 | PR [#84](https://github.com/BrigadeXFantome/shadow-hunter/pull/84) fusionnée dans `main` (`61b8834`) ; deuxième module D3c `tool_manager.py` `done`, cœur 87,8 %, sûreté 93,4 % |
| 2026-12-28 | D3c réintégration progressive, troisième module `pentx_common.py` implémenté sur `feat/d3c-reintegrate-pentx-common` (en attente de revue) : retrait de `omit` dans `pyproject.toml` (seul `lib/phase_*.py` reste exclu), `test_legacy_coverage.py` aligné, tests directs et indirects existants (`test_hermetic_common.py`, `test_common_store.py`, `test_security_hygiene.py`, `test_network_policy.py` et appelants) ; validation locale 1363 tests OK, cœur 87,6 % (36 047 statements, 4 482 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), `pentx_common.py` 807/998 = 80,9 %, rapport dédié six wrappers 84,1 % / `pentx_common.py` 80,9 %, `ruff`/`mypy`/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK ; seuils inchangés |
| 2026-12-28 | PR [#85](https://github.com/BrigadeXFantome/shadow-hunter/pull/85) fusionnée dans `main` (`32f3015`) ; troisième module D3c `pentx_common.py` `done`, cœur 87,6 % (36 047 statements, 4 482 manqués), sûreté 93,4 % (11 388 statements, 746 manqués) |
| 2026-12-28 | D3c réintégration progressive, quatrième module `phase_scan.py` implémenté sur `feat/d3c-reintegrate-phase-scan` (en attente de revue) : retrait de `omit` dans `pyproject.toml` (seuls `phase_recon.py`, `phase_exploit.py` et `phase_vuln.py` restent exclus), `test_legacy_coverage.py` aligné, tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants) ; validation locale 1363 tests OK, cœur 87,6 % (36 426 statements, 4 527 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), `phase_scan.py` 336/379 = 88,7 %, rapport dédié six wrappers 84,1 % / `pentx_common.py` 80,9 %, `ruff`/`mypy`/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK ; seuils inchangés |
| 2026-12-28 | PR [#86](https://github.com/BrigadeXFantome/shadow-hunter/pull/86) fusionnée dans `main` (`03f2fd7`) ; quatrième module D3c `phase_scan.py` `done`, cœur 87,6 % (36 426 statements, 4 527 manqués), sûreté 93,4 % (11 388 statements, 746 manqués) |
| 2026-12-28 | D3c réintégration progressive, cinquième module `phase_recon.py` implémenté sur `feat/d3c-reintegrate-phase-recon` (en attente de revue) : retrait de `omit` dans `pyproject.toml` (seuls `phase_exploit.py` et `phase_vuln.py` restent exclus), `test_legacy_coverage.py` aligné (liste à deux modules et absence de `phase_recon.py`), tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants) ; validation locale 1363 tests OK, cœur 87,5 % (36 792 statements, 4 585 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), `phase_recon.py` 306/366 = 83,6 %, rapport dédié six wrappers 84,1 % / `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK ; seuils inchangés |
| 2026-12-28 | PR [#87](https://github.com/BrigadeXFantome/shadow-hunter/pull/87) fusionnée dans `main` (`7485490`) ; cinquième module D3c `phase_recon.py` `done`, cœur 87,5 % (36 792 statements, 4 585 manqués), sûreté 93,4 % (11 388 statements, 746 manqués) |
| 2026-12-28 | D3c réintégration progressive, sixième module `phase_exploit.py` implémenté sur `feat/d3c-reintegrate-phase-exploit` (en attente de revue) : retrait de `omit` dans `pyproject.toml` (seul `phase_vuln.py` reste exclu), `test_legacy_coverage.py` aligné (liste à un module et absence de `phase_exploit.py`), tests directs et indirects existants (`test_hermetic_phases.py`, `test_phase_exploit_profile.py`, `test_security_hygiene.py` et appelants) ; validation locale 1363 tests OK, cœur 87,5 % (37 067 statements, 4 644 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), `phase_exploit.py` 218/275 = 79,3 %, rapport dédié six wrappers 84,1 % / `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK ; seuils inchangés |
| 2026-12-28 | PR [#88](https://github.com/BrigadeXFantome/shadow-hunter/pull/88) fusionnée dans `main` (`f3bdc93`) ; sixième module D3c `phase_exploit.py` `done`, cœur 87,5 % (37 067 statements, 4 644 manqués), sûreté 93,4 % (11 388 statements, 746 manqués) |
| 2026-12-28 | D3c réintégration progressive, septième et dernier module `phase_vuln.py` implémenté sur `feat/d3c-reintegrate-phase-vuln` (en attente de revue) : retrait de `omit` dans `pyproject.toml` (`omit = []`), `test_legacy_coverage.py` aligné (liste vide et absence de `phase_vuln.py`), tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants) ; validation locale 1363 tests OK, cœur 87,3 % (37 499 statements, 4 746 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), `phase_vuln.py` 330/432 = 76,4 %, rapport dédié six wrappers 84,1 % / `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK ; seuils inchangés ; D3c clôturé |
| 2026-12-29 | Lot 2B contrats packaging sur `feat/lot2-packaging-contracts` : vérification stricte des hashes déclarés avant écriture, canonicalisation `artifact_sha256`/`sha256`/`artifact_path`, downgrade public `Confirmed` → `Suspected` conservé, `set_poc()` idempotent (timestamps et preuve conservés à l'identique, timestamps UTC rafraîchis sur changement de contenu, aucun champ de chaînage/compaction), provenance de redaction unie sur brut/commande/cible et `redaction.applied=false` fail-closed ; ADR-0016 et résumé FR, data-model, reporting, README/SKILL/CHANGELOG alignés ; tests ciblés ajoutés | ADR-0016 |
| 2026-12-30 | Lot 3 sur `feat/lot3-schema-audit` : 3A-1 (`943685c`) schéma findings v3, validation/propagation de `engagement_mode` et rejet des conflits ; 3A-2 (`5cde5ff`) persistance/fusion v3 avec compatibilité legacy v2 ; 3B (`a33d7df`) journal `evidence_audit.jsonl` hash-chaîné, verrouillé et vérifié bloquant les mutations en cas d'échec ; 3C alignement ADR-0017, résumé FR et documentation ; fusionné via PR #92 (`c349a54`) | ADR-0017 |
| 2026-12-30 | PR #89 (`5f1df3d`) fusionnée dans `main` : réintégration finale `phase_vuln.py`, `omit = []` ; D3c clôturé avec les sept modules legacy | D3c |
| 2026-12-30 | PR #90 (`1ccf40d`), PR #91 (`3775e23`) et PR #92 (`c349a54`) fusionnées dans `main` : Lots 1 (nettoyage single executor), 2 (contrats packaging/preuves, ADR-0016) et 3 (schéma v3, `engagement_mode`, `evidence_audit.jsonl`, ADR-0017) | Lots 1–3 |
| 2026-12-30 | Hygiène documentaire et packaging : dépendances runtime `requests`/`beautifulsoup4`/`idna` déclarées et contrôlées, doublon `LICENSE.md` retiré ; fusionnée dans `main` via PR #93 (`8bc510e`) | A1/A2 |
| 2026-12-30 | D5 docs-only sur `docs/lot-d5-architecture-adrs` (en revue, non fusionné) : ADR-0018 Accepté, ADR-0019 à ADR-0024 Proposés, résumés FR et alignement plan/design/dev/garde-fou documentaire ; aucun code runtime, D2c différé | D5 / ADR-0018 à ADR-0024 |
| 2026-12-30 | D5 fusionné via PR #94 (`ff11141`, docs-only : ADR-0018 Accepté, ADR-0019 à ADR-0024 Proposés) ; E2a implémenté sur `feat/lot-e2a-versioned-scope` (en attente de revue, sans commit/push) : `scope_versions.py` (versions immuables hash-chaînées, `scope.propose`, preuves/justification, auto-inclusion bornée au mandat initial signé, approbation asynchrone/CAS, rollback audité, denylists/zones interdites fail-closed), intégration `risk_gate.py`, `mission.py`, `run_context.py`, `action_executor.py`, API/client/CLI d'approbation et tests `test_scope_versions.py` (13) ; validation locale : suite complète 1458 tests OK (223,857 s), `test_scope_versions` 13 OK, `test_docs_consistency` 11 OK, `git diff --check` OK ; `ruff`/`mypy`/`bandit` indisponibles localement | E2a / ADR-0019 |
| 2026-12-31 | E3a sur `feat/lot-e3a-adaptive-exec` (en attente de revue) : ADR-0025 et résumé FR (E3a.0), backend local borné `local-process-group` avec assurance `non-sandboxed` (E3a.1), sonde de capacités sans effet de bord, sélection persistée au démarrage de mission avec validation des reprises, CLI `--execution-profile`, environnement/workspace bornés, sortie drainée, groupe de processus TERM/KILL/reaping et tests `test_adaptive_execution.py` ; isolé/remote restent indisponibles/différés | E3a / ADR-0025 |
| 2026-12-31 | E3a.2 backend conteneur isolé sur `feat/lot-e3a2-container-backend` (validé localement, en attente de revue, non fusionné) : `IsolatedContainerBackend` (`isolated-container`, `os-isolated`) avec approbation runtime explicite, image épinglée par digest, vérification rootless/cgroup v2/seccomp/AppArmor-SELinux (LSM runtime ou faits noyau hôte, Podman/Docker rootless pouvant omettre un profil LSM), autorité/lease `ExecutionContext`/`ActorRef`/`BranchLease` avant création et près de la complétion, conteneur éphémère étiqueté et corrélé, racine lecture seule, `--network=none`, capacités abandonnées, `no-new-privileges`, workspace `0700`, limites CPU/mémoire/pids/fichiers ouverts/tmpfs/workspace/artefacts, entrées en lecture seule, sorties/artefacts rédigés et bornés avec empreinte SHA-256 et digest de preuve, timeout stop/kill/rm, blocage après échec de nettoyage et réconciliation des orphelins ; `host_capabilities.py` étendu, tests `test_container_backend.py` (31, dont 3 intégration opt-in) et `test_adaptive_execution.py` (24), workflow `.github/workflows/e3a-container.yml`, ADR-0025/0021 et documentation alignées ; validation locale : suite complète 1557 tests OK (3 skipped), `test_docs_consistency` 11 OK, `ruff` OK, `mypy` 81 fichiers OK, `compileall` et `git diff --check` OK ; intégration rootless réelle non exécutée localement (opt-in CI) | E3a / ADR-0025 |
| 2027-01-01 | PR #98 (`b4a6075`) et PR #99 (`72cc4c5`) fusionnées dans `main` : E3a.2 backend conteneur isolé et E3a.3 relais proxy loopback épinglé par checksum, préflight et CI conteneur | E3a / ADR-0020, ADR-0021, ADR-0025 |
| 2027-01-01 | Alignement documentaire Projet-Shadow sur `docs/align-projet-shadow-baseline` (docs-only, en attente de validation) : ADR-0026 (marque `Projet-Shadow`/slug `projet-shadow`, runtime `pentx` stable) et ADR-0027 (monorepo modulaire en place), résumés FR, index et resynchronisation sur `main` à `72cc4c5` ; validation locale : `test_docs_consistency` 11 OK, `git diff --check` OK ; aucun code, `dev-env` ou réglage GitHub modifié | ADR-0026, ADR-0027 |
| 2027-01-02 | PR #100 (`e02c3ef`) fusionnée dans `main` : baseline Projet-Shadow, ADR-0026/0027 Acceptés, découplage des dépendances, renommage `projet-shadow.jsonc` et réécriture des références de dépôt ; PR #101 (`2d535a9`) met à jour l'URL de clone | ADR-0026, ADR-0027 |
| 2027-01-02 | PR #102 (`86f0e64`) ajoute `requirements.lock` épinglé par hashes ; PR #103 (`46bb47c`) fait consommer ce verrou par `install.sh` et la CI avec `--require-hashes` ; PR #104 (`fbe82b9`) stabilise les fixtures AF_UNIX sous `TMPDIR` long sans changer la limite runtime de 103 octets | Installation, CI |
| 2027-01-02 | Lot documentaire `docs/align-status-and-adrs` : statuts courants réalignés sur `main` à `fbe82b9` (PR #104), ADR-0019/0020/0021/0025 ratifiés Acceptés, ADR-0022/0023/0024 laissés Proposés non implémentés et différés (E3b/E1/E4) | ADR-0019, ADR-0020, ADR-0021, ADR-0025 |
