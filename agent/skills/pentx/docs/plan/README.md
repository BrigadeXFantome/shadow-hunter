# Plan Pentx Autonomy — entrée opérateur

Ce dossier est le point d'entrée pour l'opérateur humain. Les décisions
normatives sont dans les ADR (anglais) ; les résumés et l'état d'avancement sont
ici, en français.

## État actuel

| Élément | État |
|---|---|
| Phase 0 — bootstrap documentaire | Terminée et fusionnée dans `feat/pentx-autonomy` via la PR [#7](https://github.com/BrigadeXFantome/shadow-hunter/pull/7) |
| Branches historiques | `feat/pentx-autonomy` (`841527b`) et branches sprint `feat/s*` ; conservées pour l’historique, ne plus cibler de PR |
| Branche S5 | `feat/s5-business-ux` (`222f57f`) ; S5-1 à S5-5 et C1–C3 intégrés, promus dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`) |
| Sprint 0 — fondations de sûreté | Terminé (S0-1 à S0-8 et S0-T) ; porte programme PR [#19](https://github.com/BrigadeXFantome/shadow-hunter/pull/19) (`4149c25`), puis promotion dans `main` via PR [#20](https://github.com/BrigadeXFantome/shadow-hunter/pull/20) (`a1df4e7`) avec le tag `pentx-autonomy-s0` |
| Sprint 1 — mandat et scope | Terminé ; S1-1 à S1-5 via PR #21–#25 dans `feat/s1-scope-mandate`, puis PR [#26](https://github.com/BrigadeXFantome/shadow-hunter/pull/26) (`b8c76ba`) dans `feat/pentx-autonomy` ; inclus dans la promotion S3 vers `main` |
| Sprint 2 — budget et bruit adaptatif | Terminé et clôturé le 2026-12-19 ; S2-1 à S2-5 via PR #27–#31 (S2-5 [`105a67c`](https://github.com/BrigadeXFantome/shadow-hunter/pull/31)) et clôture PR [#32](https://github.com/BrigadeXFantome/shadow-hunter/pull/32) (`e958c27`) ; inclus dans la promotion S3 vers `main` |
| Sprint 3 — destruction et suspension | Terminé et clôturé le 2026-12-21 ; S3-1 à S3-5 via PR #33–#38 (S3-5 PR [#38](https://github.com/BrigadeXFantome/shadow-hunter/pull/38), `de08f9b`), clôture PR [#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) (`399d35e`), durcissement CodeQL PR [#41](https://github.com/BrigadeXFantome/shadow-hunter/pull/41) (`83dae0e`, 818 tests verts), synchronisation PR [#42](https://github.com/BrigadeXFantome/shadow-hunter/pull/42) (`88cacd0`, arbre inchangé), promotion squash PR [#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40) dans `main` (`d08bfbd`) avec le tag `pentx-autonomy-s3` |
| Sprint 4a — AssetGraph | Terminé et clôturé le 2026-12-23 ; S4a-1 à S4a-3 fusionnés dans `feat/pentx-autonomy` via PR [#44](https://github.com/BrigadeXFantome/shadow-hunter/pull/44) et [#45](https://github.com/BrigadeXFantome/shadow-hunter/pull/45) (`545935f`) ; S4a-4 fusionné via PR [#46](https://github.com/BrigadeXFantome/shadow-hunter/pull/46) (`fb3f1e0`) ; S4a-5 fusionné via PR [#47](https://github.com/BrigadeXFantome/shadow-hunter/pull/47) (`1816fba`, branche `feat/s4a-5-graph-benchmark` à `3d099cf`) |
| Sprint 4b — coût dynamique et planner | Terminé et clôturé ; S4b-1 à S4b-5 fusionnés dans `feat/pentx-autonomy` via PR [#48](https://github.com/BrigadeXFantome/shadow-hunter/pull/48) à [#52](https://github.com/BrigadeXFantome/shadow-hunter/pull/52) (S4b-5 `7f0b983`, 1027 tests, couverture 88,8 %) |
| Sprint 5 — business et UX | `done` et promu dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`) ; S5-1 `done` (PR #54, `15c7347`), S5-2 `done` (PR #55, `f2bb154`), S5-3 `done` (PR #56, `c351543`), S5-4 `done` (PR #57, `ba21b61`), S5-5 `done` (PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58), `eacdaf8`), C1 `done` (PR #59, `206ee69`), C2 `done` (PR #60, `ca83cc1`) et C3 `done` (PR #61, `63fd5af`) ; le tag S5 n'inclut pas C4 |
| C4 — CLI `pentx command` | Fusionné dans `main` via PR #63 (`44c34cb`) ; `list`, `leases`, `lease acquire`, `lease release` et `run branch.resume` sur le service de commandes clos et les leases durables, audit hash-chaîné, construction différée de `MissionController`, sans chargement dynamique ni pouvoir supplémentaire |
| D4 — stabilité benchmark et perf snapshot | Fusionné dans `main` via PR #64 (`1819bca`) ; 20 samples mesurés / 2 warm-ups par défaut, assertions JSON CI et chemins rapides de snapshot sans affaiblissement des validations, de l'intégrité ni du scan de secrets |
| D6 — garde-fou dérive documentaire | Fusionné dans `main` via PR #65 (`c8c7869`) ; `scripts/tests/test_docs_consistency.py` (liens, index ADR, docs canoniques, constantes runtime/benchmark, checklist PR) et alignement documentaire |
| D1 — isolation processus et compensations | Terminé (ADR-0014) : D1a (runner borné, `compensation_runner.py`) fusionné dans `main` via PR #66 (`517f34b`) et D1b (câblage `CompensationController`, simulation `noop` subprocess, traces, tests) via PR #67 (`9f55d68`) |
| D2 — rétention, compaction, schéma SQLite et preuves | D2a (cadrage, ADR-0015) `done` et fusionné dans `main` via PR [#69](https://github.com/BrigadeXFantome/shadow-hunter/pull/69) (`7746dad`) ; D2b-1 (config, snapshot v2/migration, compaction graphe) fusionné dans `main` via PR [#70](https://github.com/BrigadeXFantome/shadow-hunter/pull/70) (`3e5eba3`) ; D2b-2 (rotation ops, preuves, CLI) fusionné dans `main` via PR [#71](https://github.com/BrigadeXFantome/shadow-hunter/pull/71) (`4136d0a`) ; D2 terminé, D2c différé |
| D3 — harnais wrappers legacy et validation réelle/soak | D3 validé et scindé en D3a–D3d : D3a (audit/contrat docs-only [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md)) est fusionné via PR #73 (`ad35433`) ; D3b (harnais hermétique et baseline [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md)) est fusionné via PR #74 (`239320e`) ; D3c (job/rapport dédié [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md)) est fusionné via PR #75 (`ba699e2`), réintégration progressive terminée (`owscan_wrapper.py` fusionné via PR #83 `0a31a83`, `tool_manager.py` fusionné via PR #84 `61b8834`, `pentx_common.py` fusionné via PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`) ; D3d (lab loopback, smoke, soak 4 h et runbook cible réelle [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md)) est fusionné via PR #76 (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion). Les quatre défauts préexistants D3b sont corrigés par PR #77 (`4a93593`, HTTP brut, `--skip-nuclei`, isolation réseau opt-in `--offline`/`--loopback-only`), PR #79 (`3a41b15`, profil de gate avant profil runtime), PR #80 (`78c80e8`, `portid` XML nmap) et PR #81 (`b865414`, garde CSRF/import BeautifulSoup) ; PR #78 (`4ef177e`) ajoute la validation quasi-réelle loopback opt-in (`scripts/quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`, garde loopback interne, rapport JSON rédigé), désactivée par défaut, tandis que `--loopback-only` reste le mode distinct d'isolation réseau de `pentx.py` (PR #77). D3b et D3d sont clôturés ; D3c est clôturé avec les sept modules legacy réintégrés, et la modification finale `phase_vuln.py` est fusionnée via PR #89 `5f1df3d` |
| Lot 3 — schéma findings v3, mode d'engagement et audit des preuves | `done` ; lots 3A-1, 3A-2, 3B et 3C fusionnés dans `main` via PR #92 (`c349a54`, ADR-0017) |
| Lots 1–3 post-S5 | `done` ; PR #89 (`5f1df3d`, `phase_vuln.py`), PR #90 (`1ccf40d`, Lot 1), PR #91 (`3775e23`, Lot 2), PR #92 (`c349a54`, Lot 3) |
| Option A — hygiène documentaire et packaging | Fusionnée dans `main` via PR #93 (`8bc510e`) : dépendances runtime déclarées et contrôlées, doublon `LICENSE.md` retiré, documents resynchronisés |
| D5 — cadre architectural et ADR post-D4 | Fusionné dans `main` via PR #94 (`ff11141`) : ADR-0018 Accepté ; ADR-0019/0020/0021/0025 ratifiés Acceptés, ADR-0022/0023/0024 Proposés non implémentés et différés ; aucun code E1–E4, D2c différé |
| E2a — scope évolutif versionné et `scope.propose` | Fusionné dans `main` via PR #95 (`773ad50`) : versions immuables/hash-chaînées, approbation asynchrone/CAS, rollback audité, intégration gate/mission/run-context/action |
| E2b — proxy trafic et preuves réseau rejouables | Fusionné dans `main` via PR #96 (`9533a92`) : proxy local-first zéro-config et preuves réseau rejouables, échec fermé |
| E3a — profils adaptatifs, backend local borné et conteneur isolé | E3a.0/E3a.1 fusionnés via PR #97 (`ef78b36`) : ADR-0025 Accepté, `local-process-group` non-sandboxed, sonde sans effet de bord, sélection persistée, CLI `--execution-profile` ; E3a.2 (`isolated-container`) fusionné via PR #98 (`b4a6075`), ADR-0021 Accepté ; E3a.3 (relais proxy loopback épinglé par checksum, préflight, CI conteneur) fusionné via PR #99 (`72cc4c5`) ; `remote` différé |
| Baseline Projet-Shadow et packaging verrouillé | PR #100 (`e02c3ef`) aligne la base Projet-Shadow, fusionne ADR-0026/0027 Acceptés et renomme la configuration racine en `projet-shadow.jsonc` ; PR #101 (`2d535a9`) met à jour l'URL de clone ; PR #102 (`86f0e64`) ajoute `requirements.lock` épinglé par hashes ; PR #103 (`46bb47c`) fait consommer ce verrou par `install.sh` et la CI avec `--require-hashes` ; PR #104 (`fbe82b9`) stabilise les fixtures AF_UNIX sous `TMPDIR` long sans changer la limite runtime de 103 octets |
| `main` | `fbe82b9` (PR #104) ; état courant détaillé et unique dans [`status.md`](status.md) (mis à jour le 2027-01-02) ; base historique Option A `8bc510e` |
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
  sans chargement dynamique ni pouvoir supplémentaire ; S5 est promu dans
  `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`) ; C4 (PR #63,
  `44c34cb`) ajoute la CLI `pentx command` et D4 (PR #64, `1819bca`) stabilise
  le benchmark et les snapshots du graphe, tous deux fusionnés dans `main` ;
  D6 (PR #65, `c8c7869`) ajoute le garde-fou documentaire automatisé, D1a
  (PR #66, `517f34b`) ajoute le runner de compensation borné, D1b (PR #67,
  `9f55d68`) câble le contrôleur avec traces et simulation `noop` subprocess,
  D2a (PR #69, `7746dad`) fixe le contrat de rétention/compaction et la
  configuration centralisée sans changement runtime, D2b-1 (PR #70 fusionnée,
  `3e5eba3`) ajoute `StorageRetentionConfig` avec sources, le ledger
  `retention.jsonl`, le snapshot SQLite v2 avec migration explicite et la
  compaction graphe avec archives/checkpoints, et D2b-2 (rotation ops, preuves,
  CLI `pentx storage`) est fusionné dans `main` via PR #71 (`4136d0a`) ; E2a, E2b, E3a.0/E3a.1, E3a.2 et E3a.3 sont fusionnés via PR #95 à #99 et les ADR-0019/0020/0021/0025 sont Acceptés ; la baseline Projet-Shadow et le packaging verrouillé sont fusionnés via PR #100 à #104 (`main` à `fbe82b9`) avec ADR-0026/0027 Acceptés ; le lot documentaire `docs/align-status-and-adrs` ne modifie aucun code runtime, `dev-env` ni réglage GitHub |

**Important :** la documentation décrit la cible. Phase 0, Sprints 0–5 et
C1–C4 sont implémentés ; S0, S3 et S5 (incluant C1–C3) sont promus dans `main`
(`66a2416`, tag `pentx-autonomy-s5`). C4 (`pentx command`) est fusionné dans
`main` via PR #63 (`44c34cb`) et D4 (benchmark/snapshots) via PR #64
(`1819bca`), D6 (garde-fou documentaire) via PR #65 (`c8c7869`), D1a (runner
de compensation) via PR #66 (`517f34b`) et D1b (câblage contrôleur, simulation
`noop` subprocess, traces et tests) via PR #67 (`9f55d68`) ; D1 est terminé
et clôturé via PR #68 (`006f83b`). Le tag S5 n'inclut pas `pentx command`.
D2a (ADR-0015) est fusionné dans `main` via PR #69 (`7746dad`) : contrat unique
`StorageRetentionConfig` (seuils 8 MiB / 4 archives ops, compaction graphe
64 MiB ou explicite sans suppression d'archives, aucune purge automatique
audit/graphe/preuves, précédence CLI > env > config > défaut, validation
fail-closed, seuils actifs et sources dans `pentx storage status`), snapshot
SQLite v2 et migration explicite. D2b-1 est fusionné dans `main` via PR #70
(`3e5eba3`) : configuration centralisée avec sources, ledger
`mission/retention.jsonl`, snapshot SQLite v2 avec migration explicite et
backup `.v1.bak`, compaction graphe avec archives/checkpoints et reprise
fail-closed. D2b-2 est fusionné dans `main` via PR #71 (`4136d0a`, squash de
`0e72d13` + `1b400a3`) : rotation ops bornée par enregistrement avec archives
scellées `<stem>.segment-<seq:06d>.jsonl`, lecteurs agrégés, inventaire et
purge explicite des preuves (`--confirm`, SHA-256, downgrade
`Confirmed`→`Suspected`, audit intent/result), nettoyage des propositions
expirées non consommées et CLI `pentx storage status|compact|prune` (status en
lecture seule, `--confirm` pour les mutations, JSON déterministe). Validation à
la fusion : 1280 tests OK, couverture globale 87,6 % (sûreté 93,4 %), CI PR #71
7/7 verte (quality/mypy, CodeQL, analyze, Python 3.11–3.14), benchmark planner
OK, benchmark graphe à reconfirmer sur appareil au repos (échec p95 load+plan
sous throttling, reproduit sur la base `3e5eba3`). D2 est terminé ; D2c
(généralisation aux autres chaînes d'audit) est différé. D3 est validé et
scindé en D3a–D3d : D3a (audit/contrat docs-only) est fusionné via PR #73
(`ad35433`), D3b (harnais hermétique et baseline) est fusionné via PR #74
(`239320e`), D3c (job/rapport de couverture dédié) est fusionné via PR #75
(`ba699e2`) avec réintégration progressive terminée
(`owscan_wrapper.py` fusionné via PR #83 `0a31a83`, `tool_manager.py` fusionné
via PR #84 `61b8834`, `pentx_common.py` fusionné via PR #85 `32f3015`,
`phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`), et D3d (lab loopback, smoke, soak 4 h et runbook cible
réelle [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md))
est fusionné via PR #76 (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion).
Les quatre défauts préexistants D3b sont corrigés par PR #77 (`4a93593`, HTTP
brut, `--skip-nuclei`, isolation réseau opt-in `--offline`/`--loopback-only`),
PR #79 (`3a41b15`, profil de gate avant profil runtime), PR #80 (`78c80e8`,
`portid` XML nmap) et PR #81 (`b865414`, garde CSRF/import BeautifulSoup) ;
PR #78 (`4ef177e`) ajoute la validation quasi-réelle loopback opt-in
(`scripts/quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`,
garde loopback interne, rapport JSON rédigé), désactivée par défaut, tandis
que `--loopback-only` reste le mode distinct d'isolation réseau de `pentx.py`
(PR #77). D3b et D3d sont clôturés ; D3c est clôturé avec les sept modules
legacy réintégrés et la modification finale `phase_vuln.py` fusionnée via PR #89 `5f1df3d`.
D4 est fusionné via PR #64 (`1819bca`) et n'est plus une proposition ; Option A
est fusionnée via PR #93 (`8bc510e`), base historique de `main`. D5 est fusionné
via PR #94 (`ff11141`) : ADR-0018 est Accepté. E2a (PR #95 `773ad50`), E2b
(PR #96 `9533a92`), E3a.0/E3a.1 (PR #97 `ef78b36`), E3a.2 (PR #98 `b4a6075`)
et E3a.3 (PR #99 `72cc4c5`) sont fusionnés ; les ADR-0019, ADR-0020, ADR-0021
et ADR-0025 sont ratifiés Acceptés dans `docs/align-status-and-adrs`, tandis
que les ADR-0022 (E3b), ADR-0023 (E1) et ADR-0024 (E4) restent Proposés, non
implémentés et différés. E3a.2 livre le backend conteneur isolé rootless et
vérifié ; E3a.3 livre le relais proxy loopback épinglé par checksum, le
préflight et la CI conteneur ; `remote` reste différé. PR #100 (`e02c3ef`)
fusionne les ADR-0026 (marque `Projet-Shadow`, slug `projet-shadow`, runtime
`pentx` stable) et ADR-0027 (monorepo modulaire en place), Acceptés, aligne la
base documentaire, découple les dépendances et renomme la configuration racine
en `projet-shadow.jsonc`. PR #101 (`2d535a9`) met à jour l'URL de clone ; PR
#102 (`86f0e64`) ajoute `requirements.lock` épinglé par hashes ; PR #103
(`46bb47c`) fait consommer ce verrou par `install.sh` et la CI avec
`--require-hashes` ; PR #104 (`fbe82b9`) stabilise les fixtures AF_UNIX sous
`TMPDIR` long sans changer la limite runtime de 103 octets. `main` est à
`fbe82b9` (PR #104). E3b, E1 et E4 restent des propositions non implémentées
et non engagées ; D2c reste différé. Le lot documentaire
`docs/align-status-and-adrs` ne modifie aucun code runtime, `dev-env` ni
réglage GitHub.

## Prochaines étapes

1. D2 est terminé (D2a PR #69, D2b-1 PR #70, D2b-2 PR #71 `4136d0a`) ;
   D2c est différé. Les budgets ADR-0012 restent inchangés.
2. D3a–D3d sont fusionnés : D3a (PR #73), D3b (PR #74), D3c job/rapport dédié
   (PR #75, `ba699e2`) et D3d (PR #76, `3414ded`) ; les défauts D3b sont
   corrigés par PR #77, #79, #80 et #81, et la validation quasi-réelle
   loopback est disponible via PR #78. D3b et D3d sont clôturés ; D3c est
   clôturé avec la réintégration progressive des sept modules legacy
   (`owscan_wrapper.py` fusionné via PR #83 `0a31a83`, `tool_manager.py`
   fusionné via PR #84 `61b8834`, `pentx_common.py` fusionné via PR #85
   `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`,
   `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné
   via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`), sans
   modifier les seuils de
   couverture cœur `>= 85 %` et
   sûreté `>= 90 %`.
3. D5 est fusionné (PR #94 `ff11141` : ADR-0018 Accepté). E2a via PR #95
   (`773ad50`), E2b via PR #96 (`9533a92`), E3a.0/E3a.1 via PR #97
   (`ef78b36`), E3a.2 via PR #98 (`b4a6075`) et E3a.3 via PR #99 (`72cc4c5`)
   sont fusionnés. Les ADR-0019, ADR-0020, ADR-0021 et ADR-0025 sont ratifiés
   Acceptés ; les ADR-0022 (E3b), ADR-0023 (E1) et ADR-0024 (E4) restent
   Proposés, non implémentés et différés. PR #100 (`e02c3ef`) à PR #104
   (`fbe82b9`) sont fusionnés : ADR-0026/0027 Acceptés, URL de clone, verrou
   `requirements.lock`, consommation par `install.sh`/CI et fixtures AF_UNIX
   robustes sous `TMPDIR` long ; `main` est à `fbe82b9`. E3b, E1 et E4
   restent à valider séparément. D4 est fusionné (PR #64, `1819bca`) et
   Option A via PR #93 (`8bc510e`). D1 est cadré par ADR-0014, D2 par
   ADR-0015 et D3 par
   [`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md).

## D5 (fusionné), E2a/E2b/E3a.0-E3a.3 (fusionnés, ADR acceptés) et E3b/E1/E4 (propositions non implémentées)

- **D5 — cadre architectural/ADR** : fusionné via PR #94 (`ff11141`), sans code
  runtime, dépendance ni import AGPL.
  [ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md)
  (Accepté) fixe la matrice décision/perf et les portes d'entrée ; D2c reste
  différé.
- **E2a — scope évolutif versionné et `scope.propose`** : fusionné via PR #95
  (`773ad50`),
  [ADR-0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md)
  (Accepté), R-22. Preuve/justification obligatoires, auto-inclusion limitée au
  mandat initial signé, approbation opérateur asynchrone pour tout
  élargissement, denylist/zone interdite rejetée fail-closed, versions
  immuables et CAS.
- **E2b — proxy trafic et preuves réseau rejouables** : fusionné via PR #96
  (`9533a92`),
  [ADR-0020](../adr/0020-mandatory-traffic-proxy-and-replayable-evidence.md)
  (Accepté), R-23. Proxy local-first zéro-config et preuves réseau rejouables
  sans secret ; échec fermé sur contournement/indisponibilité/preuve invalide,
  budgets ADR-0012 inchangés.
- **E3a — sandbox shell/Kali et profils adaptatifs** : E3a.0/E3a.1 fusionnés
  via PR #97 (`ef78b36`), E3a.2 via PR #98 (`b4a6075`) et E3a.3 (relais proxy
  loopback épinglé par checksum, préflight, CI conteneur) via PR #99
  (`72cc4c5`),
  [ADR-0025](../adr/0025-adaptive-execution-profiles.md) et
  [ADR-0021](../adr/0021-sandboxed-shell-kali-execution-contract.md)
  (Acceptés), R-24/R-28. `local_constrained` est explicitement `non-sandboxed` ;
  le backend `isolated-container` exige un runtime rootless approuvé et vérifié
  avec image épinglée par digest, sans repli hôte silencieux ; `remote` reste
  différé.
- **E3b — outils/skills/MCP dynamiques en deux temps** : Proposé — non
  implémenté / différé,
  [ADR-0022](../adr/0022-two-stage-dynamic-tools-skills-mcp-promotion.md), R-25.
  `tool.propose` en sandbox uniquement, puis analyse
  statique/validation/approbation explicite liée aux hashes avant promotion
  déclarative dans `ModuleRegistry` via handlers revus.
- **E1 — planificateur événementiel persistant** : Proposé — non implémenté /
  différé, [ADR-0023](../adr/0023-persistent-event-driven-planner.md), R-26.
  État/événements durables et versionnés, replay déterministe, intention écrite
  avant dispatch, corruption fail-closed, p95 planner < 100 ms et budgets
  graphe inchangés.
- **E4 — orchestration hiérarchique bornée** : Proposé — non implémenté /
  différé, [ADR-0024](../adr/0024-bounded-hierarchical-orchestration.md),
  R-26/R-18. Plafonds de profondeur, fan-out, nœuds, concurrence,
  leases/timeouts et budgets ; chaque action reste gatée et auditée ; aucun
  swarm.
- Adaptations inspirées d'`artex-phantom`, sans import AGPL ; détails
  normatifs et tests futurs dans les ADR ci-dessus, `status.md`, `backlog.md`
  et `implementation-plan.md`.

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
| [0014](../adr/0014-compensation-runner-isolation.md) | Runner de compensation borné et fail-closed | [Résumé](adr-0014-summary.md) |
| [0015](../adr/0015-storage-retention-compaction-and-config.md) | Rétention, compaction et contrat de configuration | [Résumé](adr-0015-summary.md) |
| [0016](../adr/0016-evidence-artifact-write-integrity-and-poc-refresh.md) | Intégrité d'écriture des preuves et rafraîchissement PoC idempotent | [Résumé](adr-0016-summary.md) |
| [0017](../adr/0017-findings-schema-v3-engagement-mode-and-evidence-audit.md) | Schéma findings v3, mode d'engagement et journal d'audit des preuves | [Résumé](adr-0017-summary.md) |
| [0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md) | Cadre D5, matrice décision/perf et portes E1–E4 | [Résumé](adr-0018-summary.md) |
| [0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md) | Scope évolutif versionné et `scope.propose` | [Résumé](adr-0019-summary.md) |
| [0020](../adr/0020-mandatory-traffic-proxy-and-replayable-evidence.md) | Proxy trafic obligatoire et preuves réseau rejouables | [Résumé](adr-0020-summary.md) |
| [0021](../adr/0021-sandboxed-shell-kali-execution-contract.md) | Contrat d'exécution sandboxée shell/Kali | [Résumé](adr-0021-summary.md) |
| [0022](../adr/0022-two-stage-dynamic-tools-skills-mcp-promotion.md) | Outils/skills/MCP dynamiques en deux temps | [Résumé](adr-0022-summary.md) |
| [0023](../adr/0023-persistent-event-driven-planner.md) | Planificateur événementiel persistant | [Résumé](adr-0023-summary.md) |
| [0024](../adr/0024-bounded-hierarchical-orchestration.md) | Orchestration hiérarchique bornée | [Résumé](adr-0024-summary.md) |
| [0025](../adr/0025-adaptive-execution-profiles.md) | Profils d'exécution adaptatifs et lancement local borné | [Résumé](adr-0025-summary.md) |
| [0026](../adr/0026-projet-shadow-rename-and-runtime-identifiers.md) | Renommage de marque Projet-Shadow et identifiants runtime `pentx` stables | [Résumé](adr-0026-summary.md) |
| [0027](../adr/0027-modular-monorepo-in-place.md) | Monorepo modulaire en place | [Résumé](adr-0027-summary.md) |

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
| S5 | Impact business, dashboard, rapport exécutif + C1–C3 | Oui, PR #62 (`66a2416`, tag `pentx-autonomy-s5`) |
| C4 | CLI `pentx command` sur service clos et leases durables | Oui, PR #63 (`44c34cb`) |
| D4 | Stabilité benchmark et perf snapshot graphe | Oui, PR #64 (`1819bca`) |
| D6 | Garde-fou documentaire (liens, ADR, claims, checklist PR) | Oui, PR #65 (`c8c7869`) |
| D1 | Isolation processus et compensations (runner borné, câblage contrôleur) | Oui, PR #66 (`517f34b`), PR #67 (`9f55d68`) et clôture PR #68 (`006f83b`) |
| D2a | Cadrage documentaire rétention/compaction et ADR-0015 (sans code) | Oui, PR #69 (`7746dad`) |
| D2b-1 | Configuration centralisée, snapshot SQLite v2/migration, compaction graphe | Oui, PR #70 (`3e5eba3`) |
| D2b-2 | Rotation ops, preuves et CLI `pentx storage` | Oui, PR #71 (`4136d0a`) |
| D3a | Audit/contrat docs-only du harnais wrappers legacy | Oui, PR #73 (`ad35433`) |
| D3b | Harnais hermétique wrappers + baseline de couverture | Oui, PR #74 (`239320e`) |
| D3c | Job/rapport de couverture dédié puis réintégration progressive | Oui pour le job/rapport dédié, PR #75 (`ba699e2`) ; réintégration progressive terminée (`owscan_wrapper.py` PR #83 `0a31a83`, `tool_manager.py` PR #84 `61b8834`, `pentx_common.py` PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`) |
| D3d | Lab loopback opt-in, smoke, soak 4 h et runbook cible réelle | Oui, PR #76 (`3414ded`) |
| D3b/D3d follow-ups | HTTP brut, `--skip-nuclei`, isolation réseau opt-in, gate, `portid` XML, CSRF/BeautifulSoup | Oui, PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`), PR #81 (`b865414`) |
| Validation quasi-réelle loopback | Runner opt-in désactivé par défaut, garde loopback interne, rapport JSON rédigé | Oui, PR #78 (`4ef177e`) |
| Option A | Hygiène documentaire et packaging minimal | Oui, PR #93 (`8bc510e`) |
| D5 | Cadre architectural et ADR post-D4 (docs-only, sans code runtime) | Oui, PR #94 (`ff11141`) |
| E2a | Scope évolutif versionné et `scope.propose` | Oui, PR #95 (`773ad50`) |
| E2b | Proxy trafic et preuves réseau rejouables | Oui, PR #96 (`9533a92`) |
| E3a | Profils adaptatifs, backend local borné et conteneur isolé (ADR-0021/0025) | E3a.0/E3a.1 fusionnés PR #97 (`ef78b36`), E3a.2 PR #98 (`b4a6075`), E3a.3 PR #99 (`72cc4c5`) ; ADR-0021/0025 Acceptés |
| Baseline Projet-Shadow et packaging verrouillé | Marque, packaging et robustesse CI | Oui, PR #100 (`e02c3ef`), PR #101 (`2d535a9`), PR #102 (`86f0e64`), PR #103 (`46bb47c`), PR #104 (`fbe82b9`) |

## Avertissement de sécurité

Pentx ne doit être utilisé que sur des cibles explicitement autorisées. La
doctrine est fail-closed. S0 à S5 et C1–C4 sont implémentés ; S0, S3 et S5
(incluant C1–C3) sont promus dans `main` sous tags (`pentx-autonomy-s0`,
`pentx-autonomy-s3`, `pentx-autonomy-s5`). C4 (`pentx command`) est fusionné
dans `main` via PR #63 (`44c34cb`) et D4 via PR #64 (`1819bca`) ; C4 n'est pas
inclus dans le tag S5. D6 est fusionné via PR #65 (`c8c7869`), D1a via PR #66
(`517f34b`), D1b via PR #67 (`9f55d68`) et la clôture D1 via PR #68
(`006f83b`). D1 et D2 sont terminés ; D2a (ADR-0015) est fusionné via PR #69
(`7746dad`), D2b-1 via PR #70 (`3e5eba3`) et D2b-2 via PR #71 (`4136d0a`) ;
D2c est différé. D3 est validé et scindé en D3a–D3d : D3a (audit/contrat
docs-only) est fusionné via PR #73 (`ad35433`), D3b (harnais hermétique et
baseline) est fusionné via PR #74 (`239320e`), D3c (job/rapport de couverture
dédié) est fusionné via PR #75 (`ba699e2`) avec réintégration progressive
terminée (`owscan_wrapper.py` fusionné via PR #83 `0a31a83`,
`tool_manager.py` fusionné via PR #84 `61b8834`, `pentx_common.py` fusionné via
PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`), et D3d (lab loopback/smoke/soak/runbook cible
réelle) est fusionné via PR #76
(`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion). Les quatre défauts
préexistants D3b sont corrigés par PR #77 (`4a93593`, HTTP brut,
`--skip-nuclei`, isolation réseau opt-in `--offline`/`--loopback-only`),
PR #79 (`3a41b15`, profil de gate avant profil runtime), PR #80 (`78c80e8`,
`portid` XML nmap) et PR #81 (`b865414`, garde CSRF/import BeautifulSoup) ;
PR #78 (`4ef177e`) ajoute la validation quasi-réelle loopback opt-in
(`scripts/quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`,
garde loopback interne, rapport JSON rédigé), désactivée par défaut, tandis
que `--loopback-only` reste le mode distinct d'isolation réseau de `pentx.py`
(PR #77). D3b et D3d sont clôturés ; D3c est clôturé avec les sept modules
legacy réintégrés et la modification finale `phase_vuln.py` fusionnée via PR #89 `5f1df3d`. D4 est
fusionné via PR #64 (`1819bca`) et n'est plus une proposition. Option A est
fusionnée via PR #93 (`8bc510e`), base historique. D5 est fusionné via PR #94
(`ff11141`), E2a via PR #95 (`773ad50`), E2b via PR #96 (`9533a92`),
E3a.0/E3a.1 via PR #97 (`ef78b36`), E3a.2 via PR #98 (`b4a6075`) et E3a.3 via
PR #99 (`72cc4c5`). Les ADR-0019/0020/0021/0025 sont Acceptés ; ADR-0022/0023/
0024 restent Proposés, non implémentés et différés. PR #100 (`e02c3ef`) à
PR #104 (`fbe82b9`) sont fusionnés : ADR-0026/0027 Acceptés, URL de clone,
`requirements.lock`, consommation par `install.sh`/CI et fixtures AF_UNIX
robustes sous `TMPDIR` long ; `main` est à `fbe82b9`. E3a.2 livre le backend
conteneur isolé rootless et vérifié ; E3a.3 livre le relais proxy loopback
épinglé par checksum, le préflight et la CI conteneur ; `remote` reste différé.
D2c reste différé ; E3b, E1 et E4 restent des propositions non implémentées et
non engagées (mis à jour le 2027-01-02).
