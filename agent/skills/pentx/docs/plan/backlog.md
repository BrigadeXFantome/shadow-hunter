# Backlog

Statuts : `todo`, `in-progress`, `review`, `done`, `blocked`. Chaque PR référence
un ID et l'ADR associé.

Dernière mise à jour : 2026-12-30.

**État global :** Phase 0 et Sprints 0 à 3 `done`. S0 et S3 sont promus dans
`main` sous les tags `pentx-autonomy-s0` et `pentx-autonomy-s3` ; S1 et S2 sont
inclus dans la promotion S3. Sprint 4a `done` : S4a-1 à S4a-3 `done` et
fusionnés dans `feat/pentx-autonomy` (PR #44 et #45), S4a-4 `done` et fusionné
via PR #46 (`fb3f1e0`), S4a-5 `done` et fusionné via PR #47 (`1816fba`).
Sprint 4b `done` : S4b-1 à S4b-5 `done` et fusionnés dans
`feat/pentx-autonomy` via PR #48 à #52 (`7f0b983` pour S4b-5). Sprint 5
(tâches) `done` : S5-1 `done` (PR #54, `15c7347`) ; S5-2 `done` (PR #55,
`f2bb154`) ; S5-3 `done` (PR #56, `c351543`) ; S5-4 `done` (PR #57,
`ba21b61`) ; S5-5 `done` (PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58), `eacdaf8`).
Lots C1–C3 `done` : C1 (PR [#59](https://github.com/BrigadeXFantome/shadow-hunter/pull/59), `206ee69`),
C2 (PR [#60](https://github.com/BrigadeXFantome/shadow-hunter/pull/60), `ca83cc1`)
et C3 (PR [#61](https://github.com/BrigadeXFantome/shadow-hunter/pull/61), `63fd5af`)
sont fusionnés dans `feat/s5-business-ux` via PR #59 à #61 et inclus dans S5,
promu dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`) ; le tag S5
n'inclut pas `pentx command`. C4 (`pentx command`) est fusionné dans `main` via
PR #63 (`44c34cb`), D4 (stabilité benchmark/snapshots) via PR #64 (`1819bca`)
et D6 (garde-fou documentaire) via PR #65 (`c8c7869`). D1 (isolation processus
et compensations, ADR-0014) est `done` : D1a fusionné via PR #66 (`517f34b`)
et D1b via PR #67 (`9f55d68`) ; clôture D1 via PR #68 (`006f83b`). D2a
(rétention/compaction, ADR-0015) est `done` (docs-only, fusionné via PR #69
`7746dad`) ; D2b-1 est fusionné via PR #70 (`3e5eba3`) et D2b-2 via PR #71
(`4136d0a`) ; D2 est terminé et D2c est différé. D3 est validé et scindé en
D3a–D3d : D3a (audit/contrat docs-only) est `done` (PR #73), D3b (harnais
hermétique et baseline) est `done` (PR #74), D3c job/rapport dédié est `done`
(PR #75 `ba699e2`, réintégration progressive `done` : premier module
`owscan_wrapper.py` fusionné via PR #83 `0a31a83`, deuxième module
`tool_manager.py` fusionné via PR #84 `61b8834`, troisième module
`pentx_common.py` fusionné via PR #85 `32f3015`, quatrième module
`phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`) et D3d
(lab loopback/smoke/soak/runbook) est `done` (PR #76 `3414ded`, 17 tests D3d,
1330 tests OK à la fusion). Les quatre défauts préexistants D3b sont corrigés
par PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`) et PR #81
(`b865414`) ; PR #78 (`4ef177e`) ajoute la validation quasi-réelle loopback
opt-in (`scripts/quasi_real_validation.py --opt-in` ou
`PENTX_QUASI_REAL_OPT_IN=1`, garde loopback interne, rapport JSON rédigé),
tandis que `--loopback-only` reste le mode réseau distinct de `pentx.py`
(PR #77). D3b et D3d sont clôturés ; D3c est clôturé avec les sept modules
legacy réintégrés, dont `phase_vuln.py` fusionné via PR #89 (`5f1df3d`).
Lots 1–3 fusionnés via PR #90 (`1ccf40d`), PR #91 (`3775e23`) et PR #92
(`c349a54`) ; Option A est fusionnée via PR #93 (`8bc510e`). D4 est fusionné
(PR #64) et n'est plus une proposition ; D2c est différé. D5 est un lot
docs-only en revue (ADR-0018 Accepté, ADR-0019 à ADR-0024 Proposés, aucun code
runtime) ; E1–E4 restent des propositions. `main` est à `8bc510e` (mis à jour
le 2026-12-30). Voir [`status.md`](status.md) pour l'état courant unique.

## Phase 0 — Documentation bootstrap

Phase 0 terminée et fusionnée dans `feat/pentx-autonomy` via la PR
[#7](https://github.com/BrigadeXFantome/shadow-hunter/pull/7).

| ID | Tâche | Statut | Branche |
|---|---|---|---|
| D0-1 | Créer la branche programme et la branche docs | done | `feat/pentx-autonomy`, `docs/pentx-autonomy-bootstrap` |
| D0-2 | Rédiger VISION, GLOSSARY, README docs | done | `docs/pentx-autonomy-bootstrap` |
| D0-3 | Rédiger les 12 ADR et les résumés FR | done | `docs/pentx-autonomy-bootstrap` |
| D0-4 | Rédiger design, plan, sprints, dev, ops, schémas | done | `docs/pentx-autonomy-bootstrap` |
| D0-5 | Aligner AGENTS, README, SKILL et la CI | done | `docs/pentx-autonomy-bootstrap` |
| D0-6 | Commit, push, PR et checkpoint | done | `docs/pentx-autonomy-bootstrap` |

## Sprint 0 — Fondations

| ID | Tâche | ADR | Statut | Dépend de |
|---|---|---|---|---|
| S0-1 | WAL hash-chain, replay, corruption | ADR-0011 | done | D0 |
| S0-2 | Ledger TTL/rejeu/altération | ADR-0001 | done | S0-4 |
| S0-3 | Auth API token 0600 + `pentx auth init` | ADR-0009 | done | S0-2 |
| S0-4 | Scope baseline fail-closed, IDN/IPv6 | ADR-0002 | done | D0 |
| S0-5 | Preuves Confirmed + redaction + HTML | ADR-0010 | done | S0-1 |
| S0-6 | Suppression shell=True, clé en dur, flags cassés | ADR-0010 | done | D0 |
| S0-7 | CI, cache pip, CodeQL, lint/type/security | ADR-0012 | done | D0 |
| S0-8 | Cache de gate cible/policy/epoch | ADR-0003 | done | S0-2, S0-4 |
| S0-T | Branche `test/refactor-doctrine`, nouveaux tests d'abord | ADR-0001/0002/0004 | done | S0-1, S0-4 |

Sprint 0 terminé : porte programme via PR
[#19](https://github.com/BrigadeXFantome/shadow-hunter/pull/19) (`4149c25`),
promotion dans `main` via PR
[#20](https://github.com/BrigadeXFantome/shadow-hunter/pull/20) (`a1df4e7`) et
tag `pentx-autonomy-s0`.

## Sprint 1 — Mandat et scope

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S1-1 | Module de mandat HMAC | ADR-0001 | done |
| S1-2 | Ledger v2 + migration | ADR-0001 | done |
| S1-3 | ScopeResolver complet | ADR-0002 | done |
| S1-4 | Attestation ephemeral deux signaux | ADR-0002 | done |
| S1-5 | Intégration gate/CLI, wizard et amendements dynamiques | ADR-0001 | done |

Sprint 1 terminé : S1-1 à S1-5 via PR #21–#25, puis intégrés dans
`feat/pentx-autonomy` via la PR
[#26](https://github.com/BrigadeXFantome/shadow-hunter/pull/26) (`b8c76ba`). Pas
de porte `main` distincte : S1 est inclus dans la promotion S3.

## Sprint 2 — Budget et bruit adaptatif

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S2-1 | RiskBudget réservations/règlements | ADR-0003 | done |
| S2-2 | Calibration baseline bornée | ADR-0003 | done |
| S2-3 | DetectionScore | ADR-0003 | done |
| S2-4 | Circuit breaker et suspension 80 % | ADR-0003 | done |
| S2-5 | Planner v1 orienté coût | ADR-0003/0006 | done |

Sprint 2 terminé et clôturé le 2026-12-19 (S2-5 via PR
[#31](https://github.com/BrigadeXFantome/shadow-hunter/pull/31), commit
`105a67c` ; clôture via PR
[#32](https://github.com/BrigadeXFantome/shadow-hunter/pull/32), commit
`e958c27`). Pas de porte `main` distincte : S2 est inclus dans la promotion S3.

## Sprint 3 — Destruction et suspension

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S3-1 | Modèle de tiers | ADR-0004 | done |
| S3-2 | Fenêtres signées | ADR-0004 | done |
| S3-3 | Batch destructif + ephemeral | ADR-0004 | done |
| S3-4 | Compensation | ADR-0004 | done |
| S3-5 | Suspension de branche | ADR-0004 | done |

Sprint 3 terminé et clôturé le 2026-12-21. S3-1 à S3-5 sont fusionnés dans
`feat/s3-destruction` (S3-5 via PR
[#38](https://github.com/BrigadeXFantome/shadow-hunter/pull/38), commit
`de08f9b`) ; la clôture (revue sécurité, démo contrôlée, documentation,
correctif des statuts d'action et 816 tests) est fusionnée dans
`feat/pentx-autonomy` via la PR
[#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) (`399d35e`). Le
durcissement CodeQL a suivi via la PR
[#41](https://github.com/BrigadeXFantome/shadow-hunter/pull/41) (`83dae0e`,
818 tests verts), la synchronisation de `main` via la PR
[#42](https://github.com/BrigadeXFantome/shadow-hunter/pull/42) (`88cacd0`,
arbre inchangé), puis la promotion squash dans `main` via la PR
[#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40) (`d08bfbd`) avec
le tag `pentx-autonomy-s3`.

## Sprint 4a — AssetGraph

**Statut : `done` — aucune tâche `in-progress`.** Dépend de S0–S3. S4a-1 à
S4a-3 fusionnés dans `feat/pentx-autonomy` via `feat/s4a-asset-graph-core` (PR
#44 et #45) ; S4a-4 `done` et fusionné via PR #46 (`fb3f1e0`) ; S4a-5 `done` et
fusionné via PR #47 (`1816fba`). Pas de porte `main` : livraison dans le
programme comme prérequis de S4b/S5. Critères d'acceptation :
[`sprint-4a-asset-graph.md`](sprint-4a-asset-graph.md).

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S4a-1 | Modèle de graphe | ADR-0005 | done |
| S4a-2 | Event sourcing + snapshot | ADR-0005/0011 | done |
| S4a-3 | Découverte/enrichissement/corrélation | ADR-0005 | done |
| S4a-4 | Confiance et invalidation | ADR-0007 | done |
| S4a-5 | Benchmark 10k/50k et confidentialité | ADR-0012 | done |

## Sprint 4b — Coût dynamique et planner

**Statut : `done` — S4b-1 `done` et fusionné via PR
[#48](https://github.com/BrigadeXFantome/shadow-hunter/pull/48) (`85adba5`) ;
S4b-2 `done` et fusionné via PR
[#49](https://github.com/BrigadeXFantome/shadow-hunter/pull/49) (`7331d64`) ;
S4b-3 `done` et fusionné via PR
[#50](https://github.com/BrigadeXFantome/shadow-hunter/pull/50) (`3300986`) ;
S4b-4 `done` et fusionné via PR
[#51](https://github.com/BrigadeXFantome/shadow-hunter/pull/51) (`acebb5e`) ;
S4b-5 `done` et fusionné via PR
[#52](https://github.com/BrigadeXFantome/shadow-hunter/pull/52) (`7f0b983`).**
Dépend de S4a (AssetGraph) et de la baseline S2 (budget, détection, planner v1).
Branche prévue : `feat/s4b-dynamic-cost-planner` depuis `feat/pentx-autonomy`.
Pas de porte `main` : livraison dans le programme avant S5. Critères
d'acceptation : [`sprint-4b-dynamic-cost-planner.md`](sprint-4b-dynamic-cost-planner.md).

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S4b-1 | DynamicCostEngine | ADR-0006 | done |
| S4b-2 | Goal selectors | ADR-0006 | done |
| S4b-3 | Dijkstra/A*/k-shortest | ADR-0006 | done |
| S4b-4 | Alternatives et rationale | ADR-0006 | done |
| S4b-5 | Fallback greedy dégradé | ADR-0012 | done |

## Sprint 5 — Business et UX

**Statut : `done` et promu dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`) — S5-1 `done`
(PR #54, `15c7347`), S5-2 `done` (PR #55, `f2bb154`), S5-3 `done` (PR #56,
`c351543`), S5-4 `done` (PR #57, `ba21b61`), S5-5 `done` (PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58), `eacdaf8`),
C1 `done` (PR [#59](https://github.com/BrigadeXFantome/shadow-hunter/pull/59), `206ee69`),
C2 `done` (PR [#60](https://github.com/BrigadeXFantome/shadow-hunter/pull/60), `ca83cc1`),
C3 `done` (PR [#61](https://github.com/BrigadeXFantome/shadow-hunter/pull/61), `63fd5af`).**
Promu dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`).
Dépend de S3, S4a et S4b ; S5 inclut les contrats runtime, le registre de
modules et les bindings C1–C3, sans `pentx command` dans le tag S5.
Branche de sprint : `feat/s5-business-ux` depuis `feat/pentx-autonomy`.
C4 (`pentx command`) est livré séparément et fusionné dans `main` via PR #63
(`44c34cb`). Critères d'acceptation :
[`sprint-5-business-ux.md`](sprint-5-business-ux.md).

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S5-1 | Business impact et cost models | ADR-0008 | done |
| S5-2 | Rapport exécutif print-ready | ADR-0009/0010 | done |
| S5-3 | Dashboard CLI/Web | ADR-0009 | done |
| S5-4 | Modes et notifications | ADR-0009 | done |
| S5-5 | Honnêteté docs + release | — | done |

### Lots runtime C1–C3 inclus dans la porte S5

| ID | Tâche | ADR | Statut | PR |
|---|---|---|---|---|
| C1 | Contrats runtime partagés, `CommandService`, leases, idempotence, audit hash-chaîné et pilote `branch.resume` | ADR-0013 | done | [#59](https://github.com/BrigadeXFantome/shadow-hunter/pull/59) (`206ee69`) |
| C2 | `ModuleRegistry` immuable, catalogue strict `config/modules.json`, cohérence `CommandRegistry` | ADR-0013 | done | [#60](https://github.com/BrigadeXFantome/shadow-hunter/pull/60) (`ca83cc1`) |
| C3 | `ModuleBindingRegistry` immuable et plan `mission-core` → `branch.resume` | ADR-0013 | done | [#61](https://github.com/BrigadeXFantome/shadow-hunter/pull/61) (`63fd5af`) |

C1–C3 sont fusionnés dans `feat/s5-business-ux` et inclus dans S5, promu dans
`main` via PR #62. Ils n'ajoutent ni chargement dynamique, ni autorité, ni
commande `pentx command` dans le tag S5.

## C4 — `pentx command` (`done`, fusionné via PR #63)

**Statut : fusionné dans `main` via PR #63 (`44c34cb`).** Correctifs inclus :

- régression d'aide dans `pentx.py` corrigée (`RawDescriptionHelpFormatter` et
  épilogue multi-lignes) ;
- instanciation prématurée de `MissionController` dans `command_cli.py:454`
  remplacée par `_LazyMissionController`, résolu uniquement dans
  `resume_branch` après validation du lease et hors rejeu.

## D4 — stabilité benchmark et performance snapshot (`done`)

**Statut : fusionné dans `main` via PR #64 (`1819bca`).** Benchmark par défaut
à 20 samples mesurés après 2 warm-ups, assertions JSON en CI, et chemins rapides
de chargement de snapshot sans affaiblissement des validations, de l'intégrité
ni du scan de secrets.

## D6 — garde-fou de dérive documentaire (`done`)

**Statut : fusionné dans `main` via PR #65 (`c8c7869`).** Ajoute
`scripts/tests/test_docs_consistency.py` (liens relatifs, index/résumés ADR,
documents canoniques, cohérence des constantes runtime/benchmark et checklist
PR), la ligne D6 du template de PR, et l'alignement des statuts.

## D1 — isolation processus et compensations (`done`, ADR-0014)

**Statut : D1a fusionné via PR #66 (`517f34b`) ; D1b fusionné via PR #67
(`9f55d68`) ; D1 clôturé.**

| ID | Tâche | Statut | Notes |
|---|---|---|---|
| D1a | Runner borné `compensation_runner.py` | done | PR #66 (`517f34b`) : protocole JSON `pentx-compensation-runner/1`, worker subprocess par opération, allowlist (`noop` par défaut), limites, scan de secrets, timeout/annulation/reap, `in-process-explicit` sur opt-in, tests runner et smoke Termux |
| D1b | Câblage `CompensationController` et traces | done | PR #67 (`9f55d68`) : runner subprocess par défaut, simulation `noop` via runner sans fallback, traces `execution_mode`/`explicit_opt_in`/`fallback_used`, mapping d'erreurs et tests d'intégration ; validation locale OK (47 tests ciblés, suite complète 1236 tests), CI PR 7/7 verte |

## D2 — rétention, compaction, schéma SQLite et preuves (D2 `done`, D2a/D2b-1/D2b-2 `done`, D2c différé)

**Statut : D2a `done` (docs-only, PR #69 `7746dad`, ADR-0015) ; D2b-1 `done`
(PR #70 fusionnée, `3e5eba3`) ; D2b-2 `done` (PR #71 fusionnée, `4136d0a`) ;
D2 terminé, D2c différé.**

| ID | Tâche | Statut | Notes |
|---|---|---|---|
| D2a | Cadrage, ADR-0015, contrat de configuration et politique de rétention | done (docs-only) | ADR-0015 + résumé FR : `StorageRetentionConfig` centralisé et fail-closed, seuils logiques 8 MiB / 4 archives ops et 64 MiB (ou explicite) pour la compaction graphe sans suppression d'archives, aucune purge automatique audit/graphe/preuves, statut avec seuils actifs et sources, snapshot v2/migration explicite, ledger d'audit ; fusionné dans `main` via PR [#69](https://github.com/BrigadeXFantome/shadow-hunter/pull/69) (`7746dad`) |
| D2b-1 | `storage_retention.py`, snapshot v2/migration, compaction graphe | done | Fusionné dans `main` via PR [#70](https://github.com/BrigadeXFantome/shadow-hunter/pull/70) (`3e5eba3`, squash de `d14a901` + `954eb4c`) : `StorageRetentionConfig` validé avec précédence et sources, ledger hash-chaîné `mission/retention.jsonl`, snapshot SQLite v2 avec lecture v1 sans auto-migration et migration explicite avec backup `.v1.bak`, compaction graphe par seuil ou explicite avec archives immuables, checkpoints et reprise fail-closed ; validation à la fusion : 1263 tests OK, couverture 87,8 %, `ruff`/`mypy`/`bandit -lll`/`compileall`/`git diff --check` OK, benchmarks graphe et planner pass, CI PR 7/7 verte |
| D2b-2 | Rotation ops, preuves et CLI `pentx storage` | done | Fusionné dans `main` via PR [#71](https://github.com/BrigadeXFantome/shadow-hunter/pull/71) (`4136d0a`, squash de `0e72d13` + `1b400a3`) : rotation aux frontières d'enregistrement en archives `<stem>.segment-<seq:06d>.jsonl` avec `ops_rotation` audité et plafond `8 MiB`/`4` archives, lecteurs agrégés trace/gate-audit/rapport/observation, inventaire et purge explicite `--confirm` des preuves vérifiées SHA-256 avec downgrade `Confirmed`→`Suspected` et audit intent/result, nettoyage des propositions expirées non consommées, CLI `pentx storage status|compact|prune` (status lecture seule, JSON déterministe, `--confirm` pour les mutations) ; validation à la fusion : 1280 tests OK, couverture globale 87,6 % (sûreté 93,4 %), `compileall`/`pyflakes` ciblé/`test_docs_consistency`/`git diff --check` OK, CI PR #71 7/7 verte (quality/mypy, CodeQL, analyze, Python 3.11–3.14), benchmark planner OK, benchmark graphe à reconfirmer sur appareil au repos (échec p95 load+plan sous throttling, reproduit sur `3e5eba3`) ; append actif sans fsync par enregistrement, archives/ledger fsyncés ; `ruff` indisponible et `mypy` en erreur d'environnement lors de la validation locale, mais la CI quality/mypy a validé les correctifs `1b400a3` |
| D2c | Généralisation aux autres chaînes d'audit | différé | Hors D2b ; suivra le même ledger/config sans seuils codés en dur |

## D3 — Harnais wrappers legacy et validation réelle/soak

D3 est validé le 2026-12-27 et scindé en D3a–D3d ; D3b et D3d sont clôturés. Contrat de référence :
[`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md).

Décisions acceptées : les 7 fichiers exclus sont dans le périmètre avec un
traitement séparé de `pentx_common.py` ; un job/rapport de couverture dédié
avec plancher explicite précède la réintégration progressive au dénominateur
principal, sans jamais abaisser les seuils cœur `>= 85 %` ni sûreté `>= 90 %` ;
la validation réelle automatisée reste limitée au lab loopback et toute cible
réelle exige une autorisation opérateur explicite en manuel ; les seams de test
déterministes sont acceptés mais tout correctif de sécurité est isolé dans un
commit/PR distinct ; le smoke court est opt-in et le soak complet de 4 h est
manuel/nightly, jamais dans la CI PR par défaut.

| ID | Tâche | Statut | Notes |
|---|---|---|---|
| D3a | Audit/contrat docs-only du harnais wrappers legacy | done | Fusionné dans `main` via PR [#73](https://github.com/BrigadeXFantome/shadow-hunter/pull/73) (`ad35433`) : inventaire des 7 modules exclus (4 853 lignes), tests existants, limites de sûreté/contexte, décisions D3, modes de validation, planchers de couverture dédiés (`>= 70 %` agrégé et `>= 60 %` par wrapper legacy ; `>= 75 %` séparé pour `pentx_common.py`), seams et critères d'acceptation ; aucun changement runtime/test/CI/couverture |
| D3b | Harnais hermétique wrappers + baseline de couverture | done | Fusionné dans `main` via PR [#74](https://github.com/BrigadeXFantome/shadow-hunter/pull/74) (`239320e`) : faux binaires temporaires, fixtures HTTP loopback, vrais `RunContext`/gate/scope, 23 tests hermétiques phases/wrappers/`pentx_common`, parsing/erreurs/timeouts, baseline [`../dev/d3b-coverage-baseline.md`](../dev/d3b-coverage-baseline.md) (1303 tests OK ; six wrappers legacy 84,1 %, `pentx_common.py` 80,3 %, total 82,7 %) sans modifier `pyproject.toml` ni les seuils ; les quatre défauts préexistants sont corrigés par PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`) et PR #81 (`b865414`) ; D3b clôturé |
| D3c | Job/rapport de couverture dédié puis réintégration progressive | done (job/rapport dédié et réintégration progressive terminés) | Job/rapport dédié fusionné dans `main` via PR #75 (`ba699e2`) : `coverage-legacy` Python 3.11–3.14, planchers `>= 70 %` agrégé / `>= 60 %` par wrapper / `>= 75 %` séparé `pentx_common.py`, échec fermé, rapport [`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md) ; validation locale 1313 tests OK, six wrappers 84,0 %, `pentx_common.py` 80,3 %, cœur 87,6 %, sûreté 93,4 %, `pyproject.toml` inchangé. Première étape de réintégration progressive fusionnée via PR #83 (`0a31a83`) : `owscan_wrapper.py` retiré de `omit` (`scripts/pyproject.toml`), `tests/test_owscan_wrapper.py` (4 tests directs), 91/91 statements (100,0 %), cœur 87,7 %, sûreté 93,4 %, suite 1363 tests OK, six wrappers 84,1 %, `pentx_common.py` 80,9 %, `ruff`/`mypy`/`bandit`/`compileall`/`benchmark_planner.py` OK. Deuxième étape fusionnée via PR #84 (`61b8834`) : `tool_manager.py` retiré de `omit`, tests hermétiques directs préexistants `ToolManagerHermeticTests` (4 tests) et `test_security_hygiene.py`, 126/131 statements (96,2 %), cœur 87,8 % (35 049 statements, 4 293 manqués), sûreté 93,4 %, suite 1363 tests OK, six wrappers 84,1 %, `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py` OK. Troisième étape fusionnée via PR #85 (`32f3015`) : `pentx_common.py` retiré de `omit`, tests directs et indirects existants (`test_hermetic_common.py`, `test_common_store.py`, `test_security_hygiene.py`, `test_network_policy.py` et appelants), 807/998 statements (80,9 %), cœur 87,6 % (36 047 statements, 4 482 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, six wrappers 84,1 %, `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK. Quatrième étape fusionnée via PR #86 (`03f2fd7`) : `phase_scan.py` retiré de `omit`, tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants), 336/379 statements (88,7 %), cœur 87,6 % (36 426 statements, 4 527 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, six wrappers 84,1 %, `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK. Cinquième étape fusionnée via PR #87 (`7485490`) : `phase_recon.py` retiré de `omit`, tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants), 306/366 statements (83,6 %), cœur 87,5 % (36 792 statements, 4 585 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, six wrappers 84,1 %, `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK. Sixième étape fusionnée via PR #88 (`f3bdc93`) : `phase_exploit.py` retiré de `omit`, tests directs et indirects existants (`test_hermetic_phases.py`, `test_phase_exploit_profile.py`, `test_security_hygiene.py` et appelants), 218/275 statements (79,3 %), cœur 87,5 % (37 067 statements, 4 644 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, six wrappers 84,1 %, `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK. Septième et dernière étape fusionnée via PR #89 (`5f1df3d`) : `phase_vuln.py` retiré de `omit` (liste vide), tests directs et indirects existants (`test_hermetic_phases.py`, `test_security_hygiene.py` et appelants), 330/432 statements (76,4 %), cœur 87,3 % (37 499 statements, 4 746 manqués), sûreté 93,4 % (11 388 statements, 746 manqués), suite 1363 tests OK, rapport dédié six wrappers 84,1 %, `pentx_common.py` 80,9 %, `ruff`/`mypy` (73 fichiers)/`bandit`/`compileall`/`benchmark_planner.py`/`test_docs_consistency.py` OK ; aucun module exclu, `main` à `c349a54` (2026-12-30) |
| D3d | Lab loopback, smoke, soak 4 h et runbook cible réelle | done | Fusionné dans `main` via PR [#76](https://github.com/BrigadeXFantome/shadow-hunter/pull/76) (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion) : `scripts/d3d_validation.py` opt-in désactivé par défaut, lab loopback avec garde réseau et vrais contextes mandat/gate/safe-mode/scope (refus externe, refus Tier 3), smoke 2 s par défaut, soak 4 h simulé/configurable manuel ou nightly via `.github/workflows/d3d-soak.yml` (jamais PR), résistance `ok`/`403`/`429`/`503`/`rate_limit`/`reset` avec 2 tentatives max et backoff plafonné, bornes durée/timeout/espace/mémoire/nettoyage/fuites, checkpoints et rapports JSON atomiques rédigés, rétention explicite `--keep-artifacts`, `scripts/tests/test_d3d_validation.py` (17 tests dont soak 4 h à horloge simulée), runbook [`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md) ; seuils cœur/sûreté inchangés, aucun réseau externe en CI ; D3d clôturé |
| D3b/D3d follow-ups | Correctifs des défauts préexistants D3b | done | PR #77 (`4a93593`, HTTP brut, `--skip-nuclei`, isolation réseau opt-in `--offline`/`--loopback-only`), PR #79 (`3a41b15`, profil de gate avant profil runtime), PR #80 (`78c80e8`, `portid` XML nmap) et PR #81 (`b865414`, garde CSRF/import BeautifulSoup) fusionnées dans `main` ; D3b et D3d clôturés |
| Quasi-réel loopback | Validation quasi-réelle opt-in | done | PR #78 (`4ef177e`) : `scripts/quasi_real_validation.py` désactivé par défaut (`--opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`, `--report`), garde loopback interne, rapport JSON rédigé ; n'accepte pas `--loopback-only` (mode réseau distinct de `pentx.py`, PR #77) |

## Lot 3 — schéma findings v3, mode d'engagement et audit des preuves

Décision normative : [ADR-0017](../adr/0017-findings-schema-v3-engagement-mode-and-evidence-audit.md)
et [résumé FR](adr-0017-summary.md). Lot 3 fusionné via PR #92 (`c349a54`).

| ID | Tâche | Statut | Notes |
|---|---|---|---|
| 3A-1 | Schéma findings v3 et propagation de `engagement_mode` | done | `943685c` : `SCHEMA_VERSION = 3`, modes `client`/`lab`/`ctf`, compatibilité v1/v2 sans invention, rejet des versions futures/conflits, propagation contexte → finding/artefact, champs de chaînage interdits dans les artefacts |
| 3A-2 | Persistance et fusion `FindingsStore` v3 | done | `5cde5ff` : nouvelles écritures avec mode en v3, ajouts legacy sans mode conservés en v2 et `Confirmed`, promotion/propagation explicite, fusions de répertoires sans réécriture des sources, conflits rejetés |
| 3B | Journal d'audit des preuves `evidence_audit.jsonl` | done | `a33d7df` : `audit_journal.py` et compatibilité `evidence_audit.py`, JSONL canonique hash-chaîné `schema_version = 1`, verrouillage/fsync/`0600`, vérification d'intégrité, rejet des champs secrets/bruts, événements store/prune, échec d'audit bloquant les mutations |
| 3C | ADR-0017, alignement documentaire et garde-fous de cohérence | done | ADR-0017 + résumé FR, mise à jour design/plan/statut/risques/acceptation/release/testing, README/SKILL/CHANGELOG et `test_docs_consistency.py` alignés sur les constantes runtime ; fusionné via PR #92 (`c349a54`) |

## D5 (docs-only, en revue) et propositions E1–E4 (sans engagement)

D5 est un lot **docs-only en revue** sur `docs/lot-d5-architecture-adrs` (non
fusionné, base `main` `8bc510e` après Option A/PR #93) : ADR-0018 est Accepté,
ADR-0019 à ADR-0024 sont Proposés, D2c reste différé, aucun code runtime n'est
écrit. E1–E4 restent des **propositions sans engagement** d'implémentation, de
calendrier ou de priorité ; ils ne modifient pas S5 et chaque implémentation
future exigera l'acceptation de son ADR cible et un lot séparé. D2a (ADR-0015),
D2b-1 (PR #70) et D2b-2 (PR #71) sont fusionnés ; D2 est terminé et D2c est
différé. D4 est fusionné (PR #64) et ne fait plus partie des propositions. D3
est validé et suivi séparément ci-dessus (D3a–D3d fusionnés, D3b/D3d clôturés,
D3c réintégration progressive `done` : `owscan_wrapper.py` fusionné PR #83
`0a31a83`, `tool_manager.py` fusionné PR #84 `61b8834`, `pentx_common.py`
fusionné PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`,
`phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via
PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d` ;
correctifs PR #77/#79/#80/#81, quasi-réel PR #78 et Lots 1–3 PR #90/#91/#92
fusionnés).

| ID | Proposition | Dépendances / notes |
|---|---|---|
| D5 | Cadre architectural, matrice décision/perf et ADR des adaptations post-D4 | Docs-only en revue (non fusionné) : [ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md) Accepté, [ADR-0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md) à [ADR-0024](../adr/0024-bounded-hierarchical-orchestration.md) Proposés ; aucun import AGPL ni dépendance. |
| E2a | Scope évolutif versionné et `scope.propose` | GO prioritaire, cible ADR-0019, R-22 ; propositions seules avec preuve/justification, auto-inclusion limitée au mandat initial signé, approbation opérateur asynchrone pour tout élargissement, denylists/zones interdites fail-closed, versions immuables/CAS, hors chemin chaud (gate p95 < 20 ms). |
| E2b | Proxy trafic obligatoire et preuves réseau rejouables | GO conditionnel après E2a, cible ADR-0020, R-23 ; trafic actif via proxy, échec fermé sur contournement/indisponibilité/preuve invalide, preuves rejouables sans secret, budget dédié proxy p95 < 50 ms CI / < 150 ms Termux, budgets ADR-0012 inchangés. |
| E3a | Contrat d'exécution sandboxée shell/Kali | GO conditionnel (runtime conteneur + revue sécurité requis), cible ADR-0021, R-24/R-28 ; conteneur éphémère isolé, ressources bornées, corrélation `BranchLease`/`ActorRef`/`request_id`, aucun secret/chemin hôte, aucun repli hôte si indisponible. |
| E3b | Outils/skills/MCP dynamiques en deux temps | GO conditionnel après E3a/E2b, cible ADR-0022, R-25 ; `tool.propose` en sandbox uniquement, puis analyse statique/validation/approbation explicite liée aux hashes avant promotion déclarative dans `ModuleRegistry` via handlers revus. |
| E1 | Planificateur événementiel persistant | GO étude/ADR, implémentation dans un lot séparé après D5, cible ADR-0023, R-26 ; état/événements durables versionnés, replay déterministe, intention avant dispatch, replay sans réseau/outil, corruption fail-closed, p95 planner < 100 ms et budgets graphe inchangés. |
| E4 | Orchestration hiérarchique bornée | Implémentation différée après E1, cible ADR-0024, R-26/R-18 ; plafonds de profondeur/fan-out/nœuds/concurrence/leases/timeouts/budgets, chaque action gatée et auditée, aucun swarm. |

D5 — adaptations architecturales inspirées d'artex-phantom (propositions sans
implémentation dans S5 ; détail normatif dans les ADR ci-dessus) :

- **Scope évolutif versionné / `scope.propose`** : preuve et justification
  obligatoires ; auto-inclusion stricte uniquement si couverte par le mandat
  initial signé ; approbation opérateur asynchrone pour tout élargissement ;
  rejet fail-closed de toute denylist ou zone interdite ; versions immuables,
  CAS et audit (ADR-0019).
- **Proxy trafic obligatoire** : point de contrôle réseau central pour le scope
  actif et le rate limiting, preuves rejouables pour `ObservationService`,
  aucun contournement ni repli direct, hôte sans isolation = refus (ADR-0020).
- **Exécution shell / outils Kali sandboxée** : conteneur éphémère isolé,
  ressources bornées, tracé par `BranchLease`, `ActorRef` et `request_id`,
  aucun secret/chemin hôte, aucun fallback hôte (ADR-0021).
- **Création dynamique d'outils / skills / MCP en deux temps** : prototypage
  en sandbox via `tool.propose`, puis analyse statique/validation et approbation
  liée aux hashes avant promotion déclarative dans `ModuleRegistry`, sans
  chargement dynamique (ADR-0022).
- **Planificateur événementiel persistant et orchestration hiérarchique
  bornée** : planner durable/rejouable après D5 (ADR-0023), orchestration à
  bornes explicites étudiée après E1 (ADR-0024).

## Suivi non bloquant

- Benchmark graphe CI : le premier passage S5-5 en Python 3.12 avait mesuré un p95 load+plan froid de 896,457 ms contre le budget CI de 750 ms, vert après relance. D4 a été fusionné (PR #64) pour stabiliser la mesure ; suivre la marge aux prochains passages.
