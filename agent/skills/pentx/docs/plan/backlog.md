# Backlog

Statuts : `todo`, `in-progress`, `review`, `done`, `blocked`. Chaque PR référence
un ID et l'ADR associé.

Dernière mise à jour : 2026-12-24.

**État global :** Phase 0 et Sprints 0 à 3 `done`. S0 et S3 sont promus dans
`main` sous les tags `pentx-autonomy-s0` et `pentx-autonomy-s3` ; S1 et S2 sont
inclus dans la promotion S3. Sprint 4a `done` : S4a-1 à S4a-3 `done` et
fusionnés dans `feat/pentx-autonomy` (PR #44 et #45), S4a-4 `done` et fusionné
via PR #46 (`fb3f1e0`), S4a-5 `done` et fusionné via PR #47 (`1816fba`).
Sprint 4b `done` : S4b-1 à S4b-5 `done` et fusionnés dans
`feat/pentx-autonomy` via PR #48 à #52 (`7f0b983` pour S4b-5). Sprint 5
(tâches) `done` : S5-1 `done` (fusionné via PR #54, `15c7347`) ; S5-2 `done`
(fusionné via PR #55, `f2bb154`) ; S5-3 `done` (fusionné via PR #56,
`c351543`) ; S5-4 `done` (fusionné via PR #57, `ba21b61`) ; S5-5 `done`
(fusionné dans `feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58), `eacdaf8`).
Prochaine étape : revue sécurité et démo contrôlée de la porte S5. Seule la
porte S5 promeut vers `main` avec le tag `pentx-autonomy-s5`.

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

**Statut : `done` (tâches) — S5-1 `done` (PR #54, `15c7347`), S5-2 `done`
(PR #55, `f2bb154`), S5-3 `done` (PR #56, `c351543`), S5-4 `done` (PR #57,
`ba21b61`), S5-5 `done` (fusionné dans `feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58), `eacdaf8`).**
Porte de promotion S5 restante (revue sécurité, démo contrôlée, promotion/tag).
Dépend de S3, S4a et S4b.
Branche de sprint : `feat/s5-business-ux` depuis `feat/pentx-autonomy`.
**Seule prochaine porte de promotion programme → `main`**, avec le tag
`pentx-autonomy-s5`. Critères d'acceptation :
[`sprint-5-business-ux.md`](sprint-5-business-ux.md).

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S5-1 | Business impact et cost models | ADR-0008 | done |
| S5-2 | Rapport exécutif print-ready | ADR-0009/0010 | done |
| S5-3 | Dashboard CLI/Web | ADR-0009 | done |
| S5-4 | Modes et notifications | ADR-0009 | done |
| S5-5 | Honnêteté docs + release | — | done |

## Suivi non bloquant

- Benchmark graphe CI : premier passage S5-5 en Python 3.12 : p95 load+plan froid 896,457 ms contre budget CI 750 ms, vert après relance. Suivre la marge aux prochains passages.
