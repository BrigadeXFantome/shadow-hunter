# Backlog

Statuts : `todo`, `in-progress`, `review`, `done`, `blocked`. Chaque PR référence
un ID et l'ADR associé.

## Phase 0 — Documentation bootstrap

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

## Sprint 1 — Mandat et scope

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S1-1 | Module de mandat HMAC | ADR-0001 | done |
| S1-2 | Ledger v2 + migration | ADR-0001 | done |
| S1-3 | ScopeResolver complet | ADR-0002 | done |
| S1-4 | Attestation ephemeral deux signaux | ADR-0002 | done |
| S1-5 | Intégration gate/CLI, wizard et amendements dynamiques | ADR-0001 | done |

## Sprint 2 — Budget et bruit adaptatif

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S2-1 | RiskBudget réservations/règlements | ADR-0003 | done |
| S2-2 | Calibration baseline bornée | ADR-0003 | done |
| S2-3 | DetectionScore | ADR-0003 | done |
| S2-4 | Circuit breaker et suspension 80 % | ADR-0003 | done |
| S2-5 | Planner v1 orienté coût | ADR-0003/0006 | done |

Sprint 2 terminé et fusionné le 2026-12-19 (S2-5 via PR
[#31](https://github.com/BrigadeXFantome/shadow-hunter/pull/31), commit
`105a67c`).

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
[#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39).

## Sprint 4a — AssetGraph

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S4a-1 | Modèle de graphe | ADR-0005 | todo |
| S4a-2 | Event sourcing + snapshot | ADR-0005/0011 | todo |
| S4a-3 | Découverte/enrichissement/corrélation | ADR-0005 | todo |
| S4a-4 | Confiance et invalidation | ADR-0007 | todo |
| S4a-5 | Benchmark 10k/50k et confidentialité | ADR-0012 | todo |

## Sprint 4b — Coût dynamique et planner

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S4b-1 | DynamicCostEngine | ADR-0006 | todo |
| S4b-2 | Goal selectors | ADR-0006 | todo |
| S4b-3 | Dijkstra/A*/k-shortest | ADR-0006 | todo |
| S4b-4 | Alternatives et rationale | ADR-0006 | todo |
| S4b-5 | Fallback greedy dégradé | ADR-0012 | todo |

## Sprint 5 — Business et UX

| ID | Tâche | ADR | Statut |
|---|---|---|---|
| S5-1 | Business impact et cost models | ADR-0008 | todo |
| S5-2 | Rapport exécutif print-ready | ADR-0009/0010 | todo |
| S5-3 | Dashboard CLI/Web | ADR-0009 | todo |
| S5-4 | Modes et notifications | ADR-0009 | todo |
| S5-5 | Honnêteté docs + release | — | todo |
