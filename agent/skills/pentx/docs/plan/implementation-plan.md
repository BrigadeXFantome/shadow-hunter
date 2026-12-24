# Plan d'implémentation — Pentx Autonomy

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
| S5 | Impact business, dashboard, rapport exécutif, honnêteté docs | 7–9 j-h | `in-progress` — S5-1 fusionné via PR #54 (`15c7347`), S5-2 via PR #55 (`f2bb154`), S5-3 via PR #56 (`c351543`) et S5-4 via PR #57 (`ba21b61`) dans `feat/s5-business-ux` ; S5-5 `in-progress` (implémentation et validation locale terminées ; PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) en attente de revue) | Oui — seule prochaine porte, tag `pentx-autonomy-s5` |

Total estimé : **45–59 j-h**, soit 9–12 semaines pour un développeur unique, ou
6–8 semaines en parallèle avec un reviewer sécurité.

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
- PR programme → `main` uniquement aux portes S0, S3, S5. État au 2026-12-23 :
  S0 (PR #20, tag `pentx-autonomy-s0`) et S3 (PR #40, tag
  `pentx-autonomy-s3`) sont promus ; S1 (PR #26) et S2 (PR #27–#32) sont inclus
  dans S3. S4a (PR #44–#47) et S4b (PR #48–#52) sont terminés et fusionnés dans
  `feat/pentx-autonomy`, sans porte `main`. Le Sprint 5 est `in-progress` :
  S5-1 est fusionné dans `feat/s5-business-ux` via PR #54 (`15c7347`), S5-2 via
  PR #55 (`f2bb154`), S5-3 via PR #56 (`c351543`) et S5-4 via PR #57
  (`ba21b61`) ; S5-5 (honnêteté documentaire et release) est `in-progress`
  (implémentation et validation locale terminées ; PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) en attente de revue) ; seule la prochaine porte S5 reste à ouvrir
  (`pentx-autonomy-s5`).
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

Phase 0 et Sprints S0 à S4b terminés ; `feat/pentx-autonomy` (`841527b`)
contient l'ensemble, tandis que `main` (`d08bfbd`) ne porte que les jalons S0 et
S3 sous les tags `pentx-autonomy-s0` et `pentx-autonomy-s3` (S1 et S2 inclus
dans la promotion S3). Les Sprints 4a et 4b ne sont pas des portes `main`.
Sprint 5 : `in-progress`, S5-1 fusionné via PR #54 (`15c7347`), S5-2 via PR #55
(`f2bb154`), S5-3 via PR #56 (`c351543`) et S5-4 via PR #57 (`ba21b61`) ;
S5-5 (honnêteté documentaire et release) est `in-progress` (implémentation et
validation locale terminées ; PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) en attente de revue).

1. Faire la revue de la PR S5-5 puis la fusionner dans
   `feat/s5-business-ux`.
2. Mettre à jour `status.md`/backlog à chaque tâche et tenir les critères
   d'acceptation S5 à jour.
3. Préparer la revue sécurité et la démo de la porte S5, puis ouvrir la seule
   prochaine porte programme → `main` avec le tag `pentx-autonomy-s5`.
4. Mettre à jour les ADR si une décision change.
